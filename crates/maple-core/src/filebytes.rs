//! The bytes of a client file. Reading all of one costs a copy and a page fault for every page of the
//! destination before the job even starts, so on Windows the file is mapped instead where that is safe.
//! That is not free either: pages of a mapping are brought in by faults too, which many threads doing it
//! at once make several times as expensive. It pays for jobs that keep coming back to the same bytes. One
//! that goes over them once does better to copy them, piece by piece into a buffer it reuses.

use std::io;
use std::ops::Deref;
use std::path::Path;

pub(crate) enum FileBytes {
    Read(Vec<u8>),
    #[cfg(windows)]
    Mapped(mapped::View),
}

impl FileBytes {
    pub(crate) fn load(path: &Path) -> io::Result<Self> {
        #[cfg(windows)]
        if let Some(view) = mapped::View::open(path) {
            return Ok(Self::Mapped(view));
        }
        std::fs::read(path).map(Self::Read)
    }

    /// Whether going over the bytes takes no more than reading memory.
    pub(crate) fn in_memory(&self) -> bool {
        matches!(self, Self::Read(_))
    }

    /// Copy `buf.len()` bytes from `offset` on.
    pub(crate) fn copy_to(&self, offset: usize, buf: &mut [u8]) {
        #[cfg(windows)]
        if let Self::Mapped(view) = self
            && buf.len() >= mapped::MIN_READ
            && view.read(offset, buf).is_ok()
        {
            return;
        }
        buf.copy_from_slice(&self[offset..offset + buf.len()]);
    }

    /// Say that most of the bytes are about to be used.
    pub(crate) fn preload(&self) {
        #[cfg(windows)]
        if let Self::Mapped(view) = self {
            view.preload();
        }
    }
}

impl From<Vec<u8>> for FileBytes {
    fn from(bytes: Vec<u8>) -> Self {
        Self::Read(bytes)
    }
}

impl Deref for FileBytes {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Self::Read(bytes) => bytes,
            #[cfg(windows)]
            Self::Mapped(view) => view.bytes(),
        }
    }
}

#[cfg(windows)]
mod mapped {
    use std::fs::{File, OpenOptions};
    use std::io;
    use std::os::windows::fs::{FileExt, OpenOptionsExt};
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use std::path::Path;
    use std::ptr;
    use std::sync::{Mutex, Once};

    use windows_sys::Win32::Foundation::{CloseHandle, GENERIC_READ, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_SHARE_READ, GetDriveTypeW, GetFinalPathNameByHandleW, ReOpenFile,
    };
    use windows_sys::Win32::System::Memory::{
        CreateFileMappingW, FILE_MAP_READ, MEMORY_MAPPED_VIEW_ADDRESS, MapViewOfFile,
        PAGE_READONLY, PrefetchVirtualMemory, UnmapViewOfFile, WIN32_MEMORY_RANGE_ENTRY,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    const DRIVE_FIXED: u32 = 3;

    // Below this, a system call costs more than the few page faults it saves.
    pub(super) const MIN_READ: usize = 1 << 14;

    pub(crate) struct View {
        start: *const u8,
        len: usize,
        // Held open for its share mode: while it is, nobody can open the file for writing.
        file: File,
        // More handles to it that are not in use, since only one read at a time can go through each.
        readers: Mutex<Vec<File>>,
        preload: Once,
    }

    // SAFETY: the view is read-only memory that nothing can write to while `file` is open.
    unsafe impl Send for View {}
    unsafe impl Sync for View {}

    impl View {
        /// Map the file at `path`, or `None` when it has to be read instead: a file someone has open for
        /// writing could change under the view, and one that is not on a local disk could become
        /// unreadable, which a view can only report by crashing the process.
        pub(super) fn open(path: &Path) -> Option<Self> {
            let file = OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_READ)
                .open(path)
                .ok()
                .filter(on_fixed_drive)?;
            let len = usize::try_from(file.metadata().ok()?.len()).ok()?;
            // SAFETY: the handle is a readable file; a zero size maps all of it, and an empty file fails.
            let mapping = unsafe {
                CreateFileMappingW(
                    file.as_raw_handle(),
                    ptr::null(),
                    PAGE_READONLY,
                    0,
                    0,
                    ptr::null(),
                )
            };
            if mapping.is_null() {
                return None;
            }
            // SAFETY: `mapping` is valid, and the view keeps it alive once the handle is closed.
            let start = unsafe {
                let view = MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0);
                CloseHandle(mapping);
                view.Value.cast::<u8>()
            };
            if start.is_null() {
                return None;
            }
            Some(Self {
                start,
                len,
                file,
                readers: Mutex::default(),
                preload: Once::new(),
            })
        }

        /// Fetch the pages that are not in memory yet in the background. One sequential sweep is far
        /// cheaper than one fault at a time.
        pub(super) fn preload(&self) {
            self.preload.call_once(|| {
                let (start, len) = (self.start as usize, self.len);
                let sweep = move || {
                    let range = WIN32_MEMORY_RANGE_ENTRY {
                        VirtualAddress: start as *mut _,
                        NumberOfBytes: len,
                    };
                    // SAFETY: only a hint, which touches no memory and fails if the view is gone by now.
                    unsafe { PrefetchVirtualMemory(GetCurrentProcess(), 1, &range, 0) };
                };
                // Without it everything still works, just slower.
                let _ = std::thread::Builder::new().spawn(sweep);
            });
        }

        /// Fill `buf` from the file, going around the view.
        pub(super) fn read(&self, offset: usize, mut buf: &mut [u8]) -> io::Result<()> {
            let idle = self.readers.lock().ok().and_then(|mut idle| idle.pop());
            let reader = idle.map_or_else(|| self.reopen(), Ok)?;
            let mut offset = offset as u64;
            while !buf.is_empty() {
                let read = reader.seek_read(buf, offset)?;
                if read == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                buf = &mut buf[read..];
                offset += read as u64;
            }
            if let Ok(mut idle) = self.readers.lock() {
                idle.push(reader);
            }
            Ok(())
        }

        fn reopen(&self) -> io::Result<File> {
            // SAFETY: `file` is an open file, and a handle that is returned belongs to nobody else.
            unsafe {
                let handle =
                    ReOpenFile(self.file.as_raw_handle(), GENERIC_READ, FILE_SHARE_READ, 0);
                if handle == INVALID_HANDLE_VALUE {
                    return Err(io::Error::last_os_error());
                }
                Ok(File::from_raw_handle(handle))
            }
        }

        pub(super) fn bytes(&self) -> &[u8] {
            // SAFETY: the view covers `len` bytes, the file's size, which cannot shrink while mapped.
            unsafe { std::slice::from_raw_parts(self.start, self.len) }
        }
    }

    impl Drop for View {
        fn drop(&mut self) {
            let view = MEMORY_MAPPED_VIEW_ADDRESS {
                Value: self.start.cast_mut().cast(),
            };
            // SAFETY: the address came from MapViewOfFile and is unmapped once.
            unsafe { UnmapViewOfFile(view) };
        }
    }

    // Asks for where the file really is, which its path does not tell if a link is involved.
    fn on_fixed_drive(file: &File) -> bool {
        let mut path = [0u16; 1024];
        let room = path.len() as u32;
        // SAFETY: the buffer has room for as many elements as stated.
        let len =
            unsafe { GetFinalPathNameByHandleW(file.as_raw_handle(), path.as_mut_ptr(), room, 0) };
        let path = String::from_utf16_lossy(path.get(..len as usize).unwrap_or_default());
        // `\\?\C:\...`, as opposed to `\\?\UNC\...` for a network share.
        let root = path.strip_prefix(r"\\?\").and_then(|path| path.get(..3));
        let Some(root) = root.filter(|root| root.ends_with(r":\")) else {
            return false;
        };
        let root: Vec<u16> = root.encode_utf16().chain([0]).collect();
        // SAFETY: `root` is a null-terminated string.
        unsafe { GetDriveTypeW(root.as_ptr()) == DRIVE_FIXED }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_exactly_the_files_bytes_however_it_gets_at_them() {
        let path = std::env::temp_dir().join(format!("maple_filebytes_{}", std::process::id()));
        for len in [0usize, 1, 4096, 100_001] {
            let bytes: Vec<u8> = (0..len).map(|i| (i * 31 + i / 256) as u8).collect();
            std::fs::write(&path, &bytes).unwrap();
            let loaded = FileBytes::load(&path).unwrap();
            assert_eq!(&loaded[..], &bytes[..], "{len} bytes");
            loaded.preload();
            for from in [0, len / 3, len.saturating_sub(20_000)] {
                let mut copy = vec![0; len - from];
                loaded.copy_to(from, &mut copy);
                assert_eq!(copy, bytes[from..], "{len} bytes from {from}");
            }
            drop(loaded);
            // Nothing keeps the file busy afterwards.
            std::fs::write(&path, b"changed").unwrap();
        }
        std::fs::remove_file(&path).unwrap();
        assert!(FileBytes::load(&path).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn a_file_on_the_system_drive_is_mapped() {
        let root = std::env::var_os("SystemRoot").unwrap();
        let loaded = FileBytes::load(&Path::new(&root).join("explorer.exe")).unwrap();
        assert!(matches!(loaded, FileBytes::Mapped(_)));
        assert_eq!(&loaded[..2], b"MZ");
    }

    #[cfg(windows)]
    #[test]
    fn a_file_open_for_writing_is_read_rather_than_mapped() {
        let path = std::env::temp_dir().join(format!("maple_writer_{}", std::process::id()));
        let writer = std::fs::File::create(&path).unwrap();
        std::io::Write::write_all(&mut &writer, b"still being written").unwrap();
        let loaded = FileBytes::load(&path).unwrap();
        assert!(matches!(loaded, FileBytes::Read(_)));
        assert_eq!(&loaded[..], b"still being written");
        drop((loaded, writer));
        std::fs::remove_file(&path).unwrap();
    }
}
