use crate::blocks::{self, BLOCK, Block, Pool};
use crate::fnv::{self, ChunkHasher};
use crate::memory::{self, MemorySource, Region};
use crate::pattern::Arch;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildStamp {
    pub hash: u64,
    pub bytes: u64,
    pub timestamp: u32,
    pub version: Option<String>,
}

/// The FNV-1a hash and length of a module's code, region after region in address order. Each counts up to
/// its first unreadable byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Fingerprint {
    pub(crate) hash: u64,
    pub(crate) bytes: u64,
}

impl Fingerprint {
    pub(crate) fn of<S: MemorySource + ?Sized>(source: &S, regions: &[Region]) -> Self {
        let mut regions = regions.to_vec();
        regions.sort_by_key(|r| r.base);
        let blocks: Vec<Block> = regions
            .iter()
            .flat_map(|r| {
                (0..r.size).step_by(BLOCK).map(|at| Block {
                    base: r.base + at,
                    len: BLOCK.min(r.size - at),
                })
            })
            .collect();
        let pool = Pool::default();
        // Spreading out just a few takes longer than hashing them one after the other.
        if blocks.len() > 4
            && let Some(hasher) = ChunkHasher::new(fnv::OFFSET, regions.iter().map(|r| r.size))
        {
            blocks::feed(source, S::view, &blocks, &pool, None, &hasher);
            return hasher.finish().into();
        }

        let (mut hash, mut total) = (fnv::OFFSET, 0);
        let mut scratch = Vec::new();
        for region in &regions {
            let mut done = 0;
            while done < region.size {
                let want = BLOCK.min(region.size - done);
                let bytes = memory::window(source, region.base + done, want, &mut scratch);
                if bytes.is_empty() {
                    break;
                }
                hash = fnv::serial(hash, bytes);
                done += bytes.len();
            }
            total += done as u64;
        }
        (hash, total).into()
    }
}

impl From<(u64, u64)> for Fingerprint {
    fn from((hash, bytes): (u64, u64)) -> Self {
        Self { hash, bytes }
    }
}

/// Read the COFF `Machine` field of the module mapped at `module_base`, for architecture checks.
/// Returns the raw machine value (e.g. `0x8664` amd64, `0x014C` i386); `None` if the header cannot
/// be read or is not a PE.
#[must_use]
pub fn pe_machine<S: MemorySource>(source: &S, module_base: usize) -> Option<u16> {
    let mut dos = [0u8; 0x40];
    if source.read_into(module_base, &mut dos).ok()? < 0x40 || &dos[0..2] != b"MZ" {
        return None;
    }
    let e_lfanew = u32::from_le_bytes(dos[0x3C..0x40].try_into().ok()?) as usize;
    let mut pe = [0u8; 0x18];
    if source.read_into(module_base + e_lfanew, &mut pe).ok()? < 0x18 || &pe[0..4] != b"PE\0\0" {
        return None;
    }
    Some(u16::from_le_bytes(pe[4..6].try_into().ok()?))
}

/// Map a PE COFF `Machine` value to the instruction set this tool can decode. ARM (and any other
/// machine) returns `None` so the caller refuses rather than mis-decoding the bytes as x86/x64,
/// since address width and instruction set are not the same thing.
#[must_use]
pub fn arch_from_machine(machine: u16) -> Option<Arch> {
    match machine {
        0x8664 => Some(Arch::X64), // amd64
        0x014C => Some(Arch::X86), // i386
        _ => None,
    }
}

fn pe_timestamp<S: MemorySource>(source: &S, module_base: usize) -> Option<u32> {
    let mut dos = [0u8; 0x40];
    if source.read_into(module_base, &mut dos).ok()? < 0x40 || &dos[0..2] != b"MZ" {
        return None;
    }
    let e_lfanew = u32::from_le_bytes(dos[0x3C..0x40].try_into().ok()?) as usize;
    let mut pe = [0u8; 0x18];
    if source.read_into(module_base + e_lfanew, &mut pe).ok()? < 0x18 || &pe[0..4] != b"PE\0\0" {
        return None;
    }
    Some(u32::from_le_bytes(pe[8..12].try_into().ok()?))
}

impl BuildStamp {
    #[must_use]
    pub fn capture<S: MemorySource>(source: &S, module_base: usize, regions: &[Region]) -> Self {
        Self::new(source, module_base, Fingerprint::of(source, regions))
    }

    pub(crate) fn new<S: MemorySource>(
        source: &S,
        module_base: usize,
        fingerprint: Fingerprint,
    ) -> Self {
        Self {
            hash: fingerprint.hash,
            bytes: fingerprint.bytes,
            timestamp: pe_timestamp(source, module_base).unwrap_or(0),
            version: None,
        }
    }

    #[must_use]
    pub fn short(&self) -> String {
        format!("{:016X}", self.hash)
    }

    #[must_use]
    pub fn header_line(&self) -> String {
        let mut line = format!(
            "# build: hash={:016X} bytes={} timestamp={:08X}",
            self.hash, self.bytes, self.timestamp
        );
        if let Some(version) = &self.version {
            line.push_str(" version=");
            line.push_str(version);
        }
        line
    }
}

#[must_use]
pub fn parse_stamp(text: &str) -> Option<BuildStamp> {
    let line = text
        .lines()
        .find(|l| l.trim_start().starts_with("# build:"))?;
    let mut stamp = BuildStamp {
        hash: 0,
        bytes: 0,
        timestamp: 0,
        version: None,
    };
    for token in line.split_whitespace() {
        if let Some(v) = token.strip_prefix("hash=") {
            stamp.hash = u64::from_str_radix(v, 16).unwrap_or(0);
        } else if let Some(v) = token.strip_prefix("bytes=") {
            stamp.bytes = v.parse().unwrap_or(0);
        } else if let Some(v) = token.strip_prefix("timestamp=") {
            stamp.timestamp = u32::from_str_radix(v, 16).unwrap_or(0);
        } else if let Some(v) = token.strip_prefix("version=") {
            stamp.version = Some(v.to_string());
        }
    }
    Some(stamp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::BufferSource;

    #[test]
    fn fingerprint_is_stable_and_byte_sensitive() {
        let regions = [Region {
            base: 0x1000,
            size: 8,
        }];
        let a = BufferSource::new(0x1000, vec![1, 2, 3, 4, 5, 6, 7, 8]);
        let first = Fingerprint::of(&a, &regions);
        assert_eq!(first.bytes, 8);
        assert_eq!(Fingerprint::of(&a, &regions), first);

        let b = BufferSource::new(0x1000, vec![1, 2, 3, 4, 5, 6, 7, 9]);
        assert_ne!(Fingerprint::of(&b, &regions).hash, first.hash);
    }

    #[test]
    fn a_region_is_hashed_up_to_its_first_unreadable_byte() {
        // Readable except for one page in the middle of a block, and never lent as a view.
        struct Holey(Vec<u8>, std::ops::Range<usize>);
        impl MemorySource for Holey {
            fn read_into(&self, address: usize, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.1.contains(&address) {
                    return Err(std::io::Error::other("guard page"));
                }
                let stop = if address < self.1.start {
                    self.1.start
                } else {
                    self.0.len()
                };
                let n = buf.len().min(stop.saturating_sub(address));
                buf[..n].copy_from_slice(&self.0[address..address + n]);
                Ok(n)
            }
        }
        let data: Vec<u8> = (0..BLOCK * 6).map(|i| (i * 7 + i / 251) as u8).collect();
        let hole = 2 * BLOCK + 0x3000..2 * BLOCK + 0x4000;
        let whole = [Region {
            base: 0,
            size: data.len(),
        }];
        let prefix = [Region {
            base: 0,
            size: hole.start,
        }];
        let expected = Fingerprint::of(&BufferSource::new(0, data.clone()), &prefix);
        assert_eq!(expected.bytes, hole.start as u64);
        assert_eq!(Fingerprint::of(&Holey(data, hole), &whole), expected);
    }

    #[test]
    fn reads_pe_timestamp() {
        let mut data = vec![0u8; 0x200];
        data[0..2].copy_from_slice(b"MZ");
        data[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        data[0x80..0x84].copy_from_slice(b"PE\0\0");
        data[0x88..0x8C].copy_from_slice(&0x6655_4433u32.to_le_bytes());
        let source = BufferSource::new(0x1_0000, data);
        assert_eq!(pe_timestamp(&source, 0x1_0000), Some(0x6655_4433));
    }

    #[test]
    fn arch_from_machine_rejects_arm_and_unknown_machines() {
        assert_eq!(arch_from_machine(0x8664), Some(Arch::X64), "amd64");
        assert_eq!(arch_from_machine(0x014C), Some(Arch::X86), "i386");
        // ARM machines share the address-width buckets but are a different instruction set; they
        // must be rejected, not mapped onto x64/x86 (WPE-1), or the decoder would read garbage.
        assert_eq!(arch_from_machine(0xAA64), None, "arm64");
        assert_eq!(arch_from_machine(0x01C4), None, "armnt");
        assert_eq!(arch_from_machine(0x0000), None, "unknown");
    }

    #[test]
    fn reads_pe_machine() {
        let mut data = vec![0u8; 0x200];
        data[0..2].copy_from_slice(b"MZ");
        data[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        data[0x80..0x84].copy_from_slice(b"PE\0\0");
        data[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes()); // IMAGE_FILE_MACHINE_AMD64
        let source = BufferSource::new(0x1_0000, data);
        assert_eq!(pe_machine(&source, 0x1_0000), Some(0x8664));
        // a buffer that is not a PE yields nothing rather than a bogus machine value
        let junk = BufferSource::new(0x2_0000, vec![0u8; 0x200]);
        assert_eq!(pe_machine(&junk, 0x2_0000), None);
    }

    #[test]
    fn header_line_round_trips() {
        let stamp = BuildStamp {
            hash: 0xDEAD_BEEF_CAFE_F00D,
            bytes: 12345,
            timestamp: 0x6655_4433,
            version: Some("1.2.3.4".to_string()),
        };
        assert_eq!(parse_stamp(&stamp.header_line()), Some(stamp));
    }

    #[test]
    fn missing_stamp_line_is_none() {
        assert_eq!(parse_stamp("module X base 0x1000\n[g] A = 0x1"), None);
    }
}
