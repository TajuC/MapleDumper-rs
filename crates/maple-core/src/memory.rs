use std::io;

/// A source of bytes addressed by absolute virtual address (a live process or a mapped file). Scans
/// share one source across worker threads, hence `Sync`.
pub trait MemorySource: Sync {
    /// Read into `buf` starting at `address`, returning how many bytes were written. An
    /// implementation writes only `buf[..n]` for the returned `n` and never reads `buf`. A short
    /// return means the readable range ended; it is not an error.
    fn read_into(&self, address: usize, buf: &mut [u8]) -> io::Result<usize>;

    /// [`read_into`](Self::read_into) for a buffer of zeros. Where a source has nothing but zeros to give,
    /// it can leave those that are there, and the memory under them unused.
    fn read_into_zeros(&self, address: usize, zeros: &mut [u8]) -> io::Result<usize> {
        self.read_into(address, zeros)
    }

    /// Borrow exactly the bytes `read_into` would copy for this range, when the source already holds
    /// all of them contiguously in local memory. `None` just means the caller has to copy.
    fn view(&self, _address: usize, _len: usize) -> Option<&[u8]> {
        None
    }

    /// [`view`](Self::view) for a job that goes over the bytes only once. The two differ where getting at
    /// borrowed bytes is slower than copying them, but pays off for those who come back to them.
    fn view_once(&self, address: usize, len: usize) -> Option<&[u8]> {
        self.view(address, len)
    }
}

/// The bytes of `[address, address + len)`: borrowed when the source can lend them, otherwise read into
/// `scratch`, which only ever grows so that a worker reuses one buffer for every block. The result is
/// shorter than `len` when the readable range ends early.
pub(crate) fn window<'b, S: MemorySource + ?Sized>(
    source: &'b S,
    address: usize,
    len: usize,
    scratch: &'b mut Vec<u8>,
) -> &'b [u8] {
    match source.view(address, len) {
        Some(bytes) => bytes,
        None => read(source, address, len, scratch),
    }
}

/// [`window`] for a job that goes over the bytes only once.
pub(crate) fn window_once<'b, S: MemorySource + ?Sized>(
    source: &'b S,
    address: usize,
    len: usize,
    scratch: &'b mut Vec<u8>,
) -> &'b [u8] {
    match source.view_once(address, len) {
        Some(bytes) => bytes,
        None => read(source, address, len, scratch),
    }
}

fn read<'b, S: MemorySource + ?Sized>(
    source: &S,
    address: usize,
    len: usize,
    scratch: &'b mut Vec<u8>,
) -> &'b [u8] {
    if scratch.len() < len {
        scratch.resize(len, 0);
    }
    let read = source
        .read_into(address, &mut scratch[..len])
        .unwrap_or(0)
        .min(len);
    &scratch[..read]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Region {
    pub base: usize,
    pub size: usize,
}

impl Region {
    #[must_use]
    pub fn end(&self) -> usize {
        self.base.saturating_add(self.size)
    }
}

#[must_use]
pub fn coalesce(mut regions: Vec<Region>) -> Vec<Region> {
    if regions.is_empty() {
        return regions;
    }
    regions.sort_by_key(|r| r.base);
    let mut merged: Vec<Region> = Vec::with_capacity(regions.len());
    let mut cur = regions[0];
    for next in regions.into_iter().skip(1) {
        if next.base <= cur.end() {
            let new_end = cur.end().max(next.end());
            cur.size = new_end - cur.base;
        } else {
            merged.push(cur);
            cur = next;
        }
    }
    merged.push(cur);
    merged
}

#[must_use]
pub fn clip_regions(regions: &[Region], from: Option<usize>, to: Option<usize>) -> Vec<Region> {
    let lo = from.unwrap_or(0);
    let hi = to.unwrap_or(usize::MAX);
    if lo >= hi {
        return Vec::new();
    }
    regions
        .iter()
        .filter_map(|r| {
            let start = r.base.max(lo);
            let end = r.end().min(hi);
            (start < end).then(|| Region {
                base: start,
                size: end - start,
            })
        })
        .collect()
}

pub struct BufferSource {
    base: usize,
    data: Vec<u8>,
}

impl BufferSource {
    #[must_use]
    pub fn new(base: usize, data: Vec<u8>) -> Self {
        Self { base, data }
    }

    #[must_use]
    pub fn data(&self) -> &[u8] {
        &self.data
    }
}

impl MemorySource for BufferSource {
    fn read_into(&self, address: usize, buf: &mut [u8]) -> io::Result<usize> {
        if address < self.base {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        let offset = address - self.base;
        if offset >= self.data.len() {
            return Ok(0);
        }
        let n = buf.len().min(self.data.len() - offset);
        buf[..n].copy_from_slice(&self.data[offset..offset + n]);
        Ok(n)
    }

    fn view(&self, address: usize, len: usize) -> Option<&[u8]> {
        let offset = address.checked_sub(self.base)?;
        self.data.get(offset..offset.checked_add(len)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(base: usize, size: usize) -> Region {
        Region { base, size }
    }

    #[test]
    fn empty_stays_empty() {
        assert!(coalesce(vec![]).is_empty());
    }

    #[test]
    fn region_end_saturates_instead_of_overflowing() {
        let r = Region {
            base: usize::MAX - 4,
            size: 16,
        };
        assert_eq!(r.end(), usize::MAX);
    }

    #[test]
    fn adjacent_regions_merge() {
        assert_eq!(coalesce(vec![r(0, 10), r(10, 10)]), vec![r(0, 20)]);
    }

    #[test]
    fn gap_is_preserved() {
        assert_eq!(
            coalesce(vec![r(0, 10), r(20, 10)]),
            vec![r(0, 10), r(20, 10)]
        );
    }

    #[test]
    fn overlap_merges() {
        assert_eq!(coalesce(vec![r(0, 15), r(10, 10)]), vec![r(0, 20)]);
    }

    #[test]
    fn unsorted_input_is_sorted_and_merged() {
        assert_eq!(
            coalesce(vec![r(20, 10), r(0, 10), r(10, 10)]),
            vec![r(0, 30)]
        );
    }

    #[test]
    fn clip_regions_intersects_with_range() {
        let regs = [r(0x1000, 0x1000), r(0x3000, 0x1000)];
        assert_eq!(
            clip_regions(&regs, Some(0x1800), Some(0x3800)),
            vec![r(0x1800, 0x800), r(0x3000, 0x800)]
        );
        assert_eq!(clip_regions(&regs, None, None), regs.to_vec());
        assert!(clip_regions(&regs, Some(0x9000), Some(0xA000)).is_empty());
        assert!(clip_regions(&regs, Some(0x4000), Some(0x1000)).is_empty());
    }

    #[test]
    fn buffer_source_reads_within_range() {
        let src = BufferSource::new(0x1000, vec![1, 2, 3, 4, 5]);
        let mut buf = [0u8; 3];
        assert_eq!(src.read_into(0x1002, &mut buf).unwrap(), 3);
        assert_eq!(buf, [3, 4, 5]);
    }

    #[test]
    fn a_view_is_lent_only_when_the_whole_range_is_held() {
        let src = BufferSource::new(0x1000, vec![1, 2, 3]);
        assert_eq!(src.view(0x1001, 2), Some(&[2u8, 3][..]));
        assert_eq!(src.view(0x1001, 3), None);
        assert_eq!(src.view(0x0FFF, 1), None);
        assert_eq!(src.view(0x1000, usize::MAX), None);
        let mut scratch = Vec::new();
        assert_eq!(window(&src, 0x1001, 8, &mut scratch), &[2, 3]);
        assert!(window(&src, 0x2000, 8, &mut scratch).is_empty());
    }

    #[test]
    fn buffer_source_truncates_at_end() {
        let src = BufferSource::new(0x1000, vec![1, 2, 3]);
        let mut buf = [0u8; 8];
        assert_eq!(src.read_into(0x1001, &mut buf).unwrap(), 2);
        assert_eq!(&buf[..2], &[2, 3]);
    }
}
