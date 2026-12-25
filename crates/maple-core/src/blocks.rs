//! Going over a source block by block on the thread pool. Reading is bound by memory bandwidth, and a few
//! threads are enough to use all of it up, so only those read, in order, and the others work on what they
//! bring in.

use crate::memory::MemorySource;
use rayon::Scope;
use std::ops::Deref;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

/// How much to read at a time: what a core can keep in its L2 cache while working on it.
pub(crate) const BLOCK: usize = 1 << 17;

// More of them take longer in total, waiting for each other in the system.
const READERS: usize = 4;
// Blocks that readers may be ahead of the others by. Beyond that they would only push each other's blocks
// out of the cache.
const MAX_BACKLOG: usize = 4;

pub(crate) struct Block {
    pub(crate) base: usize,
    pub(crate) len: usize,
}

/// What is done with each block. It can leave some of the work, together with the bytes, to `scope`.
pub(crate) trait Visit<'a>: Sync {
    /// `bytes` are those of the `index`th block, less than its length if they could not all be read.
    fn visit<'s>(&'s self, index: usize, bytes: Bytes<'a>, scope: &Scope<'s>)
    where
        'a: 's;
}

/// Buffers to copy blocks into, kept for the next ones.
#[derive(Default)]
pub(crate) struct Pool(Mutex<Vec<Vec<u8>>>);

pub(crate) enum Bytes<'a> {
    Lent(&'a [u8]),
    Copied {
        buffer: Vec<u8>,
        // Where the buffer goes once these are dropped.
        pool: Option<&'a Pool>,
    },
}

impl Bytes<'_> {
    /// The first `len` of them, followed by zeros up to a total of `padded`.
    pub(crate) fn padded(mut self, len: usize, padded: usize) -> Self {
        match &mut self {
            Self::Lent(bytes) if len == padded => *bytes = &bytes[..len],
            Self::Lent(bytes) => {
                let mut buffer = Vec::with_capacity(padded);
                buffer.extend_from_slice(&bytes[..len]);
                buffer.resize(padded, 0);
                self = Self::Copied { buffer, pool: None };
            }
            Self::Copied { buffer, .. } => {
                buffer.truncate(len);
                buffer.resize(padded, 0);
            }
        }
        self
    }
}

impl Deref for Bytes<'_> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Self::Lent(bytes) => bytes,
            Self::Copied { buffer, .. } => buffer,
        }
    }
}

impl Drop for Bytes<'_> {
    fn drop(&mut self) {
        if let Self::Copied {
            buffer,
            pool: Some(pool),
        } = self
            && let Ok(mut spare) = pool.0.lock()
        {
            spare.push(std::mem::take(buffer));
        }
    }
}

/// How to borrow a block: [`MemorySource::view`] or [`MemorySource::view_once`].
pub(crate) type View<'a, S> = fn(&'a S, usize, usize) -> Option<&'a [u8]>;

/// Have `visitor` see every block once, unless `stop` gets set. The blocks are read in order, but arrive in
/// a slightly different one. Returns when all the work is done.
pub(crate) fn feed<'a, S, V>(
    source: &'a S,
    view: View<'a, S>,
    blocks: &[Block],
    pool: &'a Pool,
    stop: Option<&AtomicBool>,
    visitor: &V,
) where
    S: MemorySource + ?Sized,
    V: Visit<'a>,
{
    let threads = rayon::current_num_threads();
    let lends = blocks
        .first()
        .is_some_and(|block| view(source, block.base, block.len).is_some());
    let feeder = Feeder {
        source,
        view,
        blocks,
        pool,
        stop,
        visitor,
        next: AtomicUsize::new(0),
        backlog: AtomicUsize::new(0),
        max_backlog: if lends { 0 } else { MAX_BACKLOG },
    };
    rayon::scope(|scope| {
        for _ in 0..if lends { threads } else { READERS.min(threads) } {
            scope.spawn(|scope| feeder.step(scope));
        }
    });
}

struct Feeder<'a, 'b, S: ?Sized, V> {
    source: &'a S,
    view: View<'a, S>,
    blocks: &'b [Block],
    pool: &'a Pool,
    stop: Option<&'b AtomicBool>,
    visitor: &'b V,
    next: AtomicUsize,
    // How many blocks have been read that nobody has started to work on yet.
    backlog: AtomicUsize,
    max_backlog: usize,
}

impl<'a, S: MemorySource + ?Sized, V: Visit<'a>> Feeder<'a, '_, S, V> {
    fn step<'s>(&'s self, scope: &Scope<'s>)
    where
        'a: 's,
    {
        if self.stop.is_some_and(|stop| stop.load(Ordering::Relaxed)) {
            return;
        }
        let index = self.next.fetch_add(1, Ordering::Relaxed);
        let Some(block) = self.blocks.get(index) else {
            return;
        };
        let bytes = self.read(block);
        // A thread continues with what it spawned last, so with reading as long as the others keep up, and
        // otherwise with the block it has just read.
        if self.backlog.load(Ordering::Relaxed) < self.max_backlog {
            self.backlog.fetch_add(1, Ordering::Relaxed);
            scope.spawn(move |scope| {
                self.backlog.fetch_sub(1, Ordering::Relaxed);
                self.visitor.visit(index, bytes, scope);
            });
            scope.spawn(|scope| self.step(scope));
        } else {
            scope.spawn(|scope| self.step(scope));
            self.visitor.visit(index, bytes, scope);
        }
    }

    fn read(&self, block: &Block) -> Bytes<'a> {
        if let Some(bytes) = (self.view)(self.source, block.base, block.len) {
            return Bytes::Lent(bytes);
        }
        let spare = self.pool.0.lock().ok().and_then(|mut spare| spare.pop());
        let mut buffer = spare.unwrap_or_default();
        buffer.resize(block.len, 0);
        let read = self.source.read_into(block.base, &mut buffer).unwrap_or(0);
        buffer.truncate(read);
        Bytes::Copied {
            buffer,
            pool: Some(self.pool),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::BufferSource;

    // Lends nothing, and has a hole.
    struct Copying(Vec<u8>);

    const HOLE: std::ops::Range<usize> = 5000..5100;

    impl MemorySource for Copying {
        fn read_into(&self, address: usize, buf: &mut [u8]) -> std::io::Result<usize> {
            let end = if address < HOLE.end {
                HOLE.start
            } else {
                self.0.len()
            };
            let read = buf.len().min(end.saturating_sub(address));
            buf[..read].copy_from_slice(&self.0[address..address + read]);
            Ok(read)
        }
    }

    struct Collect(Mutex<Vec<(usize, Vec<u8>)>>);

    impl<'a> Visit<'a> for Collect {
        fn visit<'s>(&'s self, index: usize, bytes: Bytes<'a>, scope: &Scope<'s>)
        where
            'a: 's,
        {
            // Half of them on another thread, to keep their buffers around for longer.
            let keep = move || self.0.lock().unwrap().push((index, bytes.to_vec()));
            if index.is_multiple_of(2) {
                scope.spawn(move |_| keep());
            } else {
                keep();
            }
        }
    }

    fn collected<S: MemorySource>(source: &S, blocks: &[Block]) -> Vec<(usize, Vec<u8>)> {
        let (pool, seen) = (Pool::default(), Collect(Mutex::default()));
        feed(source, S::view, blocks, &pool, None, &seen);
        let mut seen = seen.0.into_inner().unwrap();
        seen.sort_unstable();
        seen
    }

    #[test]
    fn every_block_is_seen_once_and_with_its_own_bytes() {
        let data: Vec<u8> = (0..20_000u32).map(|i| (i * 7 + i / 256) as u8).collect();
        let blocks: Vec<Block> = (0..data.len())
            .step_by(77)
            .map(|base| Block {
                base,
                len: (base % 90 + 1).min(data.len() - base),
            })
            .collect();
        let expected = |readable: fn(&Block) -> usize| -> Vec<(usize, Vec<u8>)> {
            let bytes = |b: &Block| data[b.base..b.base + readable(b)].to_vec();
            blocks.iter().map(bytes).enumerate().collect()
        };
        assert_eq!(
            collected(&BufferSource::new(0, data.clone()), &blocks),
            expected(|b| b.len)
        );
        assert_eq!(
            collected(&Copying(data.clone()), &blocks),
            expected(|b| if b.base < HOLE.end {
                b.len.min(HOLE.start.saturating_sub(b.base))
            } else {
                b.len
            })
        );
    }

    #[test]
    fn nothing_is_read_once_stopped() {
        let blocks = [Block { base: 0, len: 4 }];
        let (pool, seen) = (Pool::default(), Collect(Mutex::default()));
        let stop = AtomicBool::new(true);
        let source = BufferSource::new(0, vec![1; 4]);
        feed(
            &source,
            BufferSource::view,
            &blocks,
            &pool,
            Some(&stop),
            &seen,
        );
        assert!(seen.0.into_inner().unwrap().is_empty());
        assert!(collected(&BufferSource::new(0, Vec::new()), &[]).is_empty());
    }
}
