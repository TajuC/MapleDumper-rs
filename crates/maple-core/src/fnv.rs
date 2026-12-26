//! FNV-1a (64-bit) over large ranges. The hash is defined one byte at a time, `h = (h ^ b) * P`, which
//! caps a direct loop at the latency of a multiply per byte. The value is part of saved scan history and
//! generated file headers, so it cannot change; only the way it is computed can.
//!
//! The xor touches only the low byte of `h`, so once that byte is known at some point, everything after
//! it is linear: hashing a stretch from its true low byte `s` instead of the full state `h` is off by
//! exactly `(h - s) * P^len`. Stretches can therefore be hashed on their own and folded back together,
//! given the low byte each of them starts from.
//!
//! That byte evolves independently of the rest of the state, and a bit of it depends only on the bits at
//! and below its own position, on the one at its own position just by an xor. So trying the eight values
//! of a nibble's lower three bits settles what a stretch does to that nibble, whatever it turns out to
//! start from. One pass does this for the low nibble of every stretch. Chaining the results gives the low
//! nibble each stretch starts from, a second pass then does the same for the high one, and a third
//! hashes. The passes over a chunk can run on any thread, each as soon as the chunks before it have
//! told it where to start.

use crate::blocks::{BLOCK, Bytes, Visit};
use rayon::Scope;
use std::sync::{Mutex, OnceLock};
use trials::Trials;

pub(crate) const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;

const PRIME: u64 = 0x0000_0100_0000_01b3;
// Modulo 2^64. Hashing a zero byte multiplies by the prime, so this takes one back off the end.
const PRIME_INVERSE: u64 = {
    let (mut inverse, mut correct_bits) = (PRIME, 3);
    while correct_bits < 64 {
        inverse = inverse.wrapping_mul(2u64.wrapping_sub(PRIME.wrapping_mul(inverse)));
        correct_bits *= 2;
    }
    inverse
};

// Stretches of a chunk that a pass runs side by side: as many as it takes to outweigh the latency of a
// step. Their length is a multiple of a word, which zeros at the end of a chunk make up for.
const STREAMS: usize = 8;
const WORD: usize = 8;

// Per stretch, the low byte it starts from as far as it is known.
type Starts = [u8; STREAMS];
// Per stretch, the low byte after it for each value tried of three bits of the one before it.
type Ends = [[u8; 8]; STREAMS];

/// The definition: continue the hash `seed` over `bytes`.
pub(crate) fn serial(seed: u64, bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .fold(seed, |h, &b| (h ^ u64::from(b)).wrapping_mul(PRIME))
}

fn pow(mut base: u64, mut exponent: usize) -> u64 {
    let mut power = 1u64;
    while exponent != 0 {
        if exponent & 1 == 1 {
            power = power.wrapping_mul(base);
        }
        base = base.wrapping_mul(base);
        exponent >>= 1;
    }
    power
}

/// Continue `h` over a stretch, given its hash from the low byte of `h` and the prime to the power of its
/// length.
fn append(h: u64, hash: u64, shift: u64) -> u64 {
    (h & !0xFF).wrapping_mul(shift).wrapping_add(hash)
}

/// Hashes the blocks of consecutive ranges as they come in, in any order, though the closer to ascending
/// the less has to be kept around.
pub(crate) struct ChunkHasher<'a> {
    seed: u64,
    trials: Trials,
    chunks: Vec<Expected>,
    low: Mutex<Chain<'a>>,
    high: Mutex<Chain<'a>>,
    // The length of each chunk and its hash from its true low byte.
    hashes: Vec<OnceLock<(usize, u64)>>,
}

struct Expected {
    len: usize,
    // The chunk that the next range starts with.
    next_range: usize,
}

impl<'a> ChunkHasher<'a> {
    /// For ranges of these lengths, each in blocks of [`BLOCK`] with the rest in a last one. `None` on a
    /// processor where hashing them serially is the better way.
    pub(crate) fn new(seed: u64, ranges: impl IntoIterator<Item = usize>) -> Option<Self> {
        let trials = Trials::detect()?;
        let mut chunks = Vec::new();
        for len in ranges {
            let next_range = chunks.len() + len.div_ceil(BLOCK);
            chunks.extend((0..len).step_by(BLOCK).map(|at| Expected {
                len: BLOCK.min(len - at),
                next_range,
            }));
        }
        Some(Self {
            seed,
            trials,
            low: Mutex::new(Chain::new(0, seed as u8, chunks.len())),
            high: Mutex::new(Chain::new(4, seed as u8, chunks.len())),
            hashes: chunks.iter().map(|_| OnceLock::new()).collect(),
            chunks,
        })
    }

    /// How many blocks the ranges have.
    pub(crate) fn blocks(&self) -> usize {
        self.chunks.len()
    }

    fn settle<'s>(&'s self, chunk: Chunk<'a>, scope: &Scope<'s>)
    where
        'a: 's,
    {
        let starts = chunk.starts;
        let bytes = chunk.bytes.as_deref();
        let ends = bytes.map(|bytes| self.trials.high_nibble(bytes, starts));
        let settled = self.high.lock().expect("no pass panics").add(chunk, ends);
        for chunk in settled {
            scope.spawn(move |_| self.hash(&chunk));
        }
    }

    fn hash(&self, chunk: &Chunk) {
        let hash = match chunk.bytes.as_deref() {
            Some(bytes) => {
                hash_chunk(chunk.starts, bytes).wrapping_mul(pow(PRIME_INVERSE, chunk.padding()))
            }
            None => u64::from(chunk.starts[0]).wrapping_mul(pow(PRIME, chunk.len)),
        };
        let first = self.hashes[chunk.index].set((chunk.len, hash)).is_ok();
        debug_assert!(first, "block {} came in twice", chunk.index);
    }

    /// The hash and the number of bytes it is of, once all the work on the blocks is done. Ranges count up
    /// to their first unreadable byte, and nothing does after a block that has not come in.
    pub(crate) fn finish(self) -> (u64, u64) {
        self.hashes
            .into_iter()
            .filter_map(OnceLock::into_inner)
            .fold((self.seed, 0), |(h, total), (len, hash)| {
                (append(h, hash, pow(PRIME, len)), total + len as u64)
            })
    }
}

impl<'a> Visit<'a> for ChunkHasher<'a> {
    fn visit<'s>(&'s self, index: usize, bytes: Bytes<'a>, scope: &Scope<'s>)
    where
        'a: 's,
    {
        let chunk = Chunk::new(index, &self.chunks[index], bytes);
        let bytes = chunk.bytes.as_deref();
        let ends = bytes.map(|bytes| self.trials.low_nibble(bytes));
        let settled = self.low.lock().expect("no pass panics").add(chunk, ends);
        for chunk in settled {
            scope.spawn(move |scope| self.settle(chunk, scope));
        }
    }
}

/// A block on its way through the passes.
struct Chunk<'a> {
    index: usize,
    len: usize,
    // The chunk to continue with: the one after this, or the next range if part of this one is missing.
    next: usize,
    // Padded with zeros to whole words. Nothing for a full block of zeros: hashing those only multiplies,
    // and by the prime to a power that leaves every low byte as it is, so the passes have nothing to find
    // out.
    bytes: Option<Bytes<'a>>,
    starts: Starts,
}

impl<'a> Chunk<'a> {
    fn new(index: usize, expected: &Expected, bytes: Bytes<'a>) -> Self {
        let len = bytes.len().min(expected.len);
        let zero = |line: &[u8]| line.iter().fold(0, |seen, b| seen | b) == 0;
        let nothing_but_zeros = len == BLOCK && bytes[..BLOCK].chunks(256).all(zero);
        Self {
            index,
            len,
            next: if len < expected.len {
                expected.next_range
            } else {
                index + 1
            },
            bytes: (!nothing_but_zeros)
                .then(|| bytes.padded(len, len.next_multiple_of(STREAMS * WORD))),
            starts: [0; STREAMS],
        }
    }

    fn padding(&self) -> usize {
        self.bytes
            .as_ref()
            .map_or(0, |bytes| bytes.len() - self.len)
    }
}

/// One nibble of the low byte, followed through the chunks in order.
struct Chain<'a> {
    shift: u32,
    // The nibble, in its place, at the start of chunk `next`, the first one that has not come in yet.
    nibble: u8,
    next: usize,
    waiting: Vec<Option<(Chunk<'a>, Option<Ends>)>>,
}

impl<'a> Chain<'a> {
    fn new(shift: u32, seed: u8, chunks: usize) -> Self {
        Self {
            shift,
            nibble: seed & 0xF << shift,
            next: 0,
            waiting: (0..chunks).map(|_| None).collect(),
        }
    }

    /// Take in what the trials on a chunk came to, and return every chunk whose starts that settles.
    fn add(&mut self, chunk: Chunk<'a>, ends: Option<Ends>) -> Vec<Chunk<'a>> {
        let index = chunk.index;
        self.waiting[index] = Some((chunk, ends));
        let mut settled = Vec::new();
        while let Some((mut chunk, ends)) = self.waiting.get_mut(self.next).and_then(Option::take) {
            let mask = 0xF << self.shift;
            let mut low = self.nibble;
            for (k, start) in chunk.starts.iter_mut().enumerate() {
                let nibble = low & mask;
                *start |= nibble;
                if let Some(ends) = ends {
                    let tried = ends[k][usize::from(nibble >> self.shift & 7)];
                    low = tried ^ (nibble & 8 << self.shift);
                }
            }
            let without_padding = pow(PRIME_INVERSE, chunk.padding()) as u8;
            self.nibble = low.wrapping_mul(without_padding) & mask;
            self.next = chunk.next;
            settled.push(chunk);
        }
        settled
    }
}

/// The hash of a padded chunk from its true low byte, given the one at the start of each stretch.
fn hash_chunk(starts: Starts, chunk: &[u8]) -> u64 {
    // Enough to keep the multiplier busy while each stretch waits for its last product.
    const SIDE_BY_SIDE: usize = 4;
    let step = |h: u64, b: u8| (h ^ u64::from(b)).wrapping_mul(PRIME);
    let stretch = chunk.len() / STREAMS;
    let mut hashes = starts.map(u64::from);
    let groups = hashes.as_chunks_mut::<SIDE_BY_SIDE>().0;
    for (g, h) in groups.iter_mut().enumerate() {
        let streams = &chunk[g * SIDE_BY_SIDE * stretch..][..SIDE_BY_SIDE * stretch];
        let (a, rest) = streams.split_at(stretch);
        let (b, rest) = rest.split_at(stretch);
        let (c, d) = rest.split_at(stretch);
        for (((&a, &b), &c), &d) in a.iter().zip(b).zip(c).zip(d) {
            *h = [step(h[0], a), step(h[1], b), step(h[2], c), step(h[3], d)];
        }
    }
    let shift = pow(PRIME, stretch);
    hashes
        .into_iter()
        .fold(starts[0].into(), |h, hash| append(h, hash, shift))
}

#[cfg(target_arch = "x86_64")]
mod trials {
    use super::{Ends, STREAMS, Starts, WORD};
    use core::arch::x86_64::{
        __m256i, _mm_loadu_si128, _mm256_add_epi8, _mm256_and_si256, _mm256_broadcastsi128_si256,
        _mm256_loadu_si256, _mm256_set_epi64x, _mm256_set1_epi8, _mm256_shuffle_epi8,
        _mm256_storeu_si256, _mm256_xor_si256,
    };

    // Stretches per vector, with eight trials each.
    const PER_VECTOR: usize = 4;
    const VECTORS: usize = STREAMS / PER_VECTOR;

    /// Runs the low byte over a chunk from several starts at once. Having one means AVX2 is available.
    #[derive(Clone, Copy)]
    pub(super) struct Trials(());

    impl Trials {
        pub(super) fn detect() -> Option<Self> {
            std::is_x86_feature_detected!("avx2").then_some(Self(()))
        }

        /// The low nibble after each stretch, for all values of its lower three bits before it.
        pub(super) fn low_nibble(self, chunk: &[u8]) -> Ends {
            // SAFETY: `self` only exists where AVX2 does.
            unsafe { low_nibble(chunk) }
        }

        /// The low byte after each stretch, for its low nibble before it and all values of the lower three
        /// bits of the high one.
        pub(super) fn high_nibble(self, chunk: &[u8], low: Starts) -> Ends {
            // SAFETY: as above.
            unsafe { high_nibble(chunk, low) }
        }
    }

    // Multiplying by the prime's low byte, 0xB3, triples a nibble.
    #[target_feature(enable = "avx2")]
    fn low_nibble(chunk: &[u8]) -> Ends {
        let triple = table(|x| (x * 3) & 0xF);
        let starts = [std::array::from_fn(|v| v as u8); STREAMS];
        run(chunk, starts, 0xF, |s, b| {
            _mm256_shuffle_epi8(triple, _mm256_xor_si256(s, b))
        })
    }

    // It is also 3x + 0xB0 * x, and only the low nibble of x matters for the second term.
    #[target_feature(enable = "avx2")]
    fn high_nibble(chunk: &[u8], low: Starts) -> Ends {
        let carried = table(|x| x.wrapping_mul(0xB0));
        let nibble = _mm256_set1_epi8(0xF);
        let starts = low.map(|low| std::array::from_fn(|v| low | (v as u8) << 4));
        run(chunk, starts, 0xFF, |s, b| {
            let x = _mm256_xor_si256(s, b);
            let triple = _mm256_add_epi8(_mm256_add_epi8(x, x), x);
            let carried = _mm256_shuffle_epi8(carried, _mm256_and_si256(x, nibble));
            _mm256_add_epi8(triple, carried)
        })
    }

    /// `step` advances a vector of trials by the input byte of each, of which it only sees the bits in
    /// `mask`.
    #[target_feature(enable = "avx2")]
    #[inline]
    fn run(
        chunk: &[u8],
        starts: Ends,
        mask: u8,
        step: impl Fn(__m256i, __m256i) -> __m256i,
    ) -> Ends {
        let words = chunk.as_chunks::<WORD>().0;
        let stretch = words.len() / STREAMS;
        let stretches: [&[[u8; WORD]]; STREAMS] =
            std::array::from_fn(|k| &words[k * stretch..][..stretch]);
        let mask = _mm256_set1_epi8(mask as i8);
        // Byte `t` of both words in half a vector, spread over the eight trials of its stretch.
        let spread: [__m256i; WORD] = std::array::from_fn(|t| table(|i| t as u8 + (i & 8)));
        let mut trials: [__m256i; VECTORS] = std::array::from_fn(|v| {
            // SAFETY: the starts of `PER_VECTOR` stretches fill a vector.
            unsafe { _mm256_loadu_si256(starts.as_ptr().add(v * PER_VECTOR).cast()) }
        });
        // The next word of every stretch, in order.
        let inputs = |w: usize| -> [__m256i; VECTORS] {
            std::array::from_fn(|v| {
                let word = |k: usize| i64::from_le_bytes(stretches[v * PER_VECTOR + k][w]);
                let words = _mm256_set_epi64x(word(3), word(2), word(1), word(0));
                _mm256_and_si256(words, mask)
            })
        };
        for w in 0..stretch {
            let inputs = inputs(w);
            for byte in spread {
                for (trials, input) in trials.iter_mut().zip(inputs) {
                    *trials = step(*trials, _mm256_shuffle_epi8(input, byte));
                }
            }
        }
        let mut ends = [[0; 8]; STREAMS];
        for (v, trials) in trials.into_iter().enumerate() {
            // SAFETY: as above.
            unsafe { _mm256_storeu_si256(ends.as_mut_ptr().add(v * PER_VECTOR).cast(), trials) };
        }
        ends
    }

    /// A lookup table by nibble, the same in both halves of the vector.
    #[target_feature(enable = "avx2")]
    #[inline]
    fn table(entry: impl Fn(u8) -> u8) -> __m256i {
        let entries: [u8; 16] = std::array::from_fn(|i| entry(i as u8));
        // SAFETY: the entries fill half a vector.
        _mm256_broadcastsi128_si256(unsafe { _mm_loadu_si128(entries.as_ptr().cast()) })
    }
}

#[cfg(not(target_arch = "x86_64"))]
mod trials {
    use super::{Ends, Starts};

    #[derive(Clone, Copy)]
    pub(super) enum Trials {}

    impl Trials {
        pub(super) fn detect() -> Option<Self> {
            None
        }

        pub(super) fn low_nibble(self, _: &[u8]) -> Ends {
            match self {}
        }

        pub(super) fn high_nibble(self, _: &[u8], _: Starts) -> Ends {
            match self {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blocks::{Block, Pool, feed};
    use crate::memory::{BufferSource, MemorySource};

    fn noise(len: usize) -> Vec<u8> {
        let mut rng = 0x0DDB_1A5E_5BAD_5EEDu64;
        (0..len)
            .map(|i| {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                // Constant runs of both kinds padding comes in, next to random code. The zeros are long
                // enough to fill whole blocks.
                match i {
                    400_000..700_000 => 0,
                    _ if i / 5000 % 3 == 0 => 0xCC,
                    _ => rng as u8,
                }
            })
            .collect()
    }

    /// The hash of ranges of `source`, given by address and length. `None` where it is left to the serial
    /// loop.
    fn hashed<S: MemorySource>(
        seed: u64,
        source: &S,
        ranges: &[(usize, usize)],
    ) -> Option<(u64, u64)> {
        let pool = Pool::default();
        let hasher = ChunkHasher::new(seed, ranges.iter().map(|&(_, len)| len))?;
        let blocks: Vec<Block> = ranges
            .iter()
            .flat_map(|&(base, len)| {
                (0..len).step_by(BLOCK).map(move |at| Block {
                    base: base + at,
                    len: BLOCK.min(len - at),
                })
            })
            .collect();
        assert_eq!(blocks.len(), hasher.blocks());
        feed(source, S::view, &blocks, &pool, None, &hasher);
        Some(hasher.finish())
    }

    #[test]
    fn serial_hash_matches_the_published_test_vectors() {
        assert_eq!(serial(OFFSET, b""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(serial(OFFSET, b"a"), 0xaf63_dc4c_8601_ec8c);
        assert_eq!(serial(OFFSET, b"foobar"), 0x8594_4171_f739_67e8);
    }

    #[test]
    fn ranges_hash_like_their_bytes_in_a_row() {
        const LEN: usize = 3_000_001;
        let bytes = noise(LEN);
        let source = BufferSource::new(0, bytes.clone());
        for ranges in [
            &[(0, LEN)][..],
            &[],
            &[(5, 0), (5, 1), (6, 63), (100, 64), (200, 65), (77, 0)],
            &[(1, BLOCK), (3, BLOCK + 1), (7, 3 * BLOCK - 1), (9, 500_000)],
            &[(2_000_000, 1_000_000), (390_000, 320_000), (0, 100)],
        ] {
            let mut row = Vec::new();
            for &(at, len) in ranges {
                row.extend_from_slice(&bytes[at..at + len]);
            }
            for seed in [OFFSET, 0, u64::MAX] {
                let Some(hash) = hashed(seed, &source, ranges) else {
                    return;
                };
                assert_eq!(hash, (serial(seed, &row), row.len() as u64), "{ranges:?}");
            }
        }
    }

    #[test]
    fn every_low_byte_can_be_continued_from() {
        let bytes = noise(300_100);
        let source = BufferSource::new(0, bytes.clone());
        for low in 0..=u64::from(u8::MAX) {
            let Some((hash, _)) = hashed(low, &source, &[(0, bytes.len())]) else {
                return;
            };
            assert_eq!(hash, serial(low, &bytes), "{low:#x}");
        }
    }

    // Lends nothing and cannot read one byte.
    struct Holey(Vec<u8>, usize);

    impl MemorySource for Holey {
        fn read_into(&self, address: usize, buf: &mut [u8]) -> std::io::Result<usize> {
            let end = if address <= self.1 {
                self.1
            } else {
                self.0.len()
            };
            let read = buf.len().min(end.saturating_sub(address));
            buf[..read].copy_from_slice(&self.0[address..address + read]);
            Ok(read)
        }
    }

    #[test]
    fn a_range_counts_up_to_its_first_gap() {
        let bytes = noise(1_500_000);
        let (first, second) = ((10, 900_000), (900_100, 500_000));
        for hole in [
            10,
            11,
            10 + BLOCK - 1,
            10 + BLOCK,
            10 + BLOCK + 1,
            550_000,
            900_009,
            900_010,
            900_100,
            1_000_000,
        ] {
            let mut row = Vec::new();
            for (at, len) in [first, second] {
                let end = if (at..at + len).contains(&hole) {
                    hole
                } else {
                    at + len
                };
                row.extend_from_slice(&bytes[at..end]);
            }
            let source = Holey(bytes.clone(), hole);
            let Some(hash) = hashed(OFFSET, &source, &[first, second]) else {
                return;
            };
            assert_eq!(hash, (serial(OFFSET, &row), row.len() as u64), "{hole}");
        }
    }

    #[test]
    fn blocks_can_come_in_any_order() {
        const BLOCKS: usize = 12;
        let bytes = noise(BLOCKS * BLOCK - 5);
        let mut order: Vec<usize> = (0..BLOCKS).collect();
        for round in 0..BLOCKS {
            order.rotate_left(5);
            order.swap(round, BLOCKS - 1 - round);
            let Some(hasher) = ChunkHasher::new(OFFSET, [bytes.len()]) else {
                return;
            };
            rayon::scope(|scope| {
                for &index in &order {
                    let end = bytes.len().min((index + 1) * BLOCK);
                    hasher.visit(index, Bytes::Lent(&bytes[index * BLOCK..end]), scope);
                }
            });
            let expected = (serial(OFFSET, &bytes), bytes.len() as u64);
            assert_eq!(hasher.finish(), expected, "{order:?}");
        }
    }
}
