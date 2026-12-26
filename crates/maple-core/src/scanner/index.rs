use super::{CODE_BYTE_WEIGHT, CompiledPattern, matches_at};

#[cfg(target_arch = "x86_64")]
use super::{LANE, each_match, has_avx2, verify_avx2};

/// A multi-pattern index that scans a buffer once for many patterns instead of rescanning it per
/// pattern, so the work grows with the buffer plus the matches, not with the buffer times the pattern
/// count. The reported matches are exactly those of running [`super::find_all`] per pattern.
///
/// With AVX2, each pattern is represented by a four-byte fingerprint taken where its bytes are rarest
/// in code, and patterns with similar fingerprints share one of sixteen buckets. Byte shuffles used as
/// nibble lookups then test 32 positions against every bucket at once. A position some bucket accepts
/// is looked up by the exact bytes found there, which leaves only patterns that really start that way.
pub struct ScannerIndex<'a> {
    plan: Plan<'a>,
}

enum Plan<'a> {
    #[cfg(target_arch = "x86_64")]
    Vector {
        singles: Vec<(usize, &'a CompiledPattern)>,
        sets: Vec<Fingerprints<'a>>,
    },
    Buckets(ByteBuckets<'a>),
}

// Beyond this many, the buckets of one set accept so much of the code that another pass is cheaper.
#[cfg(target_arch = "x86_64")]
const MAX_SET: usize = 1024;

impl<'a> ScannerIndex<'a> {
    #[must_use]
    pub fn build(patterns: impl Iterator<Item = (usize, &'a CompiledPattern)>) -> Self {
        Self::build_for(patterns, &CodeStats::default())
    }

    /// Build an index tuned to the code it will scan. Which byte sequences are rare depends on the
    /// build, and picking each pattern's rarest one by what the code really contains keeps common idioms
    /// from passing the filter. The reported matches do not depend on it.
    #[must_use]
    pub fn build_for(
        patterns: impl Iterator<Item = (usize, &'a CompiledPattern)>,
        stats: &CodeStats,
    ) -> Self {
        let patterns: Vec<_> = patterns.collect();
        #[cfg(target_arch = "x86_64")]
        if has_avx2() {
            // Patterns that can be looked up by their fingerprint are kept apart from those that cannot,
            // since one of the latter would otherwise have to be compared at every accepted position.
            let (keyed, loose): (Vec<_>, Vec<_>) = patterns
                .into_iter()
                .partition(|(_, pat)| Member::has_key(pat));
            let mut singles = Vec::new();
            let mut sets = Vec::new();
            for group in [keyed, loose] {
                match group[..] {
                    // Alone, a pattern is found just as fast by its own rarest bytes, without any tables.
                    [single] => singles.push(single),
                    _ => {
                        let packed = group.chunks(MAX_SET);
                        sets.extend(packed.map(|set| Fingerprints::build(set, stats)));
                    }
                }
            }
            let plan = Plan::Vector { singles, sets };
            return Self { plan };
        }
        let _ = stats;
        Self {
            plan: Plan::Buckets(ByteBuckets::build(&patterns)),
        }
    }

    /// Scan `haystack` once, calling `hit(pattern_idx, start)` for every match whose start is below
    /// `accept_len`. Matches arrive in no particular order across patterns.
    pub fn scan(&self, haystack: &[u8], accept_len: usize, mut hit: impl FnMut(usize, usize)) {
        match &self.plan {
            #[cfg(target_arch = "x86_64")]
            Plan::Vector { singles, sets } => {
                for &(idx, pat) in singles {
                    each_match(haystack, pat, 0, |start| {
                        if start >= accept_len {
                            return std::ops::ControlFlow::Break(());
                        }
                        hit(idx, start);
                        std::ops::ControlFlow::Continue(())
                    });
                }
                for set in sets {
                    // SAFETY: this plan is only built when AVX2 is available.
                    unsafe {
                        if set.halves == 1 {
                            set.scan::<1>(haystack, accept_len, &mut hit);
                        } else {
                            set.scan::<2>(haystack, accept_len, &mut hit);
                        }
                    }
                }
            }
            Plan::Buckets(buckets) => buckets.scan(haystack, accept_len, &mut hit),
        }
    }
}

/// How often bytes and byte pairs occur in a stretch of code, for judging how rare a sequence is in it.
pub struct CodeStats {
    pairs: Vec<u32>,
    firsts: Vec<u32>,
    shares: [f32; 256],
}

impl Default for CodeStats {
    fn default() -> Self {
        Self::of(&[])
    }
}

impl CodeStats {
    // The general byte weights count as this many observations, so what the sample missed is unlikely
    // rather than impossible.
    const PRIOR: f32 = 64.0;

    /// Count a few representative stretches of the code.
    #[must_use]
    pub fn of(sample: &[&[u8]]) -> Self {
        let general = |byte: usize| f32::from(CODE_BYTE_WEIGHT[byte]) / 65536.0;
        let mut pairs = vec![0u32; 1 << 16];
        for part in sample {
            for pair in part.windows(2) {
                pairs[usize::from(u16::from_be_bytes([pair[0], pair[1]]))] += 1;
            }
        }
        let firsts: Vec<u32> = pairs
            .as_chunks::<256>()
            .0
            .iter()
            .map(|row| row.iter().sum())
            .collect();
        let total: u32 = firsts.iter().sum();
        let shares = std::array::from_fn(|b| {
            (firsts[b] as f32 + Self::PRIOR * general(b)) / (total as f32 + Self::PRIOR)
        });
        Self {
            pairs,
            firsts,
            shares,
        }
    }

    fn share(&self, byte: u8) -> f32 {
        self.shares[usize::from(byte)]
    }

    /// The chance that `byte` follows `before`.
    fn after(&self, before: u8, byte: u8) -> f32 {
        let pair = self.pairs[usize::from(u16::from_be_bytes([before, byte]))] as f32;
        (pair + Self::PRIOR * self.share(byte))
            / (self.firsts[usize::from(before)] as f32 + Self::PRIOR)
    }

    /// The expected share of positions where the fixed bytes of `pat` in `[offset, offset + width)`
    /// occur.
    pub(crate) fn rate(&self, pat: &CompiledPattern, offset: usize, width: usize) -> f32 {
        let mut before = None;
        let mut rate = 1.0;
        for at in offset..offset + width {
            let byte = pat.fixed(at);
            if let Some(byte) = byte {
                rate *= before.map_or_else(|| self.share(byte), |b| self.after(b, byte));
            }
            before = byte;
        }
        rate
    }
}

/// The portable index: patterns bucketed by their rarest byte, each candidate rejected on a second
/// fixed byte before the full compare.
struct ByteBuckets<'a> {
    by_anchor: Vec<Vec<(usize, &'a CompiledPattern)>>,
}

impl<'a> ByteBuckets<'a> {
    fn build(patterns: &[(usize, &'a CompiledPattern)]) -> Self {
        let mut by_anchor: Vec<Vec<(usize, &'a CompiledPattern)>> = vec![Vec::new(); 256];
        for &(idx, pat) in patterns {
            by_anchor[pat.anchor.1 as usize].push((idx, pat));
        }
        Self { by_anchor }
    }

    fn scan(&self, haystack: &[u8], accept_len: usize, hit: &mut impl FnMut(usize, usize)) {
        for (pos, &byte) in haystack.iter().enumerate() {
            for &(idx, pat) in &self.by_anchor[byte as usize] {
                let Some(start) = pos.checked_sub(pat.anchor.0) else {
                    continue;
                };
                if start >= accept_len || start + pat.len() > haystack.len() {
                    continue;
                }
                if pat
                    .secondary
                    .is_none_or(|(at, b)| haystack[start + at] == b)
                    && matches_at(&pat.bytes, &pat.mask, haystack, start)
                {
                    hit(idx, start);
                }
            }
        }
    }
}

#[cfg(target_arch = "x86_64")]
const WIDTH: usize = 4;
#[cfg(target_arch = "x86_64")]
const BUCKETS: usize = 16;
// Windows considered per pattern when packing buckets.
#[cfg(target_arch = "x86_64")]
const WINDOW_CHOICES: usize = 6;
// Fingerprint bytes that select a table slot, so a pattern can only be looked up if it has this many
// fixed bytes in a row somewhere.
#[cfg(target_arch = "x86_64")]
const KEY: usize = 3;
#[cfg(target_arch = "x86_64")]
const SLOT_BITS: u32 = 12;
// Bytes compared at the fingerprint before the full pattern is.
#[cfg(target_arch = "x86_64")]
const WINDOW: usize = 8;

#[cfg(target_arch = "x86_64")]
#[repr(C, align(32))]
#[derive(Clone, Copy)]
struct Table([u8; LANE]);

/// A pattern as seen from its fingerprint: the first [`WINDOW`] bytes there, wildcards masked out.
#[cfg(target_arch = "x86_64")]
#[derive(Clone, Copy)]
struct Member<'a> {
    value: u64,
    mask: u64,
    idx: usize,
    offset: usize,
    pat: &'a CompiledPattern,
}

#[cfg(target_arch = "x86_64")]
impl<'a> Member<'a> {
    fn keyed_at(pat: &CompiledPattern, offset: usize) -> bool {
        (offset..offset + KEY).all(|at| pat.fixed(at).is_some())
    }

    fn has_key(pat: &CompiledPattern) -> bool {
        (0..pat.len()).any(|offset| Self::keyed_at(pat, offset))
    }

    fn new(idx: usize, pat: &'a CompiledPattern, offset: usize) -> Self {
        let byte = |k: usize| pat.fixed(offset + k);
        let value: [u8; WINDOW] = std::array::from_fn(|k| byte(k).unwrap_or(0));
        let mask: [u8; WINDOW] = std::array::from_fn(|k| if byte(k).is_some() { 0xFF } else { 0 });
        Self {
            value: u64::from_le_bytes(value),
            mask: u64::from_le_bytes(mask),
            idx,
            offset,
            pat,
        }
    }
}

#[cfg(target_arch = "x86_64")]
fn slot_of(window: u64) -> usize {
    let key = window as u32 & ((1 << (8 * KEY)) - 1);
    (key.wrapping_mul(0x9E37_79B1) >> (32 - SLOT_BITS)) as usize
}

/// What one bucket accepts at one fingerprint position: any byte whose low nibble is in `lo` and whose
/// high nibble is in `hi`. The sums make the effect of accepting one more byte a constant-time question.
#[cfg(target_arch = "x86_64")]
#[derive(Clone, Copy)]
struct Accepts {
    lo: u16,
    hi: u16,
    // The share of code bytes accepted.
    share: f32,
    // The share of bytes with a given low nibble and an accepted high one, and the reverse.
    by_lo: [f32; 16],
    by_hi: [f32; 16],
}

#[cfg(target_arch = "x86_64")]
impl Accepts {
    const NOTHING: Self = Self {
        lo: 0,
        hi: 0,
        share: 0.0,
        by_lo: [0.0; 16],
        by_hi: [0.0; 16],
    };

    // The share once `byte` is accepted as well; `None` stands for a wildcard, which accepts them all.
    fn share_with(&self, byte: Option<u8>, stats: &CodeStats) -> f32 {
        let Some(byte) = byte else { return 1.0 };
        let (lo, hi) = (usize::from(byte & 0x0F), usize::from(byte >> 4));
        let (new_lo, new_hi) = (self.lo >> lo & 1 == 0, self.hi >> hi & 1 == 0);
        let mut share = self.share;
        if new_lo {
            share += self.by_lo[lo];
        }
        if new_hi {
            share += self.by_hi[hi];
        }
        if new_lo && new_hi {
            share += stats.share(byte);
        }
        share
    }

    fn accept(&mut self, byte: Option<u8>, stats: &CodeStats) {
        self.share = self.share_with(byte, stats);
        let (lo, hi) = match byte {
            Some(byte) => (1 << (byte & 0x0F), 1 << (byte >> 4)),
            None => (u16::MAX, u16::MAX),
        };
        for n in 0..16u8 {
            if lo & !self.lo & 1 << n != 0 {
                for (other, sum) in (0u8..).zip(&mut self.by_hi) {
                    *sum += stats.share(other << 4 | n);
                }
            }
            if hi & !self.hi & 1 << n != 0 {
                for (other, sum) in (0u8..).zip(&mut self.by_lo) {
                    *sum += stats.share(n << 4 | other);
                }
            }
        }
        self.lo |= lo;
        self.hi |= hi;
    }
}

#[cfg(target_arch = "x86_64")]
struct Fingerprints<'a> {
    lo: [[Table; 2]; WIDTH],
    hi: [[Table; 2]; WIDTH],
    // Eight buckets fit one result vector; a second is only computed when more are in use.
    halves: usize,
    // `members[slots[s]..slots[s + 1]]` are the patterns whose key falls into slot `s`. Without keys
    // every member is a candidate wherever a position is accepted.
    slots: Option<Box<[u16; (1 << SLOT_BITS) + 1]>>,
    members: Vec<Member<'a>>,
}

#[cfg(target_arch = "x86_64")]
impl<'a> Fingerprints<'a> {
    fn build(patterns: &[(usize, &'a CompiledPattern)], stats: &CodeStats) -> Self {
        let keyed = patterns.iter().all(|(_, pat)| Member::has_key(pat));
        // Each pattern's few rarest windows, by how often the code would really contain them.
        let mut choices: Vec<_> = patterns
            .iter()
            .map(|&(idx, pat)| {
                let mut windows: Vec<(f32, usize)> = (0..pat.len())
                    .filter(|&offset| !keyed || Member::keyed_at(pat, offset))
                    .map(|offset| (stats.rate(pat, offset, WIDTH), offset))
                    .collect();
                windows.sort_unstable_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));
                windows.truncate(WINDOW_CHOICES);
                (idx, pat, windows)
            })
            .collect();
        // The noisiest patterns claim buckets first, so the quiet ones can avoid joining them.
        choices.sort_by(|a, b| b.2[0].0.total_cmp(&a.2[0].0));

        let mut buckets = vec![
            [Accepts::NOTHING; WIDTH];
            if patterns.len() <= BUCKETS / 2 {
                BUCKETS / 2
            } else {
                BUCKETS
            }
        ];
        let mut members: Vec<Member<'a>> = Vec::with_capacity(choices.len());
        for (idx, pat, windows) in choices {
            // A window costs what it occurs, each time a compare, plus what accepting it makes its bucket
            // pass by accident.
            let (_, offset, bucket) = windows
                .iter()
                .flat_map(|&(rate, offset)| {
                    let bytes: [_; WIDTH] = std::array::from_fn(|m| pat.fixed(offset + m));
                    buckets.iter().enumerate().map(move |(b, bucket)| {
                        let before: f32 = bucket.iter().map(|at| at.share).product();
                        let after: f32 = bucket
                            .iter()
                            .zip(bytes)
                            .map(|(at, byte)| at.share_with(byte, stats))
                            .product();
                        (after - before + 4.0 * rate, offset, b)
                    })
                })
                .min_by(|a, b| a.0.total_cmp(&b.0))
                .expect("a compiled pattern has at least one window");
            for (m, at) in buckets[bucket].iter_mut().enumerate() {
                at.accept(pat.fixed(offset + m), stats);
            }
            members.push(Member::new(idx, pat, offset));
        }
        let (lo, hi) = Self::tables(&buckets);

        let slots = keyed.then(|| {
            members.sort_by_key(|member| slot_of(member.value));
            let mut slots = Box::new([0u16; (1 << SLOT_BITS) + 1]);
            for member in &members {
                slots[slot_of(member.value) + 1] += 1;
            }
            for s in 1..slots.len() {
                slots[s] += slots[s - 1];
            }
            slots
        });
        Self {
            lo,
            hi,
            halves: buckets.len() / 8,
            slots,
            members,
        }
    }

    /// Lay the buckets out as shuffle tables: entry `n` of a table has bit `b` set when bucket `b`
    /// accepts nibble `n` at that position.
    fn tables(buckets: &[[Accepts; WIDTH]]) -> ([[Table; 2]; WIDTH], [[Table; 2]; WIDTH]) {
        let mut lo = [[Table([0; LANE]); 2]; WIDTH];
        let mut hi = [[Table([0; LANE]); 2]; WIDTH];
        for (b, bucket) in buckets.iter().enumerate() {
            let (half, bit) = (b / 8, 1u8 << (b % 8));
            for (m, at) in bucket.iter().enumerate() {
                for nibble in 0..16 {
                    // The shuffle looks up each 128-bit half separately, so the table is repeated.
                    for lane in [0, 16] {
                        if at.lo >> nibble & 1 == 1 {
                            lo[m][half].0[lane + nibble] |= bit;
                        }
                        if at.hi >> nibble & 1 == 1 {
                            hi[m][half].0[lane + nibble] |= bit;
                        }
                    }
                }
            }
        }
        (lo, hi)
    }

    #[target_feature(enable = "avx2")]
    fn scan<const HALVES: usize>(
        &self,
        haystack: &[u8],
        accept_len: usize,
        hit: &mut impl FnMut(usize, usize),
    ) {
        // The last position of a block still needs a whole compare window behind it.
        const REACH: usize = LANE + WINDOW;
        let mut at = 0;
        while at + REACH <= haystack.len() {
            // SAFETY: `at + REACH` is in bounds.
            unsafe {
                let block = haystack.as_ptr().add(at);
                self.block::<HALVES>(block, at, haystack, accept_len, hit);
            }
            at += LANE;
        }
        // Fewer than REACH positions are left; run them from a zero-padded copy. A match that would
        // rely on the padding fails the bounds check against the real haystack.
        let mut tail = [0u8; 3 * LANE];
        let rest = &haystack[at..];
        tail[..rest.len()].copy_from_slice(rest);
        for k in (0..rest.len()).step_by(LANE) {
            // SAFETY: `k` is 0 or LANE, and `tail` holds LANE + REACH bytes and more.
            unsafe {
                let block = tail.as_ptr().add(k);
                self.block::<HALVES>(block, at + k, haystack, accept_len, hit);
            }
        }
    }

    /// Test the 32 positions starting at `block`, which mirrors `haystack[at..]`.
    ///
    /// # Safety
    /// `block` must be readable for `LANE + WINDOW` bytes.
    #[target_feature(enable = "avx2")]
    #[inline]
    unsafe fn block<const HALVES: usize>(
        &self,
        block: *const u8,
        at: usize,
        haystack: &[u8],
        accept_len: usize,
        hit: &mut impl FnMut(usize, usize),
    ) {
        use core::arch::x86_64::{
            _mm256_and_si256, _mm256_cmpeq_epi8, _mm256_load_si256, _mm256_loadu_si256,
            _mm256_movemask_epi8, _mm256_or_si256, _mm256_set1_epi8, _mm256_setzero_si256,
            _mm256_shuffle_epi8, _mm256_srli_epi16, _mm256_testz_si256,
        };
        let nibble = _mm256_set1_epi8(0x0F);
        let mut accepted = [_mm256_set1_epi8(-1); HALVES];
        for m in 0..WIDTH {
            // SAFETY: `m + LANE` is within the readable bytes, and the tables are aligned vectors.
            let bytes = unsafe { _mm256_loadu_si256(block.add(m).cast()) };
            let lo = _mm256_and_si256(bytes, nibble);
            let hi = _mm256_and_si256(_mm256_srli_epi16::<4>(bytes), nibble);
            for (half, set) in accepted.iter_mut().enumerate() {
                let (lo_table, hi_table) = unsafe {
                    (
                        _mm256_load_si256(self.lo[m][half].0.as_ptr().cast()),
                        _mm256_load_si256(self.hi[m][half].0.as_ptr().cast()),
                    )
                };
                let found = _mm256_and_si256(
                    _mm256_shuffle_epi8(lo_table, lo),
                    _mm256_shuffle_epi8(hi_table, hi),
                );
                *set = _mm256_and_si256(*set, found);
            }
        }
        let any = accepted
            .into_iter()
            .fold(_mm256_setzero_si256(), |a, b| _mm256_or_si256(a, b));
        if _mm256_testz_si256(any, any) == 1 {
            return;
        }

        let empty = _mm256_cmpeq_epi8(any, _mm256_setzero_si256());
        let mut spots = !(_mm256_movemask_epi8(empty) as u32);
        while spots != 0 {
            let k = spots.trailing_zeros() as usize;
            spots &= spots - 1;
            // SAFETY: `k < LANE`, so the window ends within the readable bytes.
            let window = unsafe { block.add(k).cast::<u64>().read_unaligned() };
            let range = self.slots.as_ref().map_or(0..self.members.len(), |slots| {
                let slot = slot_of(window);
                usize::from(slots[slot])..usize::from(slots[slot + 1])
            });
            for member in &self.members[range] {
                if window & member.mask != member.value {
                    continue;
                }
                let Some(start) = (at + k).checked_sub(member.offset) else {
                    continue;
                };
                if start < accept_len
                    && start + member.pat.len() <= haystack.len()
                    && verify_avx2(haystack, member.pat, start)
                {
                    hit(member.idx, start);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{XorShift, sig};
    use super::*;
    use crate::scanner::find_all;

    fn per_pattern(
        haystack: &[u8],
        pats: &[CompiledPattern],
        accept: usize,
    ) -> Vec<(usize, usize)> {
        let mut out: Vec<(usize, usize)> = pats
            .iter()
            .enumerate()
            .flat_map(|(i, p)| find_all(haystack, p).into_iter().map(move |s| (i, s)))
            .filter(|&(_, s)| s < accept)
            .collect();
        out.sort_unstable();
        out
    }

    // A tiny alphabet makes fingerprints collide and partial matches common, so every rejection path
    // runs; lengths and haystacks around the vector width cover the padded tail.
    #[test]
    fn every_plan_matches_per_pattern_search() {
        let mut rng = XorShift(0x05EE_D0F5_CA99_E5A1);
        for round in 0..1500 {
            let n = (rng.next_u64() % 300) as usize;
            let haystack: Vec<u8> = (0..n).map(|_| (rng.next_u64() % 5) as u8 * 0x24).collect();
            let count = [1usize, 2, 3, 4, 9, 40][round % 6];
            let pats: Vec<CompiledPattern> = (0..count)
                .map(|_| {
                    let len = (rng.next_u64() % 40) as usize + 1;
                    let bytes: Vec<u8> = (0..len)
                        .map(|_| (rng.next_u64() % 5) as u8 * 0x24)
                        .collect();
                    let mut mask: Vec<bool> =
                        (0..len).map(|_| rng.next_u64().is_multiple_of(3)).collect();
                    mask[(rng.next_u64() as usize) % len] = true;
                    CompiledPattern::new(&sig(&bytes, &mask)).unwrap()
                })
                .collect();
            let stats = if round % 2 == 0 {
                CodeStats::default()
            } else {
                CodeStats::of(&[&haystack])
            };
            let accept = (rng.next_u64() % 320) as usize;
            let expected = per_pattern(&haystack, &pats, accept);
            let refs: Vec<_> = pats.iter().enumerate().collect();
            let mut indexed = Vec::new();
            ScannerIndex::build_for(refs.iter().copied(), &stats).scan(
                &haystack,
                accept,
                |idx, start| indexed.push((idx, start)),
            );
            indexed.sort_unstable();
            assert_eq!(indexed, expected, "count={count} n={n} accept={accept}");
            let mut portable = Vec::new();
            ByteBuckets::build(&refs).scan(&haystack, accept, &mut |idx, start| {
                portable.push((idx, start));
            });
            portable.sort_unstable();
            assert_eq!(portable, expected, "portable count={count} n={n}");
        }
    }
}
