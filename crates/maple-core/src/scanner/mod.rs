//! Masked byte matching. One pattern is matched by comparing its two rarest fixed bytes across a whole
//! vector of positions at once; a set of patterns goes through [`ScannerIndex`], which tests every
//! pattern in a single pass. Both report exactly the matches the scalar reference does.

use crate::pattern::Signature;
use std::ops::ControlFlow;

mod index;
pub(crate) mod refs;

pub use index::{CodeStats, ScannerIndex};

#[cfg(target_arch = "x86_64")]
const LANE: usize = 32;

// Occurrences of each byte per 64 KiB of code, measured over 211 MB of x86 and x64 client `.text`
// (both weighted equally). Anchors are chosen by it, so a pattern's vector compare lands on the bytes
// that really are rare in code: 0x24, 0x8D and 0x01 look innocuous but each make up over 1% of it.
#[rustfmt::skip]
const CODE_BYTE_WEIGHT: [u16; 256] = [
    6749, 1002, 482, 503, 621, 324, 244, 206, 824, 139, 222, 190, 349, 250, 95, 845,
    478, 164, 110, 71, 220, 381, 74, 90, 290, 95, 66, 85, 154, 79, 81, 103,
    378, 47, 46, 52, 1770, 81, 44, 51, 225, 62, 51, 108, 101, 44, 37, 40,
    247, 44, 59, 434, 97, 49, 39, 37, 177, 117, 40, 331, 103, 90, 42, 41,
    362, 423, 117, 124, 743, 620, 119, 89, 3101, 284, 59, 65, 647, 602, 72, 59,
    829, 279, 173, 158, 236, 191, 216, 209, 146, 123, 35, 98, 205, 149, 148, 143,
    146, 33, 34, 50, 188, 92, 392, 38, 328, 45, 291, 51, 129, 46, 44, 42,
    156, 37, 50, 54, 810, 472, 54, 59, 150, 64, 33, 45, 175, 204, 66, 73,
    254, 153, 41, 937, 437, 908, 95, 74, 222, 1344, 150, 3121, 162, 1739, 113, 56,
    394, 42, 36, 42, 99, 77, 55, 109, 166, 43, 36, 33, 83, 42, 42, 41,
    109, 74, 30, 124, 63, 55, 30, 35, 100, 32, 39, 33, 60, 39, 46, 90,
    114, 50, 39, 47, 77, 51, 132, 93, 194, 203, 115, 49, 84, 64, 83, 158,
    810, 396, 193, 329, 337, 74, 419, 412, 334, 345, 67, 132, 1732, 58, 148, 135,
    202, 116, 176, 73, 81, 51, 72, 92, 146, 75, 55, 117, 112, 52, 44, 51,
    141, 73, 43, 40, 86, 38, 42, 43, 1662, 509, 76, 315, 225, 53, 43, 48,
    302, 87, 110, 86, 127, 51, 138, 100, 231, 144, 142, 106, 411, 167, 210, 2649,
];

#[cfg(target_arch = "x86_64")]
#[repr(C, align(32))]
#[derive(Clone)]
struct Lane {
    value: [u8; LANE],
    mask: [u8; LANE],
}

#[cfg(target_arch = "x86_64")]
impl Lane {
    fn all_of(signature: &Signature) -> Vec<Self> {
        let lanes = signature
            .bytes
            .chunks(LANE)
            .zip(signature.mask.chunks(LANE));
        lanes
            .map(|(bytes, mask)| {
                let mut lane = Self {
                    value: [0; LANE],
                    mask: [0; LANE],
                };
                for (k, (&byte, _)) in bytes.iter().zip(mask).enumerate().filter(|(_, (_, m))| **m)
                {
                    lane.value[k] = byte;
                    lane.mask[k] = 0xFF;
                }
                lane
            })
            .collect()
    }
}

pub struct CompiledPattern {
    bytes: Vec<u8>,
    mask: Vec<bool>,
    // A compiled pattern always has at least one fixed byte (an all-wildcard signature makes `new`
    // return `None`), so the anchor is non-optional and the scan paths never branch on its absence.
    anchor: (usize, u8),
    secondary: Option<(usize, u8)>,
    // The pattern as value and mask vectors, wildcards zeroed in both, padded to whole lanes.
    #[cfg(target_arch = "x86_64")]
    lanes: Vec<Lane>,
}

impl CompiledPattern {
    #[must_use]
    pub fn new(signature: &Signature) -> Option<Self> {
        if signature.is_empty() {
            return None;
        }
        let fixed = |skip: Option<usize>| {
            signature
                .mask
                .iter()
                .enumerate()
                .filter(|&(_, &significant)| significant)
                .filter(|&(i, _)| Some(i) != skip)
                .map(|(i, _)| (i, signature.bytes[i]))
                .min_by_key(|&(_, byte)| CODE_BYTE_WEIGHT[byte as usize])
        };
        let anchor = fixed(None)?;
        let secondary = fixed(Some(anchor.0));
        Some(Self {
            bytes: signature.bytes.clone(),
            mask: signature.mask.clone(),
            anchor,
            secondary,
            #[cfg(target_arch = "x86_64")]
            lanes: Lane::all_of(signature),
        })
    }

    /// Compile a literal byte string, every byte significant. `None` when it is empty.
    #[must_use]
    pub(crate) fn literal(bytes: &[u8]) -> Option<Self> {
        Self::new(&Signature {
            bytes: bytes.to_vec(),
            mask: vec![true; bytes.len()],
        })
    }

    /// The byte at `at` when it is significant; `None` for a wildcard or past the end.
    fn fixed(&self, at: usize) -> Option<u8> {
        (self.mask.get(at) == Some(&true)).then(|| self.bytes[at])
    }

    /// How many leading bytes match at `start`, up to the first mismatch or the end of either side.
    #[must_use]
    pub(crate) fn matched_prefix(&self, haystack: &[u8], start: usize) -> usize {
        self.bytes
            .iter()
            .zip(&self.mask)
            .zip(&haystack[start..])
            .take_while(|&((byte, &significant), found)| !significant || found == byte)
            .count()
    }

    #[must_use]
    pub fn secondary_anchor(&self) -> Option<(usize, u8)> {
        self.secondary
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

#[must_use]
pub fn byte_frequency(b: u8) -> u32 {
    match b {
        0x00 => 1000,
        0xFF => 700,
        0x48 => 650,
        0xCC => 500,
        0x8B => 420,
        0x40 | 0x41 | 0x44 | 0x45 | 0x49 | 0x4C => 360,
        0x0F | 0x83 | 0x84 | 0x85 | 0x89 | 0xC0 | 0xE8 => 300,
        0x01 | 0x10 | 0x20 | 0x90 => 240,
        _ => 100,
    }
}

#[cfg(target_arch = "x86_64")]
fn has_avx2() -> bool {
    std::is_x86_feature_detected!("avx2")
}

#[inline]
fn matches_at(bytes: &[u8], mask: &[bool], haystack: &[u8], start: usize) -> bool {
    bytes
        .iter()
        .zip(mask)
        .zip(&haystack[start..])
        .all(|((&byte, &significant), &found)| !significant || found == byte)
}

/// Every match of `pat` in `haystack`, ascending.
#[must_use]
pub fn find_all(haystack: &[u8], pat: &CompiledPattern) -> Vec<usize> {
    let mut out = Vec::new();
    each_match(haystack, pat, 0, |start| {
        out.push(start);
        ControlFlow::Continue(())
    });
    out
}

/// Hand every match starting at or after `from` to `hit`, ascending, until it breaks. Stopping early is
/// what makes an "is it unique" question cheap: two matches already answer it.
pub(crate) fn each_match(
    haystack: &[u8],
    pat: &CompiledPattern,
    from: usize,
    mut hit: impl FnMut(usize) -> ControlFlow<()>,
) {
    let Some(starts) = (haystack.len() + 1).checked_sub(pat.len()) else {
        return;
    };
    #[cfg(target_arch = "x86_64")]
    if has_avx2() {
        // SAFETY: AVX2 support was just checked.
        let _ = unsafe { each_match_avx2(haystack, pat, from, starts, &mut hit) };
        return;
    }
    let _ = each_match_scalar(haystack, pat, from, starts, &mut hit);
}

fn each_match_scalar(
    haystack: &[u8],
    pat: &CompiledPattern,
    from: usize,
    starts: usize,
    hit: &mut impl FnMut(usize) -> ControlFlow<()>,
) -> ControlFlow<()> {
    let (anchor_pos, anchor_byte) = pat.anchor;
    for start in from..starts {
        if haystack[start + anchor_pos] == anchor_byte
            && matches_at(&pat.bytes, &pat.mask, haystack, start)
        {
            hit(start)?;
        }
    }
    ControlFlow::Continue(())
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
fn verify_avx2(haystack: &[u8], pat: &CompiledPattern, start: usize) -> bool {
    use core::arch::x86_64::{
        _mm256_load_si256, _mm256_loadu_si256, _mm256_testz_si256, _mm256_xor_si256,
    };
    // Near the end a whole lane may not fit, so the last few candidates are compared byte by byte.
    if start + pat.lanes.len() * LANE > haystack.len() {
        return matches_at(&pat.bytes, &pat.mask, haystack, start);
    }
    pat.lanes.iter().enumerate().all(|(k, lane)| {
        // SAFETY: the check above keeps `start + (k + 1) * LANE` inside `haystack`, and `Lane` is
        // 32-byte aligned with both arrays a full vector long.
        let (found, value, mask) = unsafe {
            (
                _mm256_loadu_si256(haystack.as_ptr().add(start + k * LANE).cast()),
                _mm256_load_si256(lane.value.as_ptr().cast()),
                _mm256_load_si256(lane.mask.as_ptr().cast()),
            )
        };
        _mm256_testz_si256(_mm256_xor_si256(found, value), mask) == 1
    })
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
fn each_match_avx2(
    haystack: &[u8],
    pat: &CompiledPattern,
    from: usize,
    starts: usize,
    hit: &mut impl FnMut(usize) -> ControlFlow<()>,
) -> ControlFlow<()> {
    use core::arch::x86_64::{
        _mm256_and_si256, _mm256_cmpeq_epi8, _mm256_loadu_si256, _mm256_movemask_epi8,
        _mm256_or_si256, _mm256_set1_epi8, _mm256_testz_si256,
    };
    const UNROLL: usize = 4;
    let first = pat.anchor;
    let second = pat.secondary.unwrap_or(first);
    let first_byte = _mm256_set1_epi8(first.1 as i8);
    let second_byte = _mm256_set1_epi8(second.1 as i8);
    // Bit k of the result is set when both anchor bytes sit where a match starting at `at + k` needs
    // them. Callers keep `at + LANE <= starts`, and an anchor offset is below the pattern length, so
    // `at + offset + LANE <= haystack.len()`.
    let candidates = |at: usize| {
        // SAFETY: in bounds by the argument above.
        let (a, b) = unsafe {
            let base = haystack.as_ptr().add(at);
            (
                _mm256_loadu_si256(base.add(first.0).cast()),
                _mm256_loadu_si256(base.add(second.0).cast()),
            )
        };
        _mm256_and_si256(
            _mm256_cmpeq_epi8(a, first_byte),
            _mm256_cmpeq_epi8(b, second_byte),
        )
    };
    let mut drain = |mut bits: u32, at: usize| {
        while bits != 0 {
            let start = at + bits.trailing_zeros() as usize;
            bits &= bits - 1;
            if verify_avx2(haystack, pat, start) {
                hit(start)?;
            }
        }
        ControlFlow::Continue(())
    };

    let mut at = from;
    while at + UNROLL * LANE <= starts {
        let blocks: [_; UNROLL] = [
            candidates(at),
            candidates(at + LANE),
            candidates(at + 2 * LANE),
            candidates(at + 3 * LANE),
        ];
        let any = _mm256_or_si256(
            _mm256_or_si256(blocks[0], blocks[1]),
            _mm256_or_si256(blocks[2], blocks[3]),
        );
        if _mm256_testz_si256(any, any) == 0 {
            for (k, block) in blocks.into_iter().enumerate() {
                drain(_mm256_movemask_epi8(block) as u32, at + k * LANE)?;
            }
        }
        at += UNROLL * LANE;
    }
    while at + LANE <= starts {
        drain(_mm256_movemask_epi8(candidates(at)) as u32, at)?;
        at += LANE;
    }
    for start in at..starts {
        if haystack[start + first.0] == first.1 && verify_avx2(haystack, pat, start) {
            hit(start)?;
        }
    }
    ControlFlow::Continue(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference(haystack: &[u8], sig: &Signature) -> Vec<usize> {
        let len = sig.bytes.len();
        let mut out = Vec::new();
        if len == 0 || haystack.len() < len {
            return out;
        }
        for start in 0..=haystack.len() - len {
            let mut ok = true;
            for (k, (&byte, &significant)) in sig.bytes.iter().zip(&sig.mask).enumerate() {
                if significant && haystack[start + k] != byte {
                    ok = false;
                    break;
                }
            }
            if ok {
                out.push(start);
            }
        }
        out
    }

    pub(super) fn sig(bytes: &[u8], mask: &[bool]) -> Signature {
        Signature {
            bytes: bytes.to_vec(),
            mask: mask.to_vec(),
        }
    }

    #[test]
    fn finds_single_known_offset() {
        let mut blob = vec![0u8; 256];
        blob[100..105].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0x12]);
        let s = sig(
            &[0xDE, 0xAD, 0x00, 0xEF, 0x12],
            &[true, true, false, true, true],
        );
        let cp = CompiledPattern::new(&s).unwrap();
        assert_eq!(find_all(&blob, &cp), vec![100]);
    }

    #[test]
    fn finds_multiple_offsets() {
        let mut blob = vec![0u8; 512];
        let needle = [0x11u8, 0x22, 0x33, 0x44];
        blob[10..14].copy_from_slice(&needle);
        blob[300..304].copy_from_slice(&needle);
        let s = sig(&needle, &[true, true, true, true]);
        let cp = CompiledPattern::new(&s).unwrap();
        assert_eq!(find_all(&blob, &cp), vec![10, 300]);
    }

    #[test]
    fn no_match_returns_empty() {
        let blob = vec![0xAAu8; 100];
        let s = sig(&[0x11, 0x22], &[true, true]);
        let cp = CompiledPattern::new(&s).unwrap();
        assert!(find_all(&blob, &cp).is_empty());
    }

    #[test]
    fn all_wildcard_is_rejected_at_compile() {
        let s = sig(&[0, 0, 0], &[false, false, false]);
        assert!(CompiledPattern::new(&s).is_none());
    }

    #[test]
    fn match_at_buffer_end() {
        let mut blob = vec![0u8; 64];
        blob[60..64].copy_from_slice(&[0xCA, 0xFE, 0xBA, 0xBE]);
        let s = sig(&[0xCA, 0xFE, 0xBA, 0xBE], &[true, true, true, true]);
        let cp = CompiledPattern::new(&s).unwrap();
        assert_eq!(find_all(&blob, &cp), vec![60]);
    }

    pub(super) struct XorShift(pub(super) u64);
    impl XorShift {
        pub(super) fn next_u64(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    #[test]
    fn avx2_matches_reference_on_random_inputs() {
        let mut rng = XorShift(0x9E37_79B9_7F4A_7C15);
        for _ in 0..2000 {
            let n = (rng.next_u64() % 400) as usize + 1;
            let haystack: Vec<u8> = (0..n).map(|_| (rng.next_u64() & 0x7) as u8).collect();
            let plen = (rng.next_u64() % 8) as usize + 1;
            let bytes: Vec<u8> = (0..plen).map(|_| (rng.next_u64() & 0x7) as u8).collect();
            let mask: Vec<bool> = (0..plen).map(|_| rng.next_u64() & 1 == 0).collect();
            let s = sig(&bytes, &mask);
            let Some(cp) = CompiledPattern::new(&s) else {
                continue; // all-wildcard is now rejected at compile
            };
            assert_eq!(find_all(&haystack, &cp), reference(&haystack, &s), "n={n}");
        }
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn forced_avx2_path_matches_reference_when_available() {
        // Call the AVX2 implementation directly (when the host supports it) so the SIMD path is
        // provably exercised, not silently replaced by the scalar fallback on a non-AVX2 runner
        // (the differential test above goes through find_all, which auto-selects). TEST-3.
        if !std::is_x86_feature_detected!("avx2") {
            return;
        }
        let mut rng = XorShift(0x0BAD_F00D_1234_5678);
        for _ in 0..2000 {
            let n = (rng.next_u64() % 400) as usize + 1;
            let haystack: Vec<u8> = (0..n).map(|_| (rng.next_u64() & 0x7) as u8).collect();
            let plen = (rng.next_u64() % 8) as usize + 1;
            let bytes: Vec<u8> = (0..plen).map(|_| (rng.next_u64() & 0x7) as u8).collect();
            let mut mask: Vec<bool> = (0..plen).map(|_| rng.next_u64() & 1 == 0).collect();
            mask[0] = true;
            let s = sig(&bytes, &mask);
            let cp = CompiledPattern::new(&s).unwrap();
            let mut avx2 = Vec::new();
            if let Some(starts) = (n + 1).checked_sub(cp.len()) {
                let mut push = |start| {
                    avx2.push(start);
                    ControlFlow::Continue(())
                };
                let _ = unsafe { each_match_avx2(&haystack, &cp, 0, starts, &mut push) };
            }
            assert_eq!(avx2, reference(&haystack, &s), "n={n}");
        }
    }

    #[test]
    fn scalar_matches_reference_on_random_inputs() {
        let mut rng = XorShift(0xDEAD_BEEF_CAFE_F00D);
        for _ in 0..2000 {
            let n = (rng.next_u64() % 400) as usize + 1;
            let haystack: Vec<u8> = (0..n).map(|_| (rng.next_u64() & 0x7) as u8).collect();
            let plen = (rng.next_u64() % 8) as usize + 1;
            let bytes: Vec<u8> = (0..plen).map(|_| (rng.next_u64() & 0x7) as u8).collect();
            let mut mask: Vec<bool> = (0..plen).map(|_| rng.next_u64() & 1 == 0).collect();
            mask[0] = true;
            let s = sig(&bytes, &mask);
            let cp = CompiledPattern::new(&s).unwrap();
            let mut scalar = Vec::new();
            if let Some(starts) = (n + 1).checked_sub(cp.len()) {
                let mut push = |start| {
                    scalar.push(start);
                    ControlFlow::Continue(())
                };
                let _ = each_match_scalar(&haystack, &cp, 0, starts, &mut push);
            }
            assert_eq!(scalar, reference(&haystack, &s), "n={n}");
        }
    }

    #[test]
    fn scanner_index_matches_per_pattern_find_all() {
        let mut rng = XorShift(0x1234_5678_9ABC_DEF0);
        for _ in 0..1000 {
            let n = (rng.next_u64() % 400) as usize + 1;
            let haystack: Vec<u8> = (0..n).map(|_| (rng.next_u64() & 0x7) as u8).collect();
            let count = (rng.next_u64() % 6) as usize + 1;
            let mut cps = Vec::new();
            for _ in 0..count {
                let plen = (rng.next_u64() % 8) as usize + 1;
                let bytes: Vec<u8> = (0..plen).map(|_| (rng.next_u64() & 0x7) as u8).collect();
                let mut mask: Vec<bool> = (0..plen).map(|_| rng.next_u64() & 1 == 0).collect();
                mask[0] = true;
                cps.push(CompiledPattern::new(&sig(&bytes, &mask)).unwrap());
            }
            let mut expected: Vec<(usize, usize)> = Vec::new();
            for (i, cp) in cps.iter().enumerate() {
                for off in find_all(&haystack, cp) {
                    expected.push((i, off));
                }
            }
            expected.sort_unstable();
            let index = ScannerIndex::build(cps.iter().enumerate());
            let mut actual: Vec<(usize, usize)> = Vec::new();
            index.scan(&haystack, n, |idx, start| actual.push((idx, start)));
            actual.sort_unstable();
            assert_eq!(actual, expected, "n={n}");
        }
    }

    #[test]
    fn secondary_anchor_is_a_distinct_fixed_byte() {
        let s = sig(&[0x48, 0x8B, 0x0D, 0x00], &[true, true, true, false]);
        let cp = CompiledPattern::new(&s).unwrap();
        let (ap, _) = cp.anchor;
        let (sp, sb) = cp.secondary_anchor().expect("a second fixed byte exists");
        assert_ne!(
            sp, ap,
            "secondary must sit at a different offset than the anchor"
        );
        assert!(cp.mask[sp], "secondary must land on a fixed byte");
        assert_eq!(cp.bytes[sp], sb);
    }

    #[test]
    fn single_fixed_byte_pattern_has_no_secondary() {
        let s = sig(&[0x48, 0x00, 0x00], &[true, false, false]);
        let cp = CompiledPattern::new(&s).unwrap();
        assert!(cp.secondary_anchor().is_none());
    }

    #[test]
    fn scanner_index_matches_when_patterns_share_an_anchor() {
        let mut rng = XorShift(0x0FEE_1DAD_5EED_C0DE);
        for _ in 0..1000 {
            let n = (rng.next_u64() % 400) as usize + 8;
            // A narrow byte alphabet plus a forced common anchor makes buckets collide, which is
            // the case the secondary pre-filter exists for.
            let haystack: Vec<u8> = (0..n)
                .map(|_| {
                    if rng.next_u64() & 3 == 0 {
                        0x48
                    } else {
                        (rng.next_u64() & 0x7) as u8
                    }
                })
                .collect();
            let count = (rng.next_u64() % 8) as usize + 4;
            let mut cps = Vec::new();
            for _ in 0..count {
                let plen = (rng.next_u64() % 6) as usize + 2;
                let mut bytes: Vec<u8> = (0..plen).map(|_| (rng.next_u64() & 0x7) as u8).collect();
                bytes[0] = 0x48;
                let mut mask: Vec<bool> = (0..plen).map(|_| rng.next_u64() & 1 == 0).collect();
                mask[0] = true;
                cps.push(CompiledPattern::new(&sig(&bytes, &mask)).unwrap());
            }
            let mut expected: Vec<(usize, usize)> = Vec::new();
            for (i, cp) in cps.iter().enumerate() {
                for off in find_all(&haystack, cp) {
                    expected.push((i, off));
                }
            }
            expected.sort_unstable();
            let index = ScannerIndex::build(cps.iter().enumerate());
            let mut actual: Vec<(usize, usize)> = Vec::new();
            index.scan(&haystack, n, |idx, start| actual.push((idx, start)));
            actual.sort_unstable();
            assert_eq!(actual, expected, "n={n}");
        }
    }
}
