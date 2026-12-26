//! Finding the code that refers to an address. A `call`/`jmp rel32`, a RIP-relative `lea` and any other
//! RIP-relative operand all encode the distance from the end of their instruction, so one search over
//! 32-bit displacements covers them; the caller checks which instruction each one belongs to.

/// Hand every offset `q` in `code` to `hit` where the 4-byte displacement stored at `q`, applied from the
/// byte `trailing` past its own end, lands on `target`, for any `trailing` up to `slack`. `target` is
/// relative to the start of `code` and may lie outside it. Trailing bytes are an instruction's immediate:
/// zero for a branch or `lea`, up to four for a memory operand compared with or loaded from a constant.
/// Offsets arrive in ascending order.
pub(crate) fn displacements_to(
    code: &[u8],
    target: i64,
    slack: u32,
    mut hit: impl FnMut(usize, u32),
) {
    let count = (code.len() + 1).saturating_sub(4);
    #[cfg(target_arch = "x86_64")]
    let covered = if super::has_avx2() {
        // SAFETY: AVX2 support was just checked.
        unsafe { displacements_avx2(code, target, slack, &mut hit) }
    } else {
        0
    };
    #[cfg(not(target_arch = "x86_64"))]
    let covered = 0;
    for q in covered..count {
        if let Some(trailing) = trailing_at(code, q, target).filter(|&t| t <= slack) {
            hit(q, trailing);
        }
    }
}

// How many bytes past the displacement at `q` the instruction would have to end for it to reach
// `target`, when that is a small non-negative distance.
fn trailing_at(code: &[u8], q: usize, target: i64) -> Option<u32> {
    let disp = i32::from_le_bytes(code.get(q..q + 4)?.try_into().ok()?);
    u32::try_from(target - (q as i64 + 4 + i64::from(disp))).ok()
}

// Handles whole vectors and returns the first offset it did not cover.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
fn displacements_avx2(
    code: &[u8],
    target: i64,
    slack: u32,
    hit: &mut impl FnMut(usize, u32),
) -> usize {
    use core::arch::x86_64::{
        _mm256_castsi256_ps, _mm256_cmpeq_epi32, _mm256_loadu_si256, _mm256_min_epu32,
        _mm256_movemask_ps, _mm256_or_si256, _mm256_set1_epi32, _mm256_setr_epi32,
        _mm256_sub_epi32, _mm256_testz_si256,
    };
    const STEP: usize = 32;
    const LANES: usize = 8;
    // Displacements sit at any alignment, so four loads one byte apart cover all 32 offsets of a step.
    const PHASES: usize = 4;
    let limit = _mm256_set1_epi32(slack as i32);
    let step = _mm256_set1_epi32(STEP as i32);
    // `target - (q + 4)` for each lane's offset `q`, modulo 2^32: the displacement an instruction with
    // nothing behind it would need.
    let mut wanted: [_; PHASES] = std::array::from_fn(|phase| {
        let first = (target - 4 - phase as i64) as i32;
        _mm256_sub_epi32(
            _mm256_set1_epi32(first),
            _mm256_setr_epi32(0, 4, 8, 12, 16, 20, 24, 28),
        )
    });
    let mut at = 0;
    while at + STEP + PHASES - 1 <= code.len() {
        let mut close = [_mm256_set1_epi32(0); PHASES];
        for (phase, (out, want)) in close.iter_mut().zip(&wanted).enumerate() {
            // SAFETY: the furthest load ends at `at + PHASES - 1 + STEP`, checked by the loop.
            let disp = unsafe { _mm256_loadu_si256(code.as_ptr().add(at + phase).cast()) };
            let trailing = _mm256_sub_epi32(*want, disp);
            *out = _mm256_cmpeq_epi32(_mm256_min_epu32(trailing, limit), trailing);
        }
        let any = _mm256_or_si256(
            _mm256_or_si256(close[0], close[1]),
            _mm256_or_si256(close[2], close[3]),
        );
        if _mm256_testz_si256(any, any) == 0 {
            let lanes = close.map(|c| _mm256_movemask_ps(_mm256_castsi256_ps(c)));
            for k in 0..LANES {
                for (phase, bits) in lanes.iter().enumerate() {
                    let q = at + k * 4 + phase;
                    // The vector compare wraps at 2^32, so confirm at full width.
                    if bits >> k & 1 == 1
                        && let Some(trailing) = trailing_at(code, q, target)
                        && trailing <= slack
                    {
                        hit(q, trailing);
                    }
                }
            }
        }
        for want in &mut wanted {
            *want = _mm256_sub_epi32(*want, step);
        }
        at += STEP;
    }
    at
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::tests::XorShift;

    #[test]
    fn displacement_search_matches_a_direct_check_at_every_offset() {
        let mut rng = XorShift(0xD15_91AC_E3E7);
        for _ in 0..400 {
            let n = (rng.next_u64() % 400) as usize;
            let mut code: Vec<u8> = (0..n).map(|_| rng.next_u64() as u8).collect();
            let target = (rng.next_u64() % 0x4000) as i64 - 0x2000;
            let slack = (rng.next_u64() % 5) as u32;
            for _ in 0..n / 16 {
                let q = (rng.next_u64() as usize) % n;
                if q + 4 <= n {
                    let trailing = (rng.next_u64() % 7) as i64;
                    let disp = (target - (q as i64 + 4 + trailing)) as i32;
                    code[q..q + 4].copy_from_slice(&disp.to_le_bytes());
                }
            }
            let expected: Vec<(usize, u32)> = (0..(n + 1).saturating_sub(4))
                .filter_map(|q| trailing_at(&code, q, target).map(|t| (q, t)))
                .filter(|&(_, t)| t <= slack)
                .collect();
            let mut found = Vec::new();
            displacements_to(&code, target, slack, |q, t| found.push((q, t)));
            assert_eq!(found, expected, "n={n} target={target} slack={slack}");
        }
    }

    #[test]
    fn a_displacement_that_only_reaches_the_target_modulo_4g_is_not_reported() {
        let mut code = vec![0u8; 64];
        code[8..12].copy_from_slice(&(-16i32).to_le_bytes());
        let wrapped = 8 + 4 - 16 + (1i64 << 32);
        let mut found = Vec::new();
        displacements_to(&code, wrapped, 0, |q, _| found.push(q));
        assert!(found.is_empty());
    }
}
