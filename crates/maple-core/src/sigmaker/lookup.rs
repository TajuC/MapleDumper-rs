//! Batched searches of one image: where strings sit, which functions refer to them, and which functions
//! use a constant. Relocating by call-graph position asks these questions about hundreds of strings and
//! constants at once, and one pass over the image answers any number of them. Answers are remembered with
//! the image, since the same strings come up again for the next target.

use std::collections::BTreeSet;
use std::sync::Arc;

use super::constants::literal_of;
use super::identity::enclosing_function;
use super::types::ImageInput;
use crate::pattern::Arch;
use crate::scanner::refs::displacements_to;
use crate::scanner::{CompiledPattern, ScannerIndex};

/// The functions that refer to a string, by entry RVA. `None` when the string is absent or unused.
pub(super) type Referrers = Option<Arc<BTreeSet<usize>>>;

/// How a constant is used in the code.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub(super) struct ConstantUse {
    /// Its bytes occur exactly once.
    pub once: bool,
    /// The one function all occurrences lie in, if there is just one.
    pub function: Option<usize>,
}

/// Make sure the referrers of every one of `texts` are known, searching for the missing ones together.
pub(super) fn prime_strings<'t>(img: &ImageInput, texts: impl IntoIterator<Item = &'t str>) {
    let wanted: BTreeSet<&str> = texts.into_iter().collect();
    let missing: Vec<&str> = img.with_strings(|known| {
        let unknown = wanted.into_iter().filter(|text| !known.contains_key(*text));
        unknown.collect()
    });
    if missing.is_empty() {
        return;
    }
    let addresses = string_addresses(img, &missing);
    let placed: Vec<usize> = addresses.iter().flatten().copied().collect();
    let mut sites = reference_sites(img, &placed).into_iter();
    let found: Vec<Referrers> = addresses
        .iter()
        .map(|address| {
            address.as_ref()?;
            let functions: BTreeSet<usize> = sites
                .next()?
                .into_iter()
                .map(|site| enclosing_function(img, site))
                .collect();
            (!functions.is_empty()).then(|| Arc::new(functions))
        })
        .collect();
    img.with_strings(|known| {
        known.extend(missing.iter().map(|text| (*text).to_string()).zip(found));
    });
}

pub(super) fn functions_referencing(img: &ImageInput, text: &str) -> Referrers {
    prime_strings(img, [text]);
    img.with_strings(|known| known.get(text).cloned().flatten())
}

/// The address each text is first stored at: the first region that holds it, as ASCII if it does in that
/// region at all and as UTF-16 otherwise.
fn string_addresses(img: &ImageInput, texts: &[&str]) -> Vec<Option<usize>> {
    let needles: Vec<Option<CompiledPattern>> = texts
        .iter()
        .flat_map(|text| {
            let wide: Vec<u8> = text.bytes().flat_map(|b| [b, 0]).collect();
            [
                CompiledPattern::literal(text.as_bytes()),
                CompiledPattern::literal(&wide),
            ]
        })
        .collect();
    let mut out = vec![None; texts.len()];
    for region in &img.regions {
        // Only what this region has to answer for: texts no earlier region held.
        let open: Vec<(usize, &CompiledPattern)> = needles
            .iter()
            .enumerate()
            .filter(|(n, _)| out[n / 2].is_none())
            .filter_map(|(n, needle)| Some((n, needle.as_ref()?)))
            .collect();
        if open.is_empty() {
            break;
        }
        let longest = open
            .iter()
            .map(|(_, needle)| needle.len())
            .max()
            .unwrap_or(0);
        let index = ScannerIndex::build_for(open.into_iter(), img.code_stats());
        let parts = img.scan_region(region, longest, |base, bytes, accept| {
            let mut first: Vec<Option<usize>> = vec![None; needles.len()];
            index.scan(bytes, accept, |n, start| {
                let at = base + start;
                first[n] = Some(first[n].map_or(at, |known| known.min(at)));
            });
            first
        });
        let lowest = |n: usize| parts.iter().find_map(|first| first[n]);
        for (t, address) in out.iter_mut().enumerate().filter(|(_, a)| a.is_none()) {
            *address = lowest(2 * t).or_else(|| lowest(2 * t + 1));
        }
    }
    out
}

/// The RVAs of the code that refers to each of the absolute `addresses`, ascending. On x86 a reference is
/// the address itself wherever it is embedded, and the site is where it sits. On x64 it is a RIP-relative
/// `lea`, and the site is the instruction.
fn reference_sites(img: &ImageInput, addresses: &[usize]) -> Vec<Vec<usize>> {
    let mut out = vec![Vec::new(); addresses.len()];
    let parts: Vec<Vec<(usize, usize)>> = match img.arch {
        Arch::X86 => {
            let needles: Vec<CompiledPattern> = addresses
                .iter()
                .filter_map(|&address| CompiledPattern::literal(&(address as u32).to_le_bytes()))
                .collect();
            let index = ScannerIndex::build_for(needles.iter().enumerate(), img.code_stats());
            img.scan_code(4, |rva, bytes, accept| {
                let mut found = Vec::new();
                index.scan(bytes, accept, |n, start| found.push((n, rva + start)));
                found.sort_unstable();
                found
            })
        }
        Arch::X64 if addresses.len() == 1 => img.scan_code(6, |rva, bytes, accept| {
            let mut found = Vec::new();
            let target = addresses[0] as i64 - (img.base + rva) as i64;
            displacements_to(bytes, target, 0, |operand, _| {
                if let Some(start) = operand.checked_sub(3)
                    && start < accept
                    && is_rip_lea(&bytes[start..])
                {
                    found.push((0, rva + start));
                }
            });
            found
        }),
        Arch::X64 => {
            let by_address: std::collections::HashMap<usize, Vec<usize>> = addresses
                .iter()
                .enumerate()
                .fold(Default::default(), |mut map, (n, &address)| {
                    map.entry(address).or_default().push(n);
                    map
                });
            img.scan_code(6, |rva, bytes, accept| {
                let mut found = Vec::new();
                for (start, lea) in bytes.windows(7).enumerate().take(accept) {
                    if !is_rip_lea(lea) {
                        continue;
                    }
                    let disp = i32::from_le_bytes([lea[3], lea[4], lea[5], lea[6]]);
                    let end = img.base + rva + start + 7;
                    let target = end.checked_add_signed(disp as isize);
                    if let Some(users) = target.and_then(|t| by_address.get(&t)) {
                        found.extend(users.iter().map(|&n| (n, rva + start)));
                    }
                }
                found
            })
        }
    };
    for (n, site) in parts.into_iter().flatten() {
        out[n].push(site);
    }
    out
}

// `lea r64, [rip+disp32]` into any register.
fn is_rip_lea(code: &[u8]) -> bool {
    matches!(code, [rex, 0x8D, modrm, ..] if rex & 0xFB == 0x48 && modrm & 0xC7 == 0x05)
}

/// How each constant is used, searching for the ones not asked about before together.
pub(super) fn constant_uses(img: &ImageInput, values: &[u64]) -> Vec<ConstantUse> {
    #[derive(Clone, Copy, Default)]
    struct Tally {
        count: usize,
        function: Option<usize>,
        split: bool,
    }
    impl Tally {
        fn add(&mut self, count: usize, function: Option<usize>, split: bool) {
            self.count += count;
            self.split |= split || (self.function.is_some() && self.function != function);
            self.function = self.function.or(function);
        }
    }

    let missing: Vec<u64> = img.with_constants(|known| {
        let unknown = values.iter().copied().filter(|v| !known.contains_key(v));
        unknown.collect::<BTreeSet<u64>>().into_iter().collect()
    });
    if !missing.is_empty() {
        let needles: Vec<CompiledPattern> = missing
            .iter()
            .filter_map(|&value| CompiledPattern::literal(&literal_of(value)))
            .collect();
        let index = ScannerIndex::build_for(needles.iter().enumerate(), img.code_stats());
        let parts = img.scan_code(8, |rva, bytes, accept| {
            let mut tallies = vec![Tally::default(); needles.len()];
            index.scan(bytes, accept, |n, start| {
                let tally = &mut tallies[n];
                if tally.split {
                    tally.count += 1;
                } else {
                    tally.add(1, Some(enclosing_function(img, rva + start)), false);
                }
            });
            tallies
        });
        let mut totals = vec![Tally::default(); needles.len()];
        for part in parts {
            for (total, tally) in totals.iter_mut().zip(part) {
                if tally.count > 0 {
                    total.add(tally.count, tally.function, tally.split);
                }
            }
        }
        img.with_constants(|known| {
            known.extend(
                missing
                    .iter()
                    .copied()
                    .zip(totals.iter().map(|t| ConstantUse {
                        once: t.count == 1,
                        function: t.function.filter(|_| !t.split),
                    })),
            );
        });
    }
    img.with_constants(|known| values.iter().map(|v| known[v]).collect())
}
