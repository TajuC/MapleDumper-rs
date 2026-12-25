//! The byte-path: minting an exact, build-unique AOB signature from a function's own bytes. This is the
//! engine's primary path (the relocation anchors are the fallbacks when it cannot match enough builds):
//! decode a window, mask the operand and relocated bytes, grow it instruction by instruction until the
//! fixed-byte pattern is unique in every required build, then score the result. Extracted from the
//! orchestrator to keep mod.rs thin (Phase 9); like the relocation anchors it reads every helper and the
//! decode types from the parent module via `use super::*`.

use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

struct InstrMask {
    len: usize,
    fixed: Vec<bool>,
    operand: Vec<bool>,
    unsupported: Option<(usize, u8)>,
}

fn set_range(v: &mut [bool], start: usize, size: usize) {
    for b in v.iter_mut().skip(start).take(size) {
        *b = true;
    }
}

fn decode_masked(
    bytes: &[u8],
    arch: Arch,
    base: usize,
    rva: usize,
    reloc: Option<&dyn RelocLookup>,
    max_instrs: usize,
) -> Vec<InstrMask> {
    let ip = (base + rva) as u64;
    let mut decoder = Decoder::with_ip(bitness(arch), bytes, ip, DecoderOptions::NONE);
    let mut instr = Instruction::default();
    let mut out = Vec::new();
    while decoder.can_decode() && out.len() < max_instrs {
        decoder.decode_out(&mut instr);
        if instr.is_invalid() {
            break;
        }
        let len = instr.len();
        if len == 0 {
            break;
        }
        let co = decoder.get_constant_offsets(&instr);
        let mut operand = vec![false; len];
        if co.has_displacement() {
            set_range(
                &mut operand,
                co.displacement_offset(),
                co.displacement_size(),
            );
        }
        if co.has_immediate() {
            set_range(&mut operand, co.immediate_offset(), co.immediate_size());
        }
        if co.has_immediate2() {
            set_range(&mut operand, co.immediate_offset2(), co.immediate_size2());
        }
        let mut fixed: Vec<bool> = operand.iter().map(|&o| !o).collect();
        let mut unsupported: Option<(usize, u8)> = None;
        if let Some(reloc) = reloc {
            let instr_rva = (instr.ip() as usize) - base;
            for (k, f) in fixed.iter_mut().enumerate() {
                let rva = instr_rva + k;
                if let Some(kind) = reloc.reloc_kind_at(rva) {
                    *f = false; // a relocated byte is patched at load, so it can't stay fixed
                    if let RelocKind::Unsupported(t) = kind {
                        unsupported.get_or_insert((rva, t));
                    }
                }
            }
        }
        out.push(InstrMask {
            len,
            fixed,
            operand,
            unsupported,
        });
    }
    out
}

fn aob_of(bytes: &[u8], mask: &[bool]) -> String {
    Signature {
        bytes: bytes.to_vec(),
        mask: mask.to_vec(),
    }
    .to_aob()
}

/// A stretch of code to grow a signature from: every byte that could be in it, with the operand and
/// relocated ones masked, and the lengths worth trying. A signature of length `n` is the first `n` bytes.
pub(super) struct Window {
    rva: u64,
    suffix: Suffix,
    anchor: Anchor,
    bytes: Vec<u8>,
    fixed: Vec<bool>,
    operand: Vec<bool>,
    // The relocations that could still patch a byte kept fixed, as (rva, type), in address order.
    unsupported: Vec<(usize, u8)>,
    // In the order they are tried.
    lens: Vec<usize>,
    // `None` when nothing in the window is fixed, so no length can be searched for.
    pattern: Option<CompiledPattern>,
}

impl Window {
    pub(super) fn new(
        img: &ImageInput,
        rva: u64,
        suffix: Suffix,
        anchor: Anchor,
        seed_mask: Option<&[bool]>,
        opts: &SigOptions,
    ) -> Self {
        let bytes = read_at(img.source, img.base, rva as usize, opts.max_len + 16);
        let instrs = decode_masked(
            &bytes,
            img.arch,
            img.base,
            rva as usize,
            img.reloc,
            opts.max_len / 2 + 8,
        );
        let mut lens: Vec<usize> = seed_mask.iter().map(|m| m.len().min(bytes.len())).collect();
        let mut fixed = vec![true; bytes.len()];
        let mut operand = vec![false; bytes.len()];
        let mut end = 0;
        for im in &instrs {
            fixed[end..end + im.len].copy_from_slice(&im.fixed);
            operand[end..end + im.len].copy_from_slice(&im.operand);
            end += im.len;
            if end <= opts.max_len && !lens.contains(&end) {
                lens.push(end);
            }
        }
        for (f, keep) in fixed.iter_mut().zip(seed_mask.unwrap_or_default()) {
            *f &= keep;
        }
        lens.retain(|&len| fixed[..len].contains(&true));
        let pattern = CompiledPattern::new(&Signature {
            bytes: bytes.clone(),
            mask: fixed.clone(),
        });
        Self {
            rva,
            suffix,
            anchor,
            bytes,
            fixed,
            operand,
            unsupported: instrs.iter().filter_map(|im| im.unsupported).collect(),
            lens,
            pattern,
        }
    }

    fn prefix(&self, len: usize) -> Option<CompiledPattern> {
        CompiledPattern::new(&Signature {
            bytes: self.bytes[..len].to_vec(),
            mask: self.fixed[..len].to_vec(),
        })
    }

    fn unsupported_within(&self, len: usize) -> Option<(usize, u8)> {
        self.unsupported
            .iter()
            .copied()
            .find(|(rva, _)| rva.saturating_sub(self.rva as usize) < len)
    }

    /// The fixed bytes in the first `len`, and how many of them are opcode rather than operand bytes.
    fn count_fixed(&self, len: usize) -> (usize, usize) {
        let kept = self.fixed[..len].iter().zip(&self.operand);
        kept.filter(|(fixed, _)| **fixed)
            .fold((0, 0), |(n, meaningful), (_, &operand)| {
                (n + 1, meaningful + usize::from(!operand))
            })
    }
}

/// How far a window's prefix keeps matching in one build: at its longest match, and at the runner-up.
/// Prefixes are nested, so a longer one matches at a subset of the places a shorter one does, and these
/// two lengths settle uniqueness for every length at once.
#[derive(Clone, Copy, Default)]
struct Reach {
    best: usize,
    rva: u64,
    second: usize,
}

impl Reach {
    fn add(&mut self, len: usize, rva: u64) {
        if len > self.best {
            *self = Self {
                best: len,
                rva,
                second: self.best,
            };
        } else {
            self.second = self.second.max(len);
        }
    }

    /// This together with what was found after it.
    fn merge(self, later: &Self) -> Self {
        if later.best > self.best {
            Self {
                second: later.second.max(self.best),
                ..*later
            }
        } else {
            Self {
                second: self.second.max(later.best),
                ..self
            }
        }
    }

    /// Where the prefix of length `len` matches, if that is exactly one place.
    fn unique(&self, len: usize) -> Option<u64> {
        (self.second < len && len <= self.best).then_some(self.rva)
    }
}

/// For each window that has any, its lengths in ascending order up to the one to start searching from:
/// the shortest that a look at the code of `img` suggests is rare.
fn starting_lengths(img: &ImageInput, windows: &[Window]) -> Vec<(usize, Vec<usize>)> {
    const EXPECTED: f32 = 256.0;
    const SAMPLED: usize = 2;
    let stats = img.code_stats();
    let code_len: usize = img.code().iter().map(|(_, bytes)| bytes.len()).sum();
    let mut starts: Vec<(usize, &CompiledPattern, Vec<usize>, usize)> = windows
        .iter()
        .enumerate()
        .filter_map(|(w, window)| {
            let pattern = window.pattern.as_ref()?;
            let mut lens = window.lens.clone();
            lens.sort_unstable();
            let start = lens
                .iter()
                .position(|&len| stats.rate(pattern, 0, len) * code_len as f32 <= EXPECTED)
                .unwrap_or(lens.len().checked_sub(1)?);
            Some((w, pattern, lens, start))
        })
        .collect();
    // That estimate chains byte pairs together and misses longer idioms, such as the prologue every
    // function with an exception frame shares. Seeing how far the sample really matches does not.
    let prefixes: Vec<Option<CompiledPattern>> = starts
        .iter()
        .map(|(w, _, lens, start)| windows[*w].prefix(lens[*start]))
        .collect();
    let index = ScannerIndex::build_for(
        prefixes
            .iter()
            .enumerate()
            .filter_map(|(i, p)| Some((i, p.as_ref()?))),
        stats,
    );
    let mut matched: Vec<Vec<usize>> = vec![Vec::new(); starts.len()];
    for stretch in img.code_sample() {
        index.scan(stretch, stretch.len(), |i, at| {
            matched[i].push(starts[i].1.matched_prefix(stretch, at));
        });
    }
    for ((_, _, lens, start), matched) in starts.iter_mut().zip(matched) {
        while *start + 1 < lens.len()
            && matched.iter().filter(|&&len| len >= lens[*start]).count() > SAMPLED
        {
            *start += 1;
        }
        lens.truncate(*start + 1);
    }
    starts
        .into_iter()
        .map(|(w, _, lens, _)| (w, lens))
        .collect()
}

/// The reach of every window in every image, as `[image][window]`.
///
/// A search has to start from some prefix, and finds every place that matches at least that much. Too
/// short a prefix matches all over the code, so [`starting_lengths`] picks one expected to match rarely.
/// If a build has two matches or more, its runner-up is among them and every shorter prefix is ruled out
/// with it. Only when no build has a second match could a shorter prefix still be unique in all of them,
/// and then the search is repeated from further down.
fn reaches(images: &[&ImageInput], windows: &[Window]) -> Vec<Vec<Reach>> {
    let mut out = vec![vec![Reach::default(); windows.len()]; images.len()];
    let Some(first) = images.first() else {
        return out;
    };
    let stats = first.code_stats();
    // Each window with the lengths that could still turn out to be unique, ascending. The last one is
    // searched for next.
    let mut pending = starting_lengths(first, windows);
    let overlap = windows.iter().map(|w| w.bytes.len()).max().unwrap_or(0);
    while !pending.is_empty() {
        let prefixes: Vec<CompiledPattern> = pending
            .iter()
            .map(|(w, lens)| {
                let len = lens[lens.len() - 1];
                windows[*w]
                    .prefix(len)
                    .expect("only lengths with a fixed byte are kept")
            })
            .collect();
        let index = ScannerIndex::build_for(prefixes.iter().enumerate(), stats);
        for (img, reach) in images.iter().zip(&mut out) {
            // How often each window matched over the length of its longest signature. Twice means that none
            // of them can be unique, and there is no point in looking for more.
            let complete: Vec<AtomicUsize> = pending.iter().map(|_| AtomicUsize::new(0)).collect();
            let hopeless = |i: usize| complete[i].load(Ordering::Relaxed) > 1;
            let parts = img.scan_code(overlap, |rva, bytes, accept| {
                let mut found = vec![Reach::default(); pending.len()];
                if (0..pending.len()).all(hopeless) {
                    return found;
                }
                index.scan(bytes, accept, |i, start| {
                    if hopeless(i) {
                        return;
                    }
                    let window = &windows[pending[i].0];
                    let pattern = window.pattern.as_ref();
                    let len = pattern.map_or(0, |p| p.matched_prefix(bytes, start));
                    if window.lens.iter().all(|&longest| len >= longest) {
                        complete[i].fetch_add(1, Ordering::Relaxed);
                    }
                    found[i].add(len, (rva + start) as u64);
                });
                found
            });
            for (i, (w, _)) in pending.iter().enumerate() {
                let found = parts.iter().map(|part| &part[i]);
                reach[*w] = found.fold(Reach::default(), Reach::merge);
            }
        }
        pending.retain_mut(|(w, lens)| {
            let settled = lens.len() == 1 || out.iter().any(|reach| reach[*w].second > 0);
            lens.truncate(lens.len() / 2);
            !settled
        });
    }
    out
}

pub(super) fn mem_target(instr: &Instruction, arch: Arch) -> Option<usize> {
    if !(0..instr.op_count()).any(|i| instr.op_kind(i) == OpKind::Memory) {
        return None;
    }
    if instr.is_ip_rel_memory_operand() {
        return Some(instr.ip_rel_memory_address() as usize);
    }
    if matches!(arch, Arch::X86)
        && instr.memory_base() == Register::None
        && instr.memory_index() == Register::None
    {
        return Some(instr.memory_displacement64() as usize);
    }
    None
}

fn resolve_anchor(anchor: Anchor, img: &ImageInput, site: usize) -> Option<usize> {
    match anchor {
        Anchor::Direct => None,
        Anchor::Branch => {
            let bytes = read_at(img.source, img.base, site, 8);
            decode_rel_target(&bytes, img.base + site)
        }
        Anchor::Ptr { .. } => {
            let bytes = read_at(img.source, img.base, site, 16);
            let mut decoder = Decoder::with_ip(
                bitness(img.arch),
                &bytes,
                (img.base + site) as u64,
                DecoderOptions::NONE,
            );
            let mut instr = Instruction::default();
            decoder.decode_out(&mut instr);
            (!instr.is_invalid())
                .then(|| mem_target(&instr, img.arch))
                .flatten()
        }
    }
}

/// Mint a byte signature unique within a SINGLE build at `rva`, masking operand and relocated bytes
/// the same way the cross-build generator does, and growing the window instruction by instruction
/// until the pattern matches exactly once in that build. This is how a relocation fallback hands back
/// a usable AOB for a recompiled build: the original cross-build AOB no longer matches there, but once
/// the function has been relocated, its own bytes in that build still yield a fresh unique pattern.
/// `None` if no operand-masked window up to `opts.max_len` is unique (a function whose bytes recur, or
/// an unreadable site).
pub(super) fn single_build_aob(img: &ImageInput, rva: usize, opts: &SigOptions) -> Option<String> {
    single_build_aobs(img, &[rva], opts).pop().flatten()
}

/// [`single_build_aob`] for several addresses of one build, found in a single pass over its code.
pub(super) fn single_build_aobs(
    img: &ImageInput,
    rvas: &[usize],
    opts: &SigOptions,
) -> Vec<Option<String>> {
    let windows: Vec<Window> = rvas
        .iter()
        .map(|&rva| Window::new(img, rva as u64, Suffix::None, Anchor::Direct, None, opts))
        .collect();
    let reach = reaches(&[img], &windows).pop().unwrap_or_default();
    windows
        .iter()
        .zip(reach)
        .map(|(window, reach)| {
            let len = window.lens.iter().copied().find(|&len| {
                let (fixed, meaningful) = window.count_fixed(len);
                fixed >= opts.min_fixed
                    && meaningful > 0
                    && fixed as f64 / len as f64 >= opts.min_fixed_ratio
                    && reach.unique(len).is_some()
            })?;
            Some(aob_of(&window.bytes[..len], &window.fixed[..len]))
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn finalize(
    images: &[ImageInput],
    anchors: &[(usize, u64)],
    window: &Window,
    len: usize,
    any_packed: bool,
    opts: &SigOptions,
) -> SigCandidate {
    // The window matched every build on all of these bytes, so none has to be given up.
    let (bytes, fixed) = (&window.bytes[..len], &window.fixed[..len]);
    let anchor = window.anchor;
    let (fixed_n, meaningful) = window.count_fixed(len);
    let wild_n = len - fixed_n;
    let ratio = fixed_n as f64 / len as f64;
    let is_anchor = !matches!(anchor, Anchor::Direct);
    let mut per_version = Vec::new();
    let mut diags: Vec<Diag> = Vec::new();
    let mut all_code = true;
    let mut any_unresolved = false;
    let mut kinds: Vec<TargetKind> = Vec::new();
    // Callee identities for code targets, with the per_version row each belongs to, so cross-build
    // fingerprint similarity can be filled in after the per-build pass.
    let mut idents: Vec<FnIdentity> = Vec::new();
    let mut ident_pv: Vec<usize> = Vec::new();
    for &(idx, rva) in anchors {
        let img = &images[idx];
        let mut resolved_target_rva = None;
        let mut target_kind = None;
        if is_anchor {
            match resolve_anchor(anchor, img, rva as usize) {
                Some(target_abs) => {
                    match crate::domain::checked_rva(target_abs, img.base, img.size) {
                        Ok(rva_u64) => {
                            let target_rva = rva_u64 as usize;
                            let kind = img.classify(target_abs);
                            resolved_target_rva = Some(rva_u64);
                            target_kind = Some(kind);
                            kinds.push(kind);
                            if kind == TargetKind::Code {
                                idents.push(fn_identity(img, target_rva));
                                ident_pv.push(per_version.len());
                            } else {
                                all_code = false;
                                if matches!(anchor, Anchor::Branch) {
                                    diags.push(Diag::TargetNotCode {
                                        label: img.label.clone(),
                                        rva: target_rva,
                                    });
                                }
                            }
                        }
                        Err(_) => {
                            // the target resolved outside the image; treat it as unresolvable rather
                            // than recording a bounded numeric RVA that could look like a valid target.
                            any_unresolved = true;
                            diags.push(Diag::UnresolvableTarget {
                                label: img.label.clone(),
                            });
                        }
                    }
                }
                None => {
                    any_unresolved = true;
                    diags.push(Diag::UnresolvableTarget {
                        label: img.label.clone(),
                    });
                }
            }
        }
        per_version.push(PerVersion {
            label: img.label.clone(),
            match_rva: Some(rva),
            resolved_target_rva,
            target_kind,
            fingerprint_similarity: None,
            // The byte path's own `aob` already matches every build, so no per-build AOB is needed.
            aob: None,
        });
    }

    // Fill in each code target's callee similarity to the first build's, as per-build evidence.
    for (k, ident) in idents.iter().enumerate() {
        if k > 0 {
            per_version[ident_pv[k]].fingerprint_similarity = Some(idents[0].similarity(ident));
        }
    }

    let mut gated = false;
    if fixed_n < opts.min_fixed {
        diags.push(Diag::TooFewFixedBytes { fixed: fixed_n });
        gated = true;
    }
    if ratio < opts.min_fixed_ratio {
        diags.push(Diag::LowFixedRatio { ratio });
        gated = true;
    }
    if meaningful == 0 {
        diags.push(Diag::NoOpcodeBytes);
        gated = true;
    }
    let unsupported = window.unsupported_within(len);
    if let Some((rva, reloc_type)) = unsupported {
        // An unsupported relocation could still patch a byte we kept fixed, so reject it rather
        // than ship a signature that breaks at load time.
        diags.push(Diag::UnsupportedReloc { rva, reloc_type });
        gated = true;
    }
    let reloc_safe = unsupported.is_none();

    // Cross-build callee agreement as a graceful numeric similarity, not fingerprint equality: a
    // callee that gained or shifted an instruction across a recompile stays high. The hard mismatch
    // diagnostic only fires on a genuine divergence (the Low band), not on that small drift.
    let callee_similarity = scoring::callee_similarity(&idents);
    let kinds_consistent = kinds.windows(2).all(|w| w[0] == w[1]);
    if is_anchor && !any_unresolved && callee_similarity.is_some_and(scoring::is_callee_divergence)
    {
        diags.push(Diag::CalleeMismatch);
    }

    // The grade is derived from the independent sub-scores (see `scoring`), not the other way round.
    // A content-validated anchor (branch / RIP-relative ref to code with a consistent callee) scores
    // into the A band; a stable data ref is B; an absolute, unresolved, or kind-inconsistent ref is
    // weaker. Hard gates force F and a packed input caps at D regardless of score.
    let anchor_kind = match anchor {
        Anchor::Direct => scoring::AnchorKind::Direct,
        Anchor::Branch => scoring::AnchorKind::Branch,
        Anchor::Ptr { rip: true } => scoring::AnchorKind::RipPtr,
        Anchor::Ptr { rip: false } => scoring::AnchorKind::AbsPtr,
    };
    let fixed_bytes: Vec<u8> = (0..len).filter(|&k| fixed[k]).map(|k| bytes[k]).collect();
    let operand_masked = (0..len).filter(|&k| window.operand[k] && !fixed[k]).count();
    let ev = scoring::Evidence {
        anchor: anchor_kind,
        is_anchor,
        all_code,
        any_unresolved,
        callee_similarity,
        kinds_consistent,
        first_kind: kinds.first().copied(),
        reloc_safe,
        packed: any_packed,
        fixed_bytes,
        fixed_n,
        len,
        meaningful,
        operand_masked,
        builds: anchors.len(),
        ref_ident: idents.first(),
        byte_survival: 1.0,
    };
    let (scores, reasons) = scoring::score(&ev);
    let grade = scoring::grade_from(scores.final_score, gated, any_packed);
    let score = scores.final_score;

    SigCandidate {
        aob: aob_of(bytes, fixed),
        suffix: window.suffix,
        grade,
        score,
        bytes_len: len,
        fixed: fixed_n,
        wildcards: wild_n,
        fixed_ratio: ratio,
        reloc_safe,
        gated,
        packed: any_packed,
        scores,
        reasons,
        per_version,
        diags,
        relocation: None,
    }
}

/// Grow each window into a signature that is unique in every required build. For each window: the first
/// acceptable candidate, and the ones that were unique but failed a hard gate on the way.
pub(super) fn candidates(
    images: &[ImageInput],
    required: &[usize],
    windows: &[Window],
    any_packed: bool,
    opts: &SigOptions,
) -> Vec<(Option<SigCandidate>, Vec<SigCandidate>)> {
    let builds: Vec<&ImageInput> = required.iter().map(|&idx| &images[idx]).collect();
    let reach = reaches(&builds, windows);
    windows
        .par_iter()
        .enumerate()
        .map(|(w, window)| {
            let mut rejected = Vec::new();
            for &len in &window.lens {
                let located: Option<Vec<(usize, u64)>> = required
                    .iter()
                    .zip(&reach)
                    .map(|(&idx, reach)| Some((idx, reach[w].unique(len)?)))
                    .collect();
                let Some(anchors) = located else { continue };
                let cand = finalize(images, &anchors, window, len, any_packed, opts);
                if cand.grade != Grade::F {
                    return (Some(cand), rejected);
                }
                rejected.push(cand);
            }
            (None, rejected)
        })
        .collect()
}

/// The code that refers to one address, by kind, as site RVAs in ascending order.
#[derive(Default)]
pub(super) struct Sites {
    pub calls: Vec<u64>,
    pub jumps: Vec<u64>,
    /// Memory operands naming the address, and whether they do so RIP-relatively.
    pub pointers: Vec<(u64, bool)>,
}

/// Find up to `cap` sites of each kind that refer to `target`. Only instructions the linear sweep of the
/// region arrives at count, so an E8/E9 inside another instruction's operand is never taken for a branch.
pub(super) fn reference_sites(img: &ImageInput, target: usize, cap: usize) -> Sites {
    // A 16-bit address operand could name a target this low, and is not encoded in the four bytes
    // searched for below. No real image maps code there.
    if target <= usize::from(u16::MAX) {
        return swept_sites(img, target, cap);
    }
    let rip_relative = matches!(img.arch, Arch::X64);
    // An instruction's displacement may be followed by up to four bytes of immediate.
    let slack = if rip_relative { 4 } else { 0 };
    let absolute = u32::try_from(target)
        .ok()
        .filter(|_| !rip_relative)
        .and_then(|abs| CompiledPattern::literal(&abs.to_le_bytes()));
    // Offsets of four bytes that would refer to the target if they are an operand at all, and whether
    // they would do it by distance.
    let parts = img.scan_code(3, |rva, bytes, accept| {
        let mut found: Vec<(usize, bool)> = Vec::new();
        let distance = target as i64 - (img.base + rva) as i64;
        displacements_to(bytes, distance, slack, |at, _| {
            if at < accept {
                found.push((rva + at, true));
            }
        });
        if let Some(pat) = &absolute {
            each_match(bytes, pat, 0, |at| {
                if at < accept {
                    found.push((rva + at, false));
                }
                ControlFlow::Continue(())
            });
            found.sort_unstable();
        }
        found
    });
    let mut sites = Sites::default();
    for (operand, by_distance) in parts.into_iter().flatten() {
        let abs = img.base + operand;
        let Some((base, code)) = img
            .code()
            .iter()
            .find(|(base, bytes)| (*base..base + bytes.len()).contains(&abs))
        else {
            continue;
        };
        // The byte before a distance says what it belongs to: a branch opcode, or a ModRM byte in its
        // RIP-relative form.
        let before = (abs - base).checked_sub(1).map(|i| code[i]);
        let full = match before {
            Some(0xE8) if by_distance => sites.calls.len() >= cap,
            Some(0xE9) if by_distance => sites.jumps.len() >= cap,
            Some(b) if by_distance && !(rip_relative && b & 0xC7 == 0x05) => true,
            Some(_) => sites.pointers.len() >= cap,
            None => true,
        };
        if full {
            continue;
        }
        let sweep = Sweep::new(code, *base, img.arch, Resync::Decoder);
        let (at, instr) = sweep.instruction_over(abs - base);
        sites.add((base + at - img.base) as u64, &instr, target, img.arch, cap);
    }
    sites
}

/// The same sites by sweeping all of the code.
fn swept_sites(img: &ImageInput, target: usize, cap: usize) -> Sites {
    let mut sites = Sites::default();
    for (base, code) in img.code() {
        let sweep = Sweep::new(code, *base, img.arch, Resync::Decoder);
        for part in sweep.split(1 << 16, |out: &mut Vec<(usize, Instruction)>, at, instr| {
            if instr.near_branch_target() == target as u64
                || mem_target(instr, img.arch) == Some(target)
            {
                out.push((at, *instr));
            }
        }) {
            for (at, instr) in part {
                sites.add((base + at - img.base) as u64, &instr, target, img.arch, cap);
            }
        }
    }
    sites
}

impl Sites {
    // File the instruction at `rva` under what it does with `target`, if it refers to it at all. Accept
    // only a real 5-byte CALL/JMP as a branch.
    fn add(&mut self, rva: u64, instr: &Instruction, target: usize, arch: Arch, cap: usize) {
        if instr.is_invalid() {
            return;
        }
        if instr.len() == 5 && instr.near_branch_target() == target as u64 {
            let kind = match instr.flow_control() {
                FlowControl::Call => &mut self.calls,
                FlowControl::UnconditionalBranch => &mut self.jumps,
                _ => return,
            };
            if kind.len() < cap && kind.last() != Some(&rva) {
                kind.push(rva);
            }
        } else if mem_target(instr, arch) == Some(target) {
            let site = (rva, instr.is_ip_rel_memory_operand());
            if self.pointers.len() < cap && self.pointers.last() != Some(&site) {
                self.pointers.push(site);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::{BufferSource, Region};
    use crate::scanner::find_all;

    const BASE: usize = 0x40_0000;

    fn image(source: &BufferSource) -> ImageInput<'_> {
        let region = Region {
            base: BASE,
            size: source.data().len(),
        };
        ImageInput {
            label: String::new(),
            source,
            base: BASE,
            size: region.size,
            code_regions: vec![region],
            regions: vec![region],
            import: None,
            arch: Arch::X86,
            code_hash: 0,
            packed: false,
            pack_reasons: Vec::new(),
            reloc: None,
            index: Default::default(),
        }
    }

    // Two builds put together from the same motifs with some noise in between, so that a window matches
    // nowhere else, for a while in some places, or over its full length in many.
    #[test]
    fn a_length_is_unique_exactly_when_counting_its_matches_says_so() {
        let mut rng = 0x5A17_C0DE_1234_9876u64;
        let mut random = move |n: usize| {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            (rng >> 16) as usize % n
        };
        let motifs: Vec<Vec<u8>> = (0..40)
            .map(|k| (0..8 + k).map(|_| random(6) as u8 * 0x29).collect())
            .collect();
        let builds: [BufferSource; 2] = std::array::from_fn(|_| {
            let mut code = Vec::new();
            while code.len() < 600_000 {
                // The first few motifs are everywhere, the last ones rare.
                let motif = &motifs[random(motifs.len()).min(random(motifs.len()))];
                code.extend_from_slice(motif);
                code.extend((0..random(3)).map(|_| random(256) as u8));
            }
            BufferSource::new(BASE, code)
        });
        let images = builds.each_ref().map(image);
        let code = builds[0].data();
        let windows: Vec<Window> = (0..60)
            .map(|k| {
                let rva = random(code.len() - 64);
                let len = 6 + random(58);
                // One of them cannot be told apart from the padding between functions.
                let bytes = if k == 0 {
                    motifs[0].repeat(8)[..len].to_vec()
                } else {
                    code[rva..rva + len].to_vec()
                };
                let mut fixed: Vec<bool> = (0..len).map(|_| random(4) != 0).collect();
                fixed[0] = true;
                Window {
                    rva: rva as u64,
                    suffix: Suffix::None,
                    anchor: Anchor::Direct,
                    pattern: CompiledPattern::new(&Signature {
                        bytes: bytes.clone(),
                        mask: fixed.clone(),
                    }),
                    operand: vec![false; len],
                    unsupported: Vec::new(),
                    lens: (3..=len).filter(|_| random(3) == 0).chain([len]).collect(),
                    bytes,
                    fixed,
                }
            })
            .collect();

        let mut unique = 0;
        for images in [&images[..1], &images[..]] {
            let images: Vec<&ImageInput> = images.iter().collect();
            let reach = reaches(&images, &windows);
            for (w, window) in windows.iter().enumerate() {
                for &len in &window.lens {
                    let prefix = window.prefix(len).unwrap();
                    let counted: Option<Vec<u64>> = builds[..images.len()]
                        .iter()
                        .map(|build| match find_all(build.data(), &prefix)[..] {
                            [only] => Some(only as u64),
                            _ => None,
                        })
                        .collect();
                    let reached: Option<Vec<u64>> =
                        reach.iter().map(|reach| reach[w].unique(len)).collect();
                    assert_eq!(reached, counted, "window {w}, {len} of {:?}", window.lens);
                    unique += usize::from(counted.is_some());
                }
            }
        }
        assert!(unique > 50, "{unique}");
    }
}
