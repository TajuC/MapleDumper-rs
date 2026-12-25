//! Scoring every instruction-boundary window of an image against one function identity.
//!
//! There are millions of windows, all but a handful nothing like the reference, and each overlaps its
//! neighbour in all but one instruction. So the image is decoded once into compact per-instruction
//! facts, a sliding window keeps count of how many mnemonics it shares with the reference, and that count
//! bounds the similarity from above. Only a window whose bound reaches the score that still matters is
//! compared in full, by the same formula [`FnIdentity::similarity`] uses.

use std::cell::Cell;
use std::sync::atomic::{AtomicU64, Ordering};

use iced_x86::{FlowControl, Instruction, Mnemonic};
use rayon::prelude::*;

use super::identity::{
    Evidence, FnIdentity, ID_MAX_INSTRS, ID_WINDOW, Shape, blend, dice, each_evidence, fn_identity,
};
use super::sweep::{Resync, Sweep};
use super::types::ImageInput;
use crate::pattern::Arch;

// Code decoded per task. Windows run on into the next part, so each part also carries its first few
// instructions.
const PART: usize = 1 << 17;
// Two windows closer than this are the same match shifted by an instruction, not distinct rivals.
const MIN_DISTINCT_GAP: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Flow {
    Other,
    Call,
    Conditional,
    Jump,
    Return,
}

impl Flow {
    // Which count of a shape an instruction of this kind belongs to.
    fn counter(self, shape: &mut Shape) -> Option<&mut usize> {
        match self {
            Flow::Other => None,
            Flow::Call => Some(&mut shape.calls),
            Flow::Conditional | Flow::Jump => Some(&mut shape.branches),
            Flow::Return => Some(&mut shape.returns),
        }
    }
}

/// What an identity needs to know about one instruction.
#[derive(Clone, Copy)]
struct Event {
    mnemonic: u16,
    // Zero marks a byte that did not decode.
    len: u8,
    flow: Flow,
    // Whether the instruction names a string or a distinctive constant, listed in `Part::refs`.
    has_refs: bool,
    // Where a branch goes, relative to the instruction, when that is close enough to lie in a window.
    hop: Option<i16>,
}

#[derive(Default)]
struct Part {
    // RVA of the first event, and one past the region's last byte.
    start: usize,
    region_end: usize,
    // Events that start a window here; the rest belong to the next part.
    own: usize,
    events: Vec<Event>,
    // By event index, ascending.
    refs: Vec<(u32, Evidence)>,
}

/// Every instruction boundary of an image's code, decoded once.
pub(super) struct Boundaries(Vec<Part>);

impl Boundaries {
    pub(super) fn of(img: &ImageInput) -> Self {
        let mut parts: Vec<Part> = Vec::new();
        for (region, (base, code)) in img.code_regions.iter().zip(img.code()) {
            let first = base - img.base;
            let sweep = Sweep::new(code, *base, img.arch, Resync::NextByte);
            let mut run = sweep.split(PART, |part: &mut Part, at, instr| {
                if part.events.is_empty() {
                    part.start = first + at;
                    part.region_end = first + region.size;
                }
                part.push(img, instr);
            });
            run.retain(|part| !part.events.is_empty());
            for part in &mut run {
                part.own = part.events.len();
            }
            // Give each part the instructions its last windows run on into.
            for k in 1..run.len() {
                let (before, after) = run.split_at_mut(k);
                let (part, next) = (&mut before[k - 1], &after[0]);
                let ahead = next.own.min(ID_MAX_INSTRS);
                let shift = part.own as u32;
                part.events.extend_from_slice(&next.events[..ahead]);
                let refs = next.refs.iter().take_while(|(e, _)| (*e as usize) < ahead);
                part.refs
                    .extend(refs.map(|(e, evidence)| (e + shift, evidence.clone())));
            }
            parts.append(&mut run);
        }
        Self(parts)
    }
}

impl Part {
    fn push(&mut self, img: &ImageInput, instr: &Instruction) {
        let valid = !instr.is_invalid();
        let mut has_refs = false;
        if valid {
            each_evidence(img, instr, |evidence| {
                self.refs.push((self.events.len() as u32, evidence));
                has_refs = true;
            });
        }
        let flow = match instr.flow_control() {
            _ if !valid => Flow::Other,
            FlowControl::Call | FlowControl::IndirectCall => Flow::Call,
            FlowControl::ConditionalBranch => Flow::Conditional,
            FlowControl::UnconditionalBranch => Flow::Jump,
            FlowControl::Return => Flow::Return,
            _ => Flow::Other,
        };
        let hop = matches!(flow, Flow::Conditional | Flow::Jump)
            .then(|| instr.near_branch_target().wrapping_sub(instr.ip()) as i64)
            .filter(|hop| hop.unsigned_abs() < ID_WINDOW as u64)
            .map(|hop| hop as i16);
        self.events.push(Event {
            mnemonic: instr.mnemonic() as u16,
            len: if valid { instr.len() as u8 } else { 0 },
            flow,
            has_refs,
            hop,
        });
    }

    fn refs_of(&self, event: usize) -> impl Iterator<Item = &Evidence> {
        let from = self.refs.partition_point(|(e, _)| (*e as usize) < event);
        self.refs[from..]
            .iter()
            .take_while(move |(e, _)| *e as usize == event)
            .map(|(_, evidence)| evidence)
    }

    /// The control-flow shape of the window `events[from..to]`, counted as [`fn_identity`] does.
    fn shape(&self, from: usize, to: usize) -> Shape {
        // Block starts by offset into the window; the instruction after the last one may start a block
        // right at the window's end.
        let mut starts = [0u64; ID_WINDOW / 64 + 1];
        let mut mark = |at: usize| starts[at / 64] |= 1 << (at % 64);
        mark(0);
        let (mut calls, mut branches, mut returns) = (0, 0, 0);
        let mut at = 0usize;
        for event in &self.events[from..to] {
            let next = at + usize::from(event.len);
            match event.flow {
                Flow::Call => calls += 1,
                Flow::Return => returns += 1,
                Flow::Conditional | Flow::Jump => {
                    branches += 1;
                    let target = event.hop.and_then(|hop| at.checked_add_signed(hop.into()));
                    if let Some(target) = target.filter(|&t| t < ID_WINDOW) {
                        mark(target);
                    }
                    if event.flow == Flow::Conditional {
                        mark(next);
                    }
                }
                Flow::Other => {}
            }
            at = next;
        }
        Shape {
            blocks: starts.iter().map(|word| word.count_ones() as usize).sum(),
            calls,
            branches,
            returns,
        }
    }
}

/// A function identity prepared for scoring many windows.
struct Reference<'r> {
    identity: &'r FnIdentity,
    shape: Shape,
    // Per mnemonic: how often the reference uses it, and at which positions of its stream.
    uses: Vec<u8>,
    positions: Vec<u64>,
    // Which evidence the reference has, each at its best.
    evidence: (Option<f64>, Option<f64>),
}

impl<'r> Reference<'r> {
    fn new(identity: &'r FnIdentity) -> Self {
        let mnemonics = Mnemonic::values().len();
        let mut uses = vec![0u8; mnemonics];
        let mut positions = vec![0u64; mnemonics];
        for (i, &m) in identity.mnemonics.iter().enumerate() {
            uses[m as usize] += 1;
            positions[m as usize] |= 1 << i;
        }
        let best = |present: bool| present.then_some(1.0);
        Self {
            identity,
            shape: identity.shape(),
            uses,
            positions,
            evidence: (
                best(!identity.constants.is_empty()),
                best(!identity.strings.is_empty()),
            ),
        }
    }

    /// How many mnemonics a window must share with the reference to have any chance of reaching `floor`,
    /// by its number of instructions.
    fn needed(&self, floor: f64) -> [usize; ID_MAX_INSTRS + 1] {
        std::array::from_fn(|size| {
            (0..=size)
                .find(|&shared| self.bound(size, shared, &self.shape) >= floor)
                .unwrap_or(usize::MAX)
        })
    }

    /// The most a window of `size` instructions can score when it shares `shared` mnemonics with the
    /// reference and has the given calls, branches and returns. Blocks and evidence count at their best;
    /// evidence only the window has can never raise a score, so the reference alone decides whether those
    /// components take part. Rounding is monotonic in every input, which makes this at least the score
    /// the full comparison would give.
    fn bound(&self, size: usize, shared: usize, flow: &Shape) -> f64 {
        let shape = Shape {
            blocks: self.shape.blocks,
            ..*flow
        };
        blend(
            dice(shared, self.identity.mnemonics.len() + size),
            self.shape.agreement(&shape),
            self.evidence.0,
            self.evidence.1,
        )
    }

    // The longest common subsequence with the reference's mnemonic stream, one machine word per
    // instruction: a zero bit in `row` marks each position of the reference where the length steps up.
    fn common(&self, events: &[Event]) -> usize {
        let mut row = u64::MAX;
        for event in events {
            let hits = row & self.positions[usize::from(event.mnemonic)];
            row = row.wrapping_add(hits) | (row & !hits);
        }
        (!row).count_ones() as usize
    }

    /// The similarity of the window `part.events[from..to]`, equal to comparing its [`FnIdentity`].
    fn similarity(&self, part: &Part, from: usize, to: usize) -> f64 {
        let events = &part.events[from..to];
        let mnemonic = dice(
            self.common(events),
            self.identity.mnemonics.len() + events.len(),
        );
        let mut constants: Vec<&u64> = Vec::new();
        let mut strings: Vec<&String> = Vec::new();
        for (k, _) in events.iter().enumerate().filter(|(_, e)| e.has_refs) {
            for evidence in part.refs_of(from + k) {
                match evidence {
                    Evidence::Constant(v) => constants.push(v),
                    Evidence::Text(s) => strings.push(s),
                }
            }
        }
        blend(
            mnemonic,
            self.shape.agreement(&part.shape(from, to)),
            overlap(&self.identity.constants, constants),
            overlap(&self.identity.strings, strings),
        )
    }
}

// The Jaccard index of the reference's evidence, which holds no duplicates, and the window's. `None` when
// neither side has any.
fn overlap<T: Ord>(reference: &[T], mut window: Vec<&T>) -> Option<f64> {
    window.sort_unstable();
    window.dedup();
    if reference.is_empty() && window.is_empty() {
        return None;
    }
    let shared = window.iter().filter(|v| reference.contains(v)).count();
    Some(shared as f64 / (reference.len() + window.len() - shared) as f64)
}

/// Visit every window of `part` whose similarity may reach `floor()`, as `(rva, similarity)` ascending.
fn score_part(
    img: &ImageInput,
    part: &Part,
    reference: &Reference,
    floor: impl Fn() -> f64,
    mut visit: impl FnMut(usize, f64),
) {
    let mut held = vec![0u8; reference.uses.len()];
    // The window is `events[e..to]`, `size` bytes long, sharing `shared` mnemonics with the reference.
    let (mut to, mut size, mut shared) = (0usize, 0usize, 0usize);
    let mut flow = Shape {
        blocks: 0,
        calls: 0,
        branches: 0,
        returns: 0,
    };
    let mut current = floor();
    let mut needed = reference.needed(current);
    let mut rva = part.start;
    for e in 0..part.own {
        let step = usize::from(part.events[e].len).max(1);
        if rva + ID_WINDOW > part.region_end {
            // This window can read past the region into data, which the events do not cover.
            let similarity = reference.identity.similarity(&fn_identity(img, rva));
            visit(rva, similarity);
            rva += step;
            continue;
        }
        if to < e {
            (to, size) = (e, 0);
        }
        while to - e < ID_MAX_INSTRS
            && let Some(event) = part.events.get(to)
            && event.len != 0
            && size + usize::from(event.len) <= ID_WINDOW
            && (to == e || part.events[to - 1].flow != Flow::Return)
        {
            let m = usize::from(event.mnemonic);
            shared += usize::from(held[m] < reference.uses[m]);
            held[m] += 1;
            size += usize::from(event.len);
            if let Some(count) = event.flow.counter(&mut flow) {
                *count += 1;
            }
            to += 1;
        }
        if floor() != current {
            current = floor();
            needed = reference.needed(current);
        }
        if shared >= needed[to - e] && reference.bound(to - e, shared, &flow) >= current {
            let similarity = reference.similarity(part, e, to);
            if similarity >= current {
                visit(rva, similarity);
            }
        }
        if to > e {
            let m = usize::from(part.events[e].mnemonic);
            held[m] -= 1;
            shared -= usize::from(held[m] < reference.uses[m]);
            size -= step;
            if let Some(count) = part.events[e].flow.counter(&mut flow) {
                *count -= 1;
            }
        }
        rva += step;
    }
}

// The best window so far and the best score of any other one far enough away to be a rival, updated in
// address order.
#[derive(Default)]
struct Race {
    best: Option<(usize, f64)>,
    runner_up: f64,
}

impl Race {
    fn enter(&mut self, rva: usize, similarity: f64) {
        let Some((best_rva, best)) = self.best else {
            self.best = Some((rva, similarity));
            return;
        };
        // A new winner demotes the old one to a rival, anything else is one itself; either way only if
        // the two are far enough apart to be distinct matches.
        if best_rva.abs_diff(rva) >= MIN_DISTINCT_GAP {
            self.runner_up = self.runner_up.max(similarity.min(best));
        }
        if similarity > best {
            self.best = Some((rva, similarity));
        }
    }
}

/// The best fingerprint match for `reference` among every instruction-boundary code window in an
/// image. Returns the winning RVA, its similarity, the best similarity of any *other* window more than
/// one instruction away (the runner-up, so the caller can require a uniqueness margin), and the
/// winner's identity. Adjacent boundaries overlap heavily and would otherwise be their own near-equal
/// runner-up, so the runner-up ignores windows within `MIN_DISTINCT_GAP` bytes of the winner. `None`
/// only when the image has no decodable code. x86 only: the windowing matches `enclosing_function`.
#[must_use]
pub fn best_fingerprint_match(
    img: &ImageInput,
    reference: &FnIdentity,
) -> Option<(usize, f64, f64, FnIdentity)> {
    if !matches!(img.arch, Arch::X86) {
        return None;
    }
    let boundaries = img.boundaries();
    let prepared = Reference::new(reference);
    // A window scoring below the final runner-up cannot influence the outcome: dropping it changes
    // neither who wins nor any rival that counts. The runner-up within any one part is a good guess at a
    // lower bound for it, so the parts share the highest one seen and skip whatever cannot reach it.
    let floor = AtomicU64::new(0f64.to_bits());
    let shared_floor = || f64::from_bits(floor.load(Ordering::Relaxed));
    let run = |prune: bool| {
        let lists: Vec<Vec<(usize, f64)>> = boundaries
            .0
            .par_iter()
            .map(|part| {
                let mut own = Race::default();
                let own_floor = Cell::new(0.0);
                let mut kept = Vec::new();
                let least = || {
                    if prune {
                        shared_floor().max(own_floor.get())
                    } else {
                        0.0
                    }
                };
                score_part(img, part, &prepared, least, |rva, similarity| {
                    kept.push((rva, similarity));
                    own.enter(rva, similarity);
                    if own.runner_up > own_floor.replace(own.runner_up) {
                        // Scores are never negative, and such floats order the same way as their bits.
                        floor.fetch_max(own.runner_up.to_bits(), Ordering::Relaxed);
                    }
                });
                kept
            })
            .collect();
        let mut race = Race::default();
        for (rva, similarity) in lists.into_iter().flatten() {
            race.enter(rva, similarity);
        }
        race
    };
    let mut outcome = run(true);
    // The guess can only be too high when the leaders are a chain of near-duplicates that drifts past the
    // gap. Then something that was skipped might have counted, so score everything.
    if outcome.runner_up < shared_floor() {
        outcome = run(false);
    }
    let (rva, similarity) = outcome.best?;
    Some((rva, similarity, outcome.runner_up, fn_identity(img, rva)))
}

/// The top `k` instruction-boundary windows by similarity to `reference`, at least `floor`, each more
/// than one instruction apart (gap-deduped). For the last-resort shortlist: when nothing pinned the
/// function uniquely, this surfaces the family of structural near-duplicates it belongs to so the
/// caller can list them for manual disambiguation. x86 only; empty on a non-x86 image.
#[must_use]
pub(super) fn fingerprint_topk(
    img: &ImageInput,
    reference: &FnIdentity,
    k: usize,
    floor: f64,
) -> Vec<(usize, f64)> {
    if !matches!(img.arch, Arch::X86) {
        return Vec::new();
    }
    let prepared = Reference::new(reference);
    // Raising the floor makes most windows cost nothing, and `k` distinct ones above any floor settle the
    // answer without looking below it.
    let bands = [0.9, 0.8, 0.7].into_iter().filter(|&band| band > floor);
    let mut out = Vec::new();
    for band in bands.chain([floor]) {
        out = distinct_above(img, &prepared, k, band);
        if out.len() >= k {
            break;
        }
    }
    out
}

// The best `k` windows scoring at least `floor`, skipping any too close to a better one.
fn distinct_above(
    img: &ImageInput,
    reference: &Reference,
    k: usize,
    floor: f64,
) -> Vec<(usize, f64)> {
    let mut scored: Vec<(usize, f64)> = img
        .boundaries()
        .0
        .par_iter()
        .map(|part| {
            let mut kept = Vec::new();
            score_part(
                img,
                part,
                reference,
                || floor,
                |rva, similarity| {
                    if similarity >= floor {
                        kept.push((rva, similarity));
                    }
                },
            );
            kept
        })
        .flatten_iter()
        .collect();
    scored.sort_by(|a, b| b.1.total_cmp(&a.1));
    let mut out: Vec<(usize, f64)> = Vec::new();
    for (rva, similarity) in scored {
        if out.iter().any(|(r, _)| r.abs_diff(rva) < MIN_DISTINCT_GAP) {
            continue;
        }
        out.push((rva, similarity));
        if out.len() >= k {
            break;
        }
    }
    out
}

#[cfg(test)]
impl Part {
    // The identity of the window starting at event `e`, rebuilt from the compact facts.
    fn identity(&self, e: usize) -> FnIdentity {
        let mut to = e;
        let mut size = 0;
        while to - e < ID_MAX_INSTRS && to < self.events.len() && self.events[to].len != 0 {
            size += usize::from(self.events[to].len);
            if size > ID_WINDOW {
                break;
            }
            to += 1;
            if self.events[to - 1].flow == Flow::Return {
                break;
            }
        }
        let shape = self.shape(e, to);
        let (mut constants, mut strings) = (Vec::new(), Vec::new());
        for evidence in (e..to).flat_map(|k| self.refs_of(k)) {
            match evidence {
                Evidence::Constant(v) => constants.push(*v),
                Evidence::Text(s) => strings.push(s.clone()),
            }
        }
        constants.sort_unstable();
        constants.dedup();
        strings.sort();
        strings.dedup();
        FnIdentity {
            instr_count: to - e,
            blocks: shape.blocks,
            calls: shape.calls,
            branches: shape.branches,
            returns: shape.returns,
            constants,
            strings,
            mnemonics: self.events[e..to]
                .iter()
                .map(|e| e.mnemonic.into())
                .collect(),
        }
    }
}

/// Test-only oracle: confirm that the compact facts reproduce [`fn_identity`] at every boundary of `img`,
/// each decoded afresh. `None` when they all agree, or the first divergence as `(rva, fresh, compact)`.
/// Driven over the real GMS lineage by the `--ignored` corpus harness, so the equivalence is shown on real
/// code, not merely argued.
#[cfg(test)]
pub(super) fn fingerprint_scan_divergence(img: &ImageInput) -> Option<(usize, String, String)> {
    let compact: Vec<(usize, FnIdentity)> = img
        .boundaries()
        .0
        .par_iter()
        .map(|part| {
            let mut rva = part.start;
            let mut out = Vec::new();
            for e in 0..part.own {
                let id = if rva + ID_WINDOW > part.region_end {
                    fn_identity(img, rva)
                } else {
                    part.identity(e)
                };
                out.push((rva, id));
                rva += usize::from(part.events[e].len).max(1);
            }
            out
        })
        .flatten_iter()
        .collect();
    let fresh = super::identity::instruction_boundaries(img);
    if fresh.len() != compact.len() {
        return Some((
            0,
            format!("fresh {} boundaries", fresh.len()),
            format!("compact {} boundaries", compact.len()),
        ));
    }
    fresh
        .par_iter()
        .zip(&compact)
        .find_map_first(|(&rva, (at, id))| {
            let expected = fn_identity(img, rva);
            (rva != *at || expected != *id).then(|| (rva, expected.fingerprint(), id.fingerprint()))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::{BufferSource, Region};

    // The definition the fast scan has to reproduce: score every boundary in order, freshly decoded.
    fn scores(img: &ImageInput, reference: &FnIdentity) -> Vec<(usize, f64)> {
        super::super::identity::instruction_boundaries(img)
            .into_iter()
            .map(|rva| (rva, reference.similarity(&fn_identity(img, rva))))
            .collect()
    }

    // Function-like code: a few block templates repeated with small edits, strings and constants among
    // them, and stretches of junk in between, so there are exact ties, near ties and invalid bytes.
    fn image_bytes(seed: u64) -> Vec<u8> {
        let mut rng = seed;
        let mut next = |n: u64| {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng % n
        };
        let snippets: [&[u8]; 14] = [
            &[0x55, 0x8B, 0xEC],
            &[0x83, 0xEC, 0x20],
            &[0x8B, 0x45, 0x08],
            &[0x33, 0xC0],
            &[0x74, 0x05],
            &[0xEB, 0xF8],
            &[0xE8, 0x10, 0x00, 0x00, 0x00],
            &[0x68, 0x00, 0x90, 0x40, 0x00],
            &[0x68, 0x40, 0x90, 0x40, 0x00],
            &[0xB8, 0xEF, 0xBE, 0xAD, 0xDE],
            &[0x3D, 0x78, 0x56, 0x34, 0x12],
            &[0x0F, 0x85, 0x30, 0x00, 0x00, 0x00],
            &[0x5D, 0xC3],
            &[0xF0, 0xFF, 0xFF],
        ];
        let mut code = Vec::new();
        while code.len() < 0x7000 {
            if next(20) == 0 {
                code.extend((0..next(40)).map(|_| next(256) as u8));
            }
            code.extend_from_slice(snippets[next(14) as usize]);
        }
        code.truncate(0x7000);
        code.resize(0xA000, 0);
        code[0x9000..0x9010].copy_from_slice(b"first reference\0");
        code[0x9040..0x9051].copy_from_slice(b"second reference\0");
        code
    }

    fn image(source: &BufferSource) -> ImageInput<'_> {
        ImageInput {
            label: "t".into(),
            source,
            base: 0x40_0000,
            size: 0xA000,
            code_regions: vec![Region {
                base: 0x40_0000,
                size: 0x7000,
            }],
            regions: vec![Region {
                base: 0x40_0000,
                size: 0xA000,
            }],
            import: None,
            arch: Arch::X86,
            code_hash: 0,
            packed: false,
            pack_reasons: Vec::new(),
            reloc: None,
            index: Default::default(),
        }
    }

    #[test]
    fn the_pruned_scan_finds_what_scoring_every_window_finds() {
        for seed in 1..=4u64 {
            let source = BufferSource::new(
                0x40_0000,
                image_bytes(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15)),
            );
            let img = image(&source);
            assert_eq!(fingerprint_scan_divergence(&img), None);
            for rva in [0usize, 0x123, 0x2000, 0x6FF0] {
                let reference = fn_identity(&img, rva);
                let all = scores(&img, &reference);

                let mut race = Race::default();
                for &(rva, s) in &all {
                    race.enter(rva, s);
                }
                let (best, similarity) = race.best.unwrap();
                let found = best_fingerprint_match(&img, &reference).unwrap();
                assert_eq!(
                    (found.0, found.1.to_bits(), found.2.to_bits()),
                    (best, similarity.to_bits(), race.runner_up.to_bits()),
                    "seed {seed} rva {rva:#x}"
                );
                assert_eq!(found.3, fn_identity(&img, best));

                for floor in [0.0, 0.65, 0.9] {
                    let mut expected: Vec<(usize, f64)> =
                        all.iter().copied().filter(|&(_, s)| s >= floor).collect();
                    expected.sort_by(|a, b| b.1.total_cmp(&a.1));
                    let mut distinct: Vec<(usize, f64)> = Vec::new();
                    for (rva, s) in expected {
                        if distinct.len() < 10
                            && distinct
                                .iter()
                                .all(|(r, _)| r.abs_diff(rva) >= MIN_DISTINCT_GAP)
                        {
                            distinct.push((rva, s));
                        }
                    }
                    assert_eq!(fingerprint_topk(&img, &reference, 10, floor), distinct);
                }
            }
        }
    }
}
