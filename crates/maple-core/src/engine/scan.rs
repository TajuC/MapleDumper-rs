use crate::blocks::{self, BLOCK, Block, Bytes, Pool, Visit};
use crate::domain::{
    ByteAnchor, ExpectedHits, FailureReason, FindingStatus, ResolveTrace, SectionKind, checked_rva,
};
use crate::fnv::{self, ChunkHasher};
use crate::memory::{self, MemorySource, Region};
use crate::output::Finding;
use crate::pattern::{Arch, Pattern};
use crate::resolver::{self, Kind, ResolveDetail, ResolveFail, ResolveOp, ResolverSpec};
use crate::scanner::{CodeStats, CompiledPattern, ScannerIndex};
use crate::stamp::Fingerprint;
use rayon::Scope;
use std::sync::atomic::AtomicBool;
use std::sync::{Mutex, PoisonError};

use super::types::{PatternRow, ReadGap, ScanResult, read_gap_warning};

#[cfg(test)]
use super::profile::profile;

// A 0-100 trust score for a row's resolved value, separate from uniqueness: matches that all resolve
// to the same target stay high even when the byte signature is not unique, while genuinely conflicting
// targets drop in proportion to how many distinct ones there are.
fn confidence_of(status: &FindingStatus, candidates: &[u64]) -> u8 {
    match status {
        FindingStatus::FoundUnique => 100,
        FindingStatus::FoundAmbiguous { .. } => {
            let mut distinct = candidates.to_vec();
            distinct.sort_unstable();
            distinct.dedup();
            let n = u32::try_from(distinct.len().max(1)).unwrap_or(u32::MAX);
            u8::try_from((100 / n).min(100)).unwrap_or(0)
        }
        FindingStatus::NotFound | FindingStatus::Failed(_) => 0,
    }
}

// One resolved value plus the section signal. `is_code` is the coarse section verdict for an address
// target (Some(true) in an executable region, Some(false) elsewhere in the module, None when no
// section info was supplied or the value is an offset/immediate, not an address). `target_address`
// is the absolute target for an address resolver, used to build the diagnostic trace.
#[derive(Clone, Copy)]
pub(super) struct ResolvedValue {
    pub(super) value: u64,
    pub(super) is_offset: bool,
    pub(super) is_code: Option<bool>,
    pub(super) target_address: Option<usize>,
}

struct Hit {
    pattern_idx: usize,
    addr: usize,
    // The instruction-level facts behind the outcome, present whenever decoding succeeded (including
    // when a later range/section check then failed), so a failure trace can still be explanatory.
    detail: Option<ResolveDetail>,
    outcome: Result<ResolvedValue, FailureReason>,
}

// Extra bytes read past a chunk's accept window so a pattern starting near the end still
// matches in full and the resolver has enough trailing bytes to decode.
const RESOLVE_MARGIN: usize = 24;

// Accept-window size per parallel work unit.
pub(super) const SCAN_CHUNK: usize = BLOCK;

pub(crate) fn read_range<S: MemorySource>(source: &S, base: usize, len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    let read = source.read_into(base, &mut buf).unwrap_or(0);
    buf.truncate(read);
    buf
}

// How much of the code is sampled to tune the pattern index, as evenly spread stretches.
const SAMPLES: usize = 8;
const SAMPLE_BYTES: usize = 1 << 14;

// A stretch to find matches in. They may reach on to `end`, where the region it was taken from ends.
#[derive(Clone, Copy)]
struct Span {
    base: usize,
    size: usize,
    end: usize,
}

impl Span {
    fn of(region: &Region) -> Self {
        Self {
            base: region.base,
            size: region.size,
            end: region.end(),
        }
    }

    fn units(&self, block: usize, overlap: usize) -> impl Iterator<Item = Unit> {
        (0..self.size).step_by(block).map(move |off| {
            let base = self.base + off;
            let accept = block.min(self.size - off);
            Unit {
                base,
                accept,
                read: (accept + overlap).min(self.end - base),
            }
        })
    }
}

// One block of a span: matches starting in `[base, base + accept)` belong to it, and `read` bytes are
// needed to see all of them, so a match straddling two blocks is counted by the one it starts in.
struct Unit {
    base: usize,
    accept: usize,
    read: usize,
}

/// Cut `regions` into the parts that are in `code`, ascending, and the rest. `None` unless each of `code`
/// lies in exactly one of the regions.
fn cut_out(regions: &[Region], code: &[Region]) -> Option<(Vec<Span>, Vec<Span>)> {
    let mut code = code.to_vec();
    code.sort_by_key(|part| part.base);
    let (mut inside, mut outside) = (Vec::new(), Vec::new());
    for region in regions {
        let span = |from: usize, to: usize| {
            Some(Span {
                base: from,
                size: to.checked_sub(from)?,
                end: region.end(),
            })
        };
        let mut at = region.base;
        for part in code
            .iter()
            .filter(|part| part.base >= region.base && part.end() <= region.end())
        {
            outside.push(span(at, part.base)?);
            inside.push(span(part.base, part.end())?);
            at = part.end();
        }
        outside.push(span(at, region.end())?);
    }
    inside.sort_by_key(|span| span.base);
    let covered = inside.iter().map(|span| (span.base, span.size));
    covered
        .eq(code.iter().map(|part| (part.base, part.size)))
        .then_some((inside, outside))
}

fn sample_stats<S: MemorySource>(source: &S, units: &[Unit]) -> CodeStats {
    let mut buffers = [const { Vec::new() }; SAMPLES];
    let sample: Vec<&[u8]> = buffers
        .iter_mut()
        .enumerate()
        .filter_map(|(k, buf)| {
            let unit = units.get((2 * k + 1) * units.len() / (2 * SAMPLES))?;
            Some(memory::window_once(
                source,
                unit.base,
                unit.read.min(SAMPLE_BYTES),
                buf,
            ))
        })
        .collect();
    CodeStats::of(&sample)
}

// Whether `addr` lands in an executable region. `None` when no executable regions were supplied,
// so the caller cannot validate a section and must not invent a verdict.
fn target_is_code(addr: usize, code_regions: &[Region]) -> Option<bool> {
    if code_regions.is_empty() {
        return None;
    }
    Some(
        code_regions
            .iter()
            .any(|r| addr >= r.base && addr < r.end()),
    )
}

// A short stable hash of a pattern's AOB, so a trace can be tied to the exact signature without
// embedding the whole byte string. FNV-1a, matching the project's other lightweight digests.
fn pattern_hash(aob: &str) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in aob.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{h:016X}")
}

// Build the structured resolution trace from the pieces the aggregation has on hand. On success
// `resolved` is set; on a decode/range/section failure `failure` is set and `detail` may still carry
// what was decoded before the check failed.
#[allow(clippy::too_many_arguments)]
fn build_trace(
    name: &str,
    aob: &str,
    resolver_label: &str,
    match_addr: usize,
    module_base: usize,
    module_size: usize,
    detail: Option<&ResolveDetail>,
    resolved: Option<&ResolvedValue>,
    failure: Option<&FailureReason>,
) -> ResolveTrace {
    let mut checks = Vec::new();
    let (target_address, target_rva, target_section) = match resolved {
        // An address result: the value is the RVA and the section verdict applies.
        Some(r) if !r.is_offset => {
            checks.push("target in module".to_string());
            let section = match r.is_code {
                Some(true) => {
                    checks.push("section: code".to_string());
                    Some("code".to_string())
                }
                Some(false) => {
                    checks.push("section: non-code".to_string());
                    Some("non-code".to_string())
                }
                None => None,
            };
            (r.target_address.map(|t| t as u64), Some(r.value), section)
        }
        // An offset/immediate result: the value is carried in `raw`, not an RVA.
        Some(_) => (None, None, None),
        None => (None, None, None),
    };
    ResolveTrace {
        pattern: name.to_string(),
        pattern_hash: pattern_hash(aob),
        resolver: resolver_label.to_string(),
        match_address: match_addr as u64,
        match_rva: checked_rva(match_addr, module_base, module_size).ok(),
        instruction_offset: detail.map_or(0, |d| d.instruction_offset),
        operand_index: detail.and_then(|d| d.operand_index),
        mnemonic: detail.and_then(ResolveDetail::mnemonic_name),
        operand_kind: detail.and_then(ResolveDetail::operand_kind_name),
        raw: detail.and_then(|d| d.raw),
        target_address,
        target_rva,
        target_section,
        checks,
        failure: failure.map(|f| f.label().to_string()),
    }
}

// Map a typed-resolver failure onto the pattern-result vocabulary. A truncated/failed deref is a
// real partial read; the decode/operand failures are a plain unresolved.
fn fail_reason(f: ResolveFail) -> FailureReason {
    match f {
        ResolveFail::PartialRead => FailureReason::PartialRead,
        ResolveFail::Decode | ResolveFail::WrongMnemonic | ResolveFail::WrongOperand => {
            FailureReason::Unresolved
        }
    }
}

// Turn a match count into a status and an optional advisory, honoring the pattern's `@hits`
// expectation. A single satisfying match is the only exportable outcome, except under `agree`, where
// several matches count as one answer when every one of them resolved to the same value. Everything
// else is shown for inspection but never written as an offset. `unique` warns when the match is not
// unique; `>=N` warns when fewer than N matched; `agree` warns when the matches disagree or some
// failed to resolve; `any` (the default) is silent about multiplicity.
fn hits_status(
    expected: ExpectedHits,
    count: usize,
    values: &[u64],
) -> (FindingStatus, Option<String>) {
    let agreed = expected == ExpectedHits::Agree
        && values.len() == count
        && values.windows(2).all(|w| w[0] == w[1]);
    let status = if (count == 1 && expected.satisfied_by(count)) || agreed {
        FindingStatus::FoundUnique
    } else {
        FindingStatus::FoundAmbiguous { candidates: count }
    };
    let warning = match expected {
        ExpectedHits::Unique if count != 1 => {
            Some(format!("expected a unique match but found {count}"))
        }
        ExpectedHits::AtLeast(n) if count < n => {
            Some(format!("expected at least {n} matches but found {count}"))
        }
        ExpectedHits::Agree if !agreed => {
            let mut distinct = values.to_vec();
            distinct.sort_unstable();
            distinct.dedup();
            Some(format!(
                "expected one value from every match but {count} matches gave {} distinct values, {} unresolved",
                distinct.len(),
                count - values.len()
            ))
        }
        _ => None,
    };
    (status, warning)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn resolve<S: MemorySource>(
    pat: &CompiledPat,
    source: &S,
    module_base: usize,
    module_size: usize,
    code_regions: &[Region],
    addr: usize,
    bytes: &[u8],
    arch: Arch,
) -> (Option<ResolveDetail>, Result<ResolvedValue, FailureReason>) {
    // Lower the coarse kind plus the schema's explicit refinements onto a granular, decode-driven op,
    // then execute it. The op honors `@instr` / `@operand`; the legacy suffix patterns lower to the
    // same behavior they always had.
    let expected_section = pat.expected_section;
    let resolved = match pat.anchor {
        Some(anchor) => resolver::resolve_anchored(
            pat.spec,
            pat.operand_index,
            anchor,
            bytes,
            addr,
            arch,
            source,
        ),
        None => {
            let op = ResolveOp::from_spec(pat.spec, pat.instruction_offset, pat.operand_index);
            resolver::resolve_op(&op, bytes, addr, arch, source)
        }
    };
    let detail = match resolved {
        Ok(detail) => detail,
        Err(f) => return (None, Err(fail_reason(f))),
    };

    if detail.is_address {
        // An address target is range-checked into an RVA, then classified against the executable
        // regions and held to its expected section. The section check only fires when the caller
        // supplied executable regions (so a verdict exists) and the pattern declared an expectation,
        // so an ordinary pattern with no `@section` is unaffected. The detail is returned even on a
        // validation failure, so the trace can still explain what was decoded.
        let target = detail.target.unwrap_or(addr);
        let rva = match checked_rva(target, module_base, module_size) {
            Ok(rva) => rva,
            Err(e) => return (Some(detail), Err(e)),
        };
        let is_code = target_is_code(target, code_regions);
        if let (Some(expected), Some(code)) = (expected_section, is_code)
            && !expected.accepts_code_flag(code)
        {
            return (Some(detail), Err(FailureReason::OutOfExpectedSection));
        }
        (
            Some(detail),
            Ok(ResolvedValue {
                value: rva,
                is_offset: false,
                is_code,
                target_address: Some(target),
            }),
        )
    } else {
        let value = detail.value.unwrap_or(0);
        (
            Some(detail),
            Ok(ResolvedValue {
                value,
                is_offset: true,
                is_code: None,
                target_address: None,
            }),
        )
    }
}

/// Scan `regions` for `patterns` and resolve each match, with no section validation. Equivalent to
/// [`scan_in`] with an empty executable-region set: a pattern's `@section` expectation cannot be
/// checked because no section signal is supplied. Use [`scan_in`] on the live paths that have the
/// module's executable regions.
pub fn scan<S>(
    source: &S,
    module_base: usize,
    module_size: usize,
    regions: &[Region],
    patterns: &[Pattern],
    arch: Arch,
) -> ScanResult
where
    S: MemorySource + Sync,
{
    scan_in(
        source,
        module_base,
        module_size,
        regions,
        &[],
        patterns,
        arch,
        None,
    )
}

/// Scan and resolve like [`scan`], additionally validating each resolved address target against its
/// pattern's expected section. `code_regions` is the module's executable region set (a subset of the
/// module, regardless of which regions are being scanned); a target inside one counts as code, a
/// target elsewhere in the module as non-code. A pattern with `@section=code` whose target lands
/// outside `code_regions` is reported `Failed(OutOfExpectedSection)` rather than as a clean find.
/// Passing an empty `code_regions` disables the check, matching [`scan`].
#[allow(clippy::too_many_arguments)]
pub fn scan_in<S>(
    source: &S,
    module_base: usize,
    module_size: usize,
    regions: &[Region],
    code_regions: &[Region],
    patterns: &[Pattern],
    arch: Arch,
    cancel: Option<&AtomicBool>,
) -> ScanResult
where
    S: MemorySource + Sync,
{
    scan_chunked(
        source,
        module_base,
        module_size,
        regions,
        code_regions,
        patterns,
        arch,
        cancel,
        SCAN_CHUNK,
    )
}

/// Scan like [`scan_in`] and take the fingerprint of the code regions on the way, so that no block of them
/// has to be read twice and each is hashed while it is still in cache from being scanned.
#[allow(clippy::too_many_arguments)]
pub(crate) fn scan_in_fingerprinting<S>(
    source: &S,
    module_base: usize,
    module_size: usize,
    regions: &[Region],
    code_regions: &[Region],
    patterns: &[Pattern],
    arch: Arch,
    cancel: Option<&AtomicBool>,
) -> (ScanResult, Fingerprint)
where
    S: MemorySource + Sync,
{
    let pool = Pool::default();
    let cut = cut_out(regions, code_regions).and_then(|(code, rest)| {
        let hasher = ChunkHasher::new(fnv::OFFSET, code.iter().map(|span| span.size))?;
        Some((hasher, [code, rest].concat()))
    });
    let Some((hasher, spans)) = cut else {
        return rayon::join(
            || {
                scan_in(
                    source,
                    module_base,
                    module_size,
                    regions,
                    code_regions,
                    patterns,
                    arch,
                    cancel,
                )
            },
            || Fingerprint::of(source, code_regions),
        );
    };
    let module = Module {
        source,
        base: module_base,
        size: module_size,
        code_regions,
        arch,
    };
    let result = scan_spans(
        &module,
        &spans,
        BLOCK,
        patterns,
        cancel,
        &pool,
        Some(&hasher),
    );
    (result, hasher.finish().into())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn scan_chunked<S>(
    source: &S,
    module_base: usize,
    module_size: usize,
    regions: &[Region],
    code_regions: &[Region],
    patterns: &[Pattern],
    arch: Arch,
    cancel: Option<&AtomicBool>,
    chunk: usize,
) -> ScanResult
where
    S: MemorySource + Sync,
{
    let module = Module {
        source,
        base: module_base,
        size: module_size,
        code_regions,
        arch,
    };
    let spans: Vec<Span> = regions.iter().map(Span::of).collect();
    let pool = Pool::default();
    scan_spans(&module, &spans, chunk.max(1), patterns, cancel, &pool, None)
}

struct Module<'a, S> {
    source: &'a S,
    base: usize,
    size: usize,
    code_regions: &'a [Region],
    arch: Arch,
}

/// Scan `spans` block by block. The first ones go on to `hasher`, if there is one, once they are scanned.
fn scan_spans<'a, S: MemorySource>(
    module: &Module<'a, S>,
    spans: &[Span],
    block: usize,
    patterns: &[Pattern],
    cancel: Option<&AtomicBool>,
    pool: &'a Pool,
    hasher: Option<&ChunkHasher<'a>>,
) -> ScanResult {
    let compiled = compile_patterns(patterns);

    let max_len = compiled
        .iter()
        .filter_map(|c| c.cp.as_ref().map(CompiledPattern::len))
        .max()
        .unwrap_or(1);
    let overlap = max_len.max(RESOLVE_MARGIN);
    let units: Vec<Unit> = spans
        .iter()
        .flat_map(|span| span.units(block, overlap))
        .collect();
    let blocks: Vec<Block> = units
        .iter()
        .map(|unit| Block {
            base: unit.base,
            len: unit.read,
        })
        .collect();
    let code = match hasher.map_or(0, ChunkHasher::blocks) {
        0 => &units[..],
        hashed => &units[..hashed],
    };
    let index = ScannerIndex::build_for(
        compiled
            .iter()
            .enumerate()
            .filter_map(|(i, c)| c.cp.as_ref().map(|cp| (i, cp))),
        &sample_stats(module.source, code),
    );

    let scanning = Scanning {
        module,
        units,
        compiled: &compiled,
        index,
        hits: Mutex::default(),
        read_gaps: Mutex::default(),
        hasher,
    };
    blocks::feed(
        module.source,
        S::view_once,
        &blocks,
        pool,
        cancel,
        &scanning,
    );

    let hits = scanning.hits.into_inner();
    let read_gaps = scanning.read_gaps.into_inner();
    summarize(
        patterns,
        &compiled,
        &hits.unwrap_or_else(PoisonError::into_inner),
        read_gaps.unwrap_or_else(PoisonError::into_inner),
        module.base,
        module.size,
    )
}

// Finds and resolves the matches in each block.
struct Scanning<'a, 'b, S> {
    module: &'b Module<'a, S>,
    units: Vec<Unit>,
    compiled: &'b [CompiledPat],
    index: ScannerIndex<'b>,
    hits: Mutex<Vec<Hit>>,
    // A block that comes back shorter than asked for has hit an unreadable hole; the gap is recorded so
    // partial coverage is reported instead of silently dropped.
    read_gaps: Mutex<Vec<ReadGap>>,
    hasher: Option<&'b ChunkHasher<'a>>,
}

impl<'a, S: MemorySource> Visit<'a> for Scanning<'a, '_, S> {
    fn visit<'s>(&'s self, index: usize, bytes: Bytes<'a>, scope: &Scope<'s>)
    where
        'a: 's,
    {
        let unit = &self.units[index];
        if bytes.len() < unit.read
            && let Ok(mut gaps) = self.read_gaps.lock()
        {
            gaps.push(ReadGap {
                base: unit.base,
                requested: unit.read,
                got: bytes.len(),
            });
        }
        let mut found = Vec::new();
        self.index.scan(&bytes, unit.accept, |idx, off| {
            let addr = unit.base + off;
            let (detail, outcome) = resolve(
                &self.compiled[idx],
                self.module.source,
                self.module.base,
                self.module.size,
                self.module.code_regions,
                addr,
                &bytes[off..],
                self.module.arch,
            );
            found.push(Hit {
                pattern_idx: idx,
                addr,
                detail,
                outcome,
            });
        });
        if !found.is_empty()
            && let Ok(mut hits) = self.hits.lock()
        {
            hits.extend(found);
        }
        if let Some(hasher) = self.hasher
            && index < hasher.blocks()
        {
            hasher.visit(index, bytes, scope);
        }
    }
}

// Turn the raw matches into one row per pattern and the values that can be exported.
fn summarize(
    patterns: &[Pattern],
    compiled: &[CompiledPat],
    hits: &[Hit],
    mut read_gaps: Vec<ReadGap>,
    module_base: usize,
    module_size: usize,
) -> ScanResult {
    read_gaps.sort_by_key(|g| g.base);

    let total_matches = hits.len();
    let mut by_pattern: Vec<Vec<&Hit>> = vec![Vec::new(); patterns.len()];
    for hit in hits {
        by_pattern[hit.pattern_idx].push(hit);
    }

    let mut findings = Vec::new();
    let mut rows = Vec::new();
    let mut found = Vec::new();
    let mut matched_unresolved = Vec::new();
    let mut not_found = Vec::new();
    let mut warnings = Vec::new();

    for (idx, pattern) in patterns.iter().enumerate() {
        let base = pattern.base.as_str();
        let category = pattern.category.clone();
        let aob = pattern.signature.to_aob();
        let note = pattern.note.clone().unwrap_or_default();
        let group = &mut by_pattern[idx];
        let match_count = group.len();

        if group.is_empty() {
            not_found.push(pattern.name.clone());
            rows.push(PatternRow {
                name: base.to_string(),
                category,
                pattern: aob,
                value: None,
                is_offset: false,
                matches: 0,
                status: FindingStatus::NotFound,
                note,
                candidates: Vec::new(),
                confidence: 0,
                trace: None,
                trace_detail: None,
            });
            continue;
        }

        // The precise resolver op (granular label) this pattern lowered to, for the trace.
        let op_label = ResolveOp::from_spec(
            compiled[idx].spec,
            compiled[idx].instruction_offset,
            compiled[idx].operand_index,
        )
        .label();

        group.sort_by_key(|h| h.addr);
        if let Some(hit) = group.iter().find(|h| h.outcome.is_ok()) {
            let resolved = hit.outcome.as_ref().ok().copied().expect("outcome is ok");
            let value = resolved.value;
            let is_offset = resolved.is_offset;
            found.push(pattern.name.clone());
            // How many matches the pattern is expected to produce, honoring an explicit `@hits`; with
            // no schema it defaults to `Any`, preserving the legacy "more than one match is ambiguous".
            let expected_hits = pattern
                .resolve
                .as_ref()
                .map_or(ExpectedHits::Any, |plan| plan.expected_hits);
            let candidates: Vec<u64> = group
                .iter()
                .filter_map(|h| h.outcome.as_ref().ok().map(|r| r.value))
                .collect();
            let (status, hits_warning) = hits_status(expected_hits, match_count, &candidates);
            if let Some(w) = hits_warning {
                warnings.push(format!("{}: {w}", pattern.name));
            }
            // Only an unambiguous, satisfied match is exported as a normal offset. Anything else is
            // shown for inspection but kept out of findings, so it cannot silently become an entry in
            // offsets.h or a Cheat Engine table.
            if status.is_exportable() {
                findings.push(Finding {
                    name: base.to_string(),
                    category: category.clone(),
                    value,
                    is_offset,
                });
            }
            let confidence = confidence_of(&status, &candidates);
            let trace_detail = build_trace(
                base,
                &aob,
                op_label,
                hit.addr,
                module_base,
                module_size,
                hit.detail.as_ref(),
                Some(&resolved),
                None,
            );
            let trace = Some(trace_detail.human());
            rows.push(PatternRow {
                name: base.to_string(),
                category,
                pattern: aob,
                value: Some(value),
                is_offset,
                matches: match_count,
                status,
                note,
                candidates,
                confidence,
                trace,
                trace_detail: Some(trace_detail),
            });
        } else {
            // matched but nothing resolved: prefer a specific reason (a target out of the module, out
            // of its expected section, or a truncated deref) over a bare decode miss, since the
            // specific ones usually mean the signature landed on the wrong instruction.
            let failing = group
                .iter()
                .find(|h| {
                    matches!(
                        h.outcome,
                        Err(FailureReason::OutOfModule
                            | FailureReason::OutOfExpectedSection
                            | FailureReason::PartialRead)
                    )
                })
                .or_else(|| group.first());
            let reason = failing
                .and_then(|h| h.outcome.as_ref().err().cloned())
                .unwrap_or(FailureReason::Unresolved);
            let at = failing.map_or(0, |h| h.addr);
            let detail = failing.and_then(|h| h.detail.as_ref());
            matched_unresolved.push(pattern.name.clone());
            let trace_detail = build_trace(
                base,
                &aob,
                op_label,
                at,
                module_base,
                module_size,
                detail,
                None,
                Some(&reason),
            );
            let trace = Some(trace_detail.human());
            rows.push(PatternRow {
                name: base.to_string(),
                category,
                pattern: aob,
                value: None,
                is_offset: false,
                matches: match_count,
                status: FindingStatus::Failed(reason),
                note,
                candidates: Vec::new(),
                confidence: 0,
                trace,
                trace_detail: Some(trace_detail),
            });
        }
    }

    if let Some(w) = read_gap_warning(&read_gaps) {
        warnings.push(w);
    }

    ScanResult {
        findings,
        rows,
        found,
        matched_unresolved,
        not_found,
        total_matches,
        read_gaps,
        warnings,
    }
}

// A pattern compiled for scanning, carrying the resolver kind, expected section, and the explicit
// instruction/operand refinements pulled from its typed plan so resolution reads typed values rather
// than re-parsing the name.
pub(super) struct CompiledPat {
    pub(super) spec: ResolverSpec,
    pub(super) expected_section: Option<SectionKind>,
    pub(super) instruction_offset: usize,
    pub(super) operand_index: Option<usize>,
    pub(super) anchor: Option<ByteAnchor>,
    pub(super) cp: Option<CompiledPattern>,
}

pub(super) fn compile_patterns(patterns: &[Pattern]) -> Vec<CompiledPat> {
    patterns
        .iter()
        .map(|p| {
            // An explicit schema sets the resolver kind directly; otherwise it is derived from the
            // name suffix (the legacy form). The expected section, when present, comes only from the
            // explicit schema.
            let spec = p
                .resolve
                .as_ref()
                .map_or_else(|| Kind::classify(&p.name).0.spec(), |plan| plan.kind);
            let expected_section = p.resolve.as_ref().and_then(|plan| plan.expected_section);
            let (instruction_offset, operand_index) =
                p.resolve.as_ref().map_or((0, None), |plan| {
                    (plan.instruction_offset, plan.operand_index)
                });
            CompiledPat {
                spec,
                expected_section,
                instruction_offset,
                operand_index,
                anchor: p.resolve.as_ref().and_then(|plan| plan.anchor),
                cp: CompiledPattern::new(&p.signature),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::BufferSource;
    use crate::pattern::Arch;
    use crate::pattern::parse_patterns;

    #[test]
    fn scans_and_resolves_against_buffer() {
        let base = 0x1000usize;
        let mut data = vec![0u8; 64];
        data[0x10..0x14].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        data[0x20..0x27].copy_from_slice(&[0x48, 0x8D, 0x0D, 0x09, 0x00, 0x00, 0x00]);
        let source = BufferSource::new(base, data);
        let regions = [Region { base, size: 64 }];
        let patterns = parse_patterns("Foo = DE AD BE EF\nBar_PTR = 48 8D 0D ? ? ? ?", Arch::X64);

        let result = scan(&source, base, 64, &regions, &patterns, Arch::X64);

        let foo = result.findings.iter().find(|f| f.name == "Foo").unwrap();
        assert_eq!(foo.value, 0x10);
        assert!(!foo.is_offset);
        let bar = result.findings.iter().find(|f| f.name == "Bar").unwrap();
        assert_eq!(bar.value, 0x30);
        assert_eq!(result.found.len(), 2);
        assert!(result.not_found.is_empty());
        assert_eq!(result.rows.len(), 2);
        assert!(
            result
                .rows
                .iter()
                .all(|r| r.status == FindingStatus::FoundUnique)
        );
    }

    #[test]
    fn profile_match_count_equals_the_real_scan() {
        // ARCH-4 / PERF-1: the profiler must measure the shipping path, so its match count has to
        // equal what scan() finds for the same input (the divergent scan_parallel micro-bench that
        // counted matches a second, different way is gone).
        let base = 0x1000usize;
        let mut data = vec![0u8; 64];
        data[0x10..0x14].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        data[0x20..0x27].copy_from_slice(&[0x48, 0x8D, 0x0D, 0x09, 0x00, 0x00, 0x00]);
        let source = BufferSource::new(base, data);
        let regions = [Region { base, size: 64 }];
        let patterns = parse_patterns("Foo = DE AD BE EF\nBar_PTR = 48 8D 0D ? ? ? ?", Arch::X64);
        let scanned: usize = scan(&source, base, 64, &regions, &patterns, Arch::X64)
            .rows
            .iter()
            .map(|r| r.matches)
            .sum();
        let profiled = profile(&source, base, 64, &regions, &patterns, Arch::X64).matches;
        assert_eq!(
            profiled, scanned,
            "profiler match count must equal the real scan"
        );
    }

    #[test]
    fn reports_not_found_and_unresolved() {
        let base = 0x2000usize;
        let data = vec![0u8; 32];
        let source = BufferSource::new(base, data);
        let regions = [Region { base, size: 32 }];
        let patterns = parse_patterns("Missing = 11 22 33 44", Arch::X64);

        let result = scan(&source, base, 32, &regions, &patterns, Arch::X64);
        assert_eq!(result.not_found, vec!["Missing"]);
        assert!(result.findings.is_empty());
        assert_eq!(result.rows.len(), 1);
        assert_eq!(result.rows[0].status, FindingStatus::NotFound);
    }

    #[test]
    fn out_of_module_pointer_is_rejected_not_wrapped() {
        // a rip-relative lea whose target lands before the module base must not wrap into a
        // huge rva; it is reported as a failed resolve instead of a bogus finding.
        let base = 0x1_0000usize;
        let mut data = vec![0u8; 64];
        // 48 8D 0D <disp32> with a large negative displacement -> target far below base
        data[0x10..0x17].copy_from_slice(&[0x48, 0x8D, 0x0D, 0x00, 0x00, 0xFF, 0xFF]);
        let source = BufferSource::new(base, data);
        let regions = [Region { base, size: 64 }];
        let patterns = parse_patterns("Bad_PTR = 48 8D 0D ?? ?? ?? ??", Arch::X64);

        let result = scan(&source, base, 64, &regions, &patterns, Arch::X64);
        assert!(result.findings.is_empty());
        assert_eq!(result.rows.len(), 1);
        assert_eq!(
            result.rows[0].status,
            FindingStatus::Failed(FailureReason::OutOfModule)
        );
    }

    // A module [base, base+0x2000) whose first page is executable and second page is not, with a
    // rip-relative `lea rcx, [rip+disp]` at `lea_off` pointing at `target_off`. Used to exercise the
    // `@section` check: the same instruction can point into code or into data by choice of target.
    fn section_image(
        lea_off: usize,
        target_off: usize,
    ) -> (usize, Vec<u8>, [Region; 1], [Region; 1]) {
        let base = 0x1_0000usize;
        let mut data = vec![0u8; 0x2000];
        let lea_addr = base + lea_off;
        let target_addr = base + target_off;
        let disp = (target_addr as i64 - (lea_addr as i64 + 7)) as i32;
        data[lea_off] = 0x48;
        data[lea_off + 1] = 0x8D;
        data[lea_off + 2] = 0x0D;
        data[lea_off + 3..lea_off + 7].copy_from_slice(&disp.to_le_bytes());
        let regions = [Region { base, size: 0x2000 }];
        let code_regions = [Region { base, size: 0x1000 }];
        (base, data, regions, code_regions)
    }

    #[test]
    fn section_code_expectation_accepts_a_code_target() {
        // lea in the code page, target also in the code page -> @section=code is satisfied.
        let (base, data, regions, code) = section_image(0x100, 0x800);
        let source = BufferSource::new(base, data);
        let patterns = parse_patterns("P_PTR = 48 8D 0D ?? ?? ?? ?? @section=code", Arch::X64);
        let result = scan_in(
            &source,
            base,
            0x2000,
            &regions,
            &code,
            &patterns,
            Arch::X64,
            None,
        );
        assert_eq!(result.rows[0].status, FindingStatus::FoundUnique);
        assert_eq!(result.findings.len(), 1);
        assert!(result.rows[0].trace.as_deref().unwrap().contains("in code"));
    }

    #[test]
    fn section_code_expectation_rejects_a_non_code_target() {
        // lea in the code page, target in the data page -> @section=code must fail, not export.
        let (base, data, regions, code) = section_image(0x100, 0x1800);
        let source = BufferSource::new(base, data);
        let patterns = parse_patterns("P_PTR = 48 8D 0D ?? ?? ?? ?? @section=code", Arch::X64);
        let result = scan_in(
            &source,
            base,
            0x2000,
            &regions,
            &code,
            &patterns,
            Arch::X64,
            None,
        );
        assert_eq!(
            result.rows[0].status,
            FindingStatus::Failed(FailureReason::OutOfExpectedSection)
        );
        assert!(result.findings.is_empty());
        assert!(
            result.rows[0]
                .trace
                .as_deref()
                .unwrap()
                .contains("out of expected section")
        );
    }

    #[test]
    fn section_data_expectation_rejects_a_code_target() {
        // expecting data but the target is in the executable page -> failure.
        let (base, data, regions, code) = section_image(0x100, 0x800);
        let source = BufferSource::new(base, data);
        let patterns = parse_patterns("P_PTR = 48 8D 0D ?? ?? ?? ?? @section=data", Arch::X64);
        let result = scan_in(
            &source,
            base,
            0x2000,
            &regions,
            &code,
            &patterns,
            Arch::X64,
            None,
        );
        assert_eq!(
            result.rows[0].status,
            FindingStatus::Failed(FailureReason::OutOfExpectedSection)
        );
    }

    #[test]
    fn section_check_is_skipped_without_executable_regions() {
        // scan() supplies no executable regions, so a section expectation cannot be (and is not)
        // enforced: behavior is identical to having no @section directive. This keeps every existing
        // scan() caller unchanged.
        let (base, data, regions, _code) = section_image(0x100, 0x1800);
        let source = BufferSource::new(base, data);
        let patterns = parse_patterns("P_PTR = 48 8D 0D ?? ?? ?? ?? @section=code", Arch::X64);
        let result = scan(&source, base, 0x2000, &regions, &patterns, Arch::X64);
        assert_eq!(result.rows[0].status, FindingStatus::FoundUnique);
    }

    #[test]
    fn chunked_scan_finds_boundary_straddling_matches_once() {
        let base = 0x1000usize;
        let mut data = vec![0u8; 200];
        let sig = [0xDE, 0xAD, 0xBE, 0xEF, 0x11];
        // starts landing before, on, across, and in the overlap of 16-byte chunk boundaries
        let starts = [3usize, 33, 48, 64, 100, 190];
        for &s in &starts {
            data[s..s + sig.len()].copy_from_slice(&sig);
        }
        let source = BufferSource::new(base, data);
        let regions = [Region { base, size: 200 }];
        let patterns = parse_patterns("Foo = DE AD BE EF 11", Arch::X64);

        // a deliberately tiny chunk forces many boundaries; each match must appear exactly once
        let result = scan_chunked(
            &source,
            base,
            200,
            &regions,
            &[],
            &patterns,
            Arch::X64,
            None,
            16,
        );
        assert_eq!(result.total_matches, starts.len());
        assert_eq!(result.rows.len(), 1);
        assert_eq!(result.rows[0].matches, starts.len());
        assert!(matches!(
            result.rows[0].status,
            FindingStatus::FoundAmbiguous { candidates: 6 }
        ));
        // an ambiguous match is reported but never exported as a normal offset
        assert!(result.findings.is_empty());
    }

    #[test]
    fn a_large_pattern_set_finds_every_pattern() {
        let base = 0x1000usize;
        let count = 36;
        let mut data = vec![0u8; count * 8];
        let mut text = String::new();
        for i in 0..count {
            let off = i * 8;
            let b = i as u8;
            data[off..off + 4].copy_from_slice(&[b, 0xAA, 0x5A, 0xBB]);
            text.push_str(&format!("P{i} = {b:02X} AA 5A BB\n"));
        }
        let source = BufferSource::new(base, data);
        let regions = [Region {
            base,
            size: count * 8,
        }];
        let patterns = parse_patterns(&text, Arch::X64);

        let result = scan(&source, base, count * 8, &regions, &patterns, Arch::X64);
        assert_eq!(result.found.len(), count);
        assert!(result.not_found.is_empty());
    }

    fn assert_same(a: &ScanResult, b: &ScanResult) {
        let rows = |r: &ScanResult| -> Vec<String> {
            let row = |r: &PatternRow| {
                format!(
                    "{} {:?} {} {:?} {:?} {:?}",
                    r.name, r.value, r.matches, r.status, r.candidates, r.trace
                )
            };
            r.rows.iter().map(row).collect()
        };
        assert_eq!(rows(a), rows(b));
        assert_eq!(a.findings, b.findings);
        assert_eq!(a.total_matches, b.total_matches);
        assert_eq!(a.warnings, b.warnings);
    }

    // Code of whole blocks and a rest, starting and ending in the middle of what is scanned, with matches
    // across every kind of border.
    #[test]
    fn fingerprinting_on_the_way_changes_neither_the_scan_nor_the_fingerprint() {
        const BASE: usize = 0x40_0000;
        const SIZE: usize = 17 * BLOCK + 0x321;
        let mut data: Vec<u8> = (0..SIZE).map(|i| (i * 31 + i / 977) as u8).collect();
        let code = [
            Region {
                base: BASE + 9 * BLOCK,
                size: 6 * BLOCK + 0x777,
            },
            Region {
                base: BASE + 0x2345,
                size: 7 * BLOCK + 0x10,
            },
        ];
        let mark = [0xDE, 0xAD, 0xBE, 0xEF, 0x13, 0x37];
        let borders = code.iter().flat_map(|c| [c.base, c.base + BLOCK, c.end()]);
        for at in borders.chain([BASE + BLOCK, BASE + SIZE - 4 * BLOCK]) {
            let at = at - BASE - 3;
            data[at..at + mark.len()].copy_from_slice(&mark);
        }
        data[SIZE - mark.len()..].copy_from_slice(&mark);
        let patterns = parse_patterns(
            "Mark = DE AD BE EF 13 37\nPart = AD ? EF\nNone = 01 02 03 05 08 0D",
            Arch::X64,
        );
        let whole = [Region {
            base: BASE,
            size: SIZE,
        }];
        let lent = BufferSource::new(BASE, data.clone());
        for (regions, cap) in [
            (&whole[..], SIZE),
            (&code[..], SIZE),
            (&whole[..], SIZE / 2),
        ] {
            let copied = CappedSource {
                base: BASE,
                data: data.clone(),
                cap,
            };
            let alone = scan_in(
                &copied,
                BASE,
                SIZE,
                regions,
                &code,
                &patterns,
                Arch::X64,
                None,
            );
            assert!(alone.total_matches > 4);
            let stamp = Fingerprint::of(&copied, &code);
            let (result, fingerprint) = scan_in_fingerprinting(
                &copied,
                BASE,
                SIZE,
                regions,
                &code,
                &patterns,
                Arch::X64,
                None,
            );
            assert_same(&result, &alone);
            assert_eq!(fingerprint, stamp);
            if cap == SIZE {
                let (result, fingerprint) = scan_in_fingerprinting(
                    &lent,
                    BASE,
                    SIZE,
                    regions,
                    &code,
                    &patterns,
                    Arch::X64,
                    None,
                );
                assert_same(&result, &alone);
                assert_eq!(fingerprint, stamp);
            }
        }
    }

    #[test]
    fn code_outside_the_scanned_regions_is_still_fingerprinted() {
        let source = BufferSource::new(0x1000, (0..0x3000).map(|i| i as u8).collect());
        let region = |base, size| Region { base, size };
        let code = [region(0x1800, 0x1000)];
        // Not scanned at all, scanned in part, and scanned twice.
        for regions in [
            vec![region(0x3000, 0x1000)],
            vec![region(0x1000, 0x1000)],
            vec![region(0x1000, 0x3000), region(0x1000, 0x3000)],
        ] {
            assert!(cut_out(&regions, &code).is_none());
            let (_, fingerprint) = scan_in_fingerprinting(
                &source,
                0x1000,
                0x3000,
                &regions,
                &code,
                &parse_patterns("Any = 10 11 12", Arch::X64),
                Arch::X64,
                None,
            );
            assert_eq!(fingerprint, Fingerprint::of(&source, &code));
        }
    }

    // A source that can only read the first `cap` bytes of its buffer, so a window past the cap reads
    // short. Models a decommitted or guarded tail in a live module.
    struct CappedSource {
        base: usize,
        data: Vec<u8>,
        cap: usize,
    }

    impl MemorySource for CappedSource {
        fn read_into(&self, address: usize, buf: &mut [u8]) -> std::io::Result<usize> {
            if address < self.base {
                return Err(std::io::Error::from(std::io::ErrorKind::InvalidInput));
            }
            let off = address - self.base;
            if off >= self.cap {
                return Ok(0);
            }
            let avail = (self.cap - off).min(self.data.len().saturating_sub(off));
            let n = buf.len().min(avail);
            buf[..n].copy_from_slice(&self.data[off..off + n]);
            Ok(n)
        }
    }

    #[test]
    fn scan_reports_partial_reads_and_keeps_readable_matches() {
        let base = 0x1000usize;
        let mut data = vec![0u8; 0x200];
        data[0x10..0x14].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        // the last 0x80 bytes are unreadable
        let source = CappedSource {
            base,
            data,
            cap: 0x180,
        };
        let regions = [Region { base, size: 0x200 }];
        let patterns = parse_patterns("Foo = DE AD BE EF", Arch::X64);
        let result = scan(&source, base, 0x200, &regions, &patterns, Arch::X64);

        assert!(
            !result.read_gaps.is_empty(),
            "a short read must be recorded"
        );
        assert!(result.unread_bytes() > 0);
        assert!(
            result.warnings.iter().any(|w| w.contains("partial reads")),
            "a partial-read advisory must be surfaced"
        );
        // the match in the readable region is still found
        assert_eq!(result.rows[0].status, FindingStatus::FoundUnique);
    }

    #[test]
    fn hits_unique_flags_multiple_matches_and_warns() {
        let base = 0x1000usize;
        let mut data = vec![0u8; 0x100];
        data[0x10..0x12].copy_from_slice(&[0xCA, 0xFE]);
        data[0x40..0x42].copy_from_slice(&[0xCA, 0xFE]);
        let source = BufferSource::new(base, data);
        let regions = [Region { base, size: 0x100 }];
        let patterns = parse_patterns("Amb = CA FE @hits=unique", Arch::X64);
        let result = scan(&source, base, 0x100, &regions, &patterns, Arch::X64);

        assert!(matches!(
            result.rows[0].status,
            FindingStatus::FoundAmbiguous { candidates: 2 }
        ));
        assert!(result.findings.is_empty(), "ambiguous must never export");
        assert!(
            result
                .warnings
                .iter()
                .any(|w| w.contains("expected a unique match"))
        );
    }

    #[test]
    fn hits_at_least_makes_a_single_match_nonexportable() {
        let base = 0x1000usize;
        let mut data = vec![0u8; 0x100];
        data[0x10..0x12].copy_from_slice(&[0xCA, 0xFE]);
        let source = BufferSource::new(base, data);
        let regions = [Region { base, size: 0x100 }];

        // default: a single match is a unique, exportable find
        let default = scan(
            &source,
            base,
            0x100,
            &regions,
            &parse_patterns("Solo = CA FE", Arch::X64),
            Arch::X64,
        );
        assert_eq!(default.rows[0].status, FindingStatus::FoundUnique);
        assert_eq!(default.findings.len(), 1);

        // @hits=>=2: the same single match no longer satisfies the expectation, so it is not exported
        let strict = scan(
            &source,
            base,
            0x100,
            &regions,
            &parse_patterns("Solo = CA FE @hits=>=2", Arch::X64),
            Arch::X64,
        );
        assert!(matches!(
            strict.rows[0].status,
            FindingStatus::FoundAmbiguous { .. }
        ));
        assert!(strict.findings.is_empty());
        assert!(
            strict
                .warnings
                .iter()
                .any(|w| w.contains("expected at least 2"))
        );
    }

    #[test]
    fn structured_trace_exposes_resolver_facts() {
        let base = 0x1000usize;
        let mut data = vec![0u8; 64];
        data[0x20..0x27].copy_from_slice(&[0x48, 0x8D, 0x0D, 0x09, 0x00, 0x00, 0x00]);
        let source = BufferSource::new(base, data);
        let regions = [Region { base, size: 64 }];
        let patterns = parse_patterns("Bar_PTR = 48 8D 0D ? ? ? ?", Arch::X64);
        let result = scan(&source, base, 64, &regions, &patterns, Arch::X64);

        let trace = result.rows[0]
            .trace_detail
            .as_ref()
            .expect("a found row carries a structured trace");
        assert_eq!(trace.resolver, "rip-relative memory");
        assert_eq!(trace.match_rva, Some(0x20));
        assert_eq!(trace.target_rva, Some(0x30));
        assert_eq!(trace.mnemonic.as_deref(), Some("lea"));
        assert_eq!(trace.operand_kind.as_deref(), Some("memory"));
        assert!(trace.failure.is_none());
        // the human one-liner is derived from the struct and stays compatible
        assert!(result.rows[0].trace.as_deref().unwrap().contains("0x30"));
    }

    #[test]
    fn structured_trace_records_section_failure() {
        // a rip-relative lea in the code page pointing into the data page, with @section=code
        let (base, data, regions, code) = section_image(0x100, 0x1800);
        let source = BufferSource::new(base, data);
        let patterns = parse_patterns("P_PTR = 48 8D 0D ?? ?? ?? ?? @section=code", Arch::X64);
        let result = scan_in(
            &source,
            base,
            0x2000,
            &regions,
            &code,
            &patterns,
            Arch::X64,
            None,
        );
        let trace = result.rows[0].trace_detail.as_ref().unwrap();
        assert_eq!(trace.failure.as_deref(), Some("out of expected section"));
    }

    fn anchored_image() -> BufferSource {
        let mut data = vec![0u8; 0x100];
        data[0x00..0x05].copy_from_slice(&[0xE8, 0x3B, 0x00, 0x00, 0x00]);
        data[0x05..0x0C].copy_from_slice(&[0x48, 0x8B, 0x81, 0x78, 0x56, 0x00, 0x00]);
        data[0x44..0x4B].copy_from_slice(&[0x48, 0x8D, 0x0D, 0x35, 0x00, 0x00, 0x00]);
        data[0x4B..0x50].copy_from_slice(&[0xB8, 0x44, 0x33, 0x22, 0x11]);
        BufferSource::new(0x1000, data)
    }

    #[test]
    fn byte_anchors_resolve_the_instruction_at_that_offset_or_inside_the_callee() {
        let source = anchored_image();
        let regions = [Region {
            base: 0x1000,
            size: 0x100,
        }];
        let sig = "E8 ?? ?? ?? ?? 48 8B 81";
        let text = [
            format!("Site = {sig} @kind=direct @at=5"),
            format!("Field = {sig} @kind=off @at=5"),
            format!("Entry = {sig} @kind=direct @callee=4"),
            format!("Global = {sig} @kind=ptr @callee=4"),
            format!("Constant = {sig} @kind=imm @callee=0xB"),
            format!("NoImmediate = {sig} @kind=imm @at=5"),
        ]
        .join(
            "
",
        );
        let patterns = parse_patterns(&text, Arch::X64);
        let result = scan(&source, 0x1000, 0x100, &regions, &patterns, Arch::X64);
        let value = |name: &str| {
            result
                .findings
                .iter()
                .find(|f| f.name == name)
                .map(|f| f.value)
        };
        assert_eq!(value("Site"), Some(0x05));
        assert_eq!(value("Field"), Some(0x5678));
        assert_eq!(value("Entry"), Some(0x44));
        assert_eq!(value("Global"), Some(0x80));
        assert_eq!(value("Constant"), Some(0x1122_3344));
        assert_eq!(value("NoImmediate"), None);
        assert_eq!(result.matched_unresolved, vec!["NoImmediate".to_string()]);
    }

    #[test]
    fn agree_accepts_repeated_matches_only_while_they_resolve_to_one_value() {
        let site = [0x48, 0x8B, 0x81, 0x78, 0x56, 0x00, 0x00];
        let mut data = vec![0u8; 0x40];
        data[0x08..0x0F].copy_from_slice(&site);
        data[0x20..0x27].copy_from_slice(&site);
        let regions = [Region {
            base: 0x1000,
            size: 0x40,
        }];
        let patterns = parse_patterns("F = 48 8B 81 ?? ?? ?? ?? @kind=off @hits=agree", Arch::X64);

        let agreed = scan(
            &BufferSource::new(0x1000, data.clone()),
            0x1000,
            0x40,
            &regions,
            &patterns,
            Arch::X64,
        );
        assert_eq!(agreed.rows[0].status, FindingStatus::FoundUnique);
        assert_eq!(agreed.rows[0].matches, 2);
        assert_eq!(agreed.findings[0].value, 0x5678);
        assert!(agreed.warnings.is_empty());

        data[0x23] = 0x79;
        let split = scan(
            &BufferSource::new(0x1000, data),
            0x1000,
            0x40,
            &regions,
            &patterns,
            Arch::X64,
        );
        assert_eq!(
            split.rows[0].status,
            FindingStatus::FoundAmbiguous { candidates: 2 }
        );
        assert!(split.findings.is_empty());
        assert!(split.warnings[0].contains("2 distinct values"));
    }
}
