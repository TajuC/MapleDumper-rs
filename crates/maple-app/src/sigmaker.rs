//! The Signature Maker feature: inspect a PE for packing, and generate
//! cross-version byte signatures (AOB / ref-RVA / cross) over a set of client
//! binaries and, optionally, a module snapshotted from a running process, with
//! per-job progress events and holdout validation.

use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};

use maple_core::{
    FileImage, FunctionInsight, ImageInput, ModuleSnapshot, NegativeEvidence, SigCandidate,
    SigOptions, SigReport, SigStage, TargetSpec, apply_negatives, generate_cross_with_progress,
    generate_with_progress, inspect_function, make_string_anchor, negative_corpus_hits,
    signature_line,
};
use tauri::Emitter;

use crate::state::AppState;

/// Where an address-based job's reference build comes from.
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
enum RefSource {
    File { path: String },
    Live,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum SigJob {
    Aob {
        sig: String,
    },
    Ref {
        reference: RefSource,
        rva: String,
    },
    Cross {
        sig: String,
        reference: RefSource,
        rva: String,
    },
}

/// A running process whose mapped module serves as a build. An empty `module` means the process's
/// main module.
#[derive(Deserialize)]
struct LiveSource {
    process: String,
    #[serde(default)]
    module: String,
}

#[derive(Deserialize)]
pub struct SigGenRequest {
    clients: Vec<String>,
    jobs: Vec<SigJob>,
    #[serde(default)]
    negatives: Vec<String>,
    #[serde(default)]
    live: Option<LiveSource>,
}

#[derive(Serialize)]
pub struct PeInfoView {
    name: String,
    arch: String,
    packed: bool,
    reasons: Vec<String>,
    max_entropy: f64,
}

#[derive(Serialize)]
struct PerVerView {
    label: String,
    match_rva: Option<String>,
    resolved_target_rva: Option<String>,
    target_type: Option<String>,
    fingerprint_similarity: Option<f64>,
    /// A freshly minted byte signature unique to THIS build, when the original AOB no longer matches
    /// because the build was recompiled. Lets the user actually scan for the relocated function.
    aob: Option<String>,
}

/// The cross-anchor evidence behind a relocated candidate: which channel located it, how many independent
/// channels agreed, which ones, and whether any disagreed. Surfacing this is what turns an opaque
/// "relocated" result into an auditable one.
#[derive(Serialize)]
struct RelocLedgerView {
    anchor: String,
    support: usize,
    corroborators: Vec<String>,
    conflict: bool,
}

/// One candidate function in a build that could not be uniquely relocated (a member of a structural
/// family). The user disambiguates manually; each carries its own minted AOB where one could be made.
#[derive(Serialize)]
struct ShortlistEntryView {
    rva: String,
    similarity: f64,
    aob: Option<String>,
}

#[derive(Serialize)]
struct ShortlistView {
    label: String,
    candidates: Vec<ShortlistEntryView>,
}

/// The image base of one build, so the frontend can render absolute addresses (base + rva) in addition
/// to RVAs without re-reading the PE.
#[derive(Serialize)]
struct BuildBaseView {
    label: String,
    base: String,
}

#[derive(Serialize)]
struct ScoreView {
    uniqueness: u32,
    stability: u32,
    entropy: u32,
    semantic: u32,
    resolver_confidence: u32,
    cross_build: u32,
    final_score: u32,
}

#[derive(Serialize)]
struct SigCandView {
    aob: String,
    suffix: String,
    grade: String,
    score: u32,
    scores: ScoreView,
    reasons: Vec<String>,
    bytes: usize,
    fixed: usize,
    wildcards: usize,
    fixed_ratio: f64,
    reloc_safe: bool,
    per_version: Vec<PerVerView>,
    diags: Vec<String>,
    /// Present only for relocated candidates: the cross-anchor evidence ledger. `None` for a plain
    /// cross-build byte signature (its bytes already match every build, no relocation reasoning involved).
    relocation: Option<RelocLedgerView>,
}

#[derive(Serialize)]
struct SigInputView {
    label: String,
    packed: bool,
    reasons: Vec<String>,
}

#[derive(Serialize)]
struct SigHoldoutView {
    held_out: String,
    generated: bool,
    matched: bool,
}

#[derive(Serialize)]
struct NegHitView {
    label: String,
    count: usize,
}

#[derive(Serialize)]
struct NegSummaryView {
    modules_scanned: usize,
    modules_hit: usize,
    total_hits: usize,
    max_hits_per_module: usize,
}

#[derive(Serialize)]
struct AobRangeView {
    aob: String,
    minted_in: String,
    first: String,
    last: String,
    labels: Vec<String>,
}

#[derive(Serialize)]
struct SigReportView {
    arch: String,
    unique_builds: usize,
    inputs: Vec<SigInputView>,
    duplicate_groups: Vec<(String, Vec<String>)>,
    chosen: Option<SigCandView>,
    alternates: Vec<SigCandView>,
    rejected: Vec<SigCandView>,
    /// The structural family for a target that could not be uniquely pinned: per build, the near-equal
    /// candidate functions with their similarity and a minted AOB. The honest fallback so a declined
    /// result is still actionable instead of an empty "no signature".
    shortlists: Vec<ShortlistView>,
    aob_ranges: Vec<AobRangeView>,
    diagnostics: Vec<String>,
    holdout: Vec<SigHoldoutView>,
    string_anchor: Option<String>,
    negative_hits: Vec<NegHitView>,
    negative_summary: Option<NegSummaryView>,
    /// Per-build image bases, so the UI can show absolute addresses (base + rva) when the user prefers
    /// them over RVAs.
    bases: Vec<BuildBaseView>,
}

#[derive(Serialize)]
struct CrossView {
    expected_rva: String,
    matched_rva: Option<String>,
    agrees: bool,
}

#[derive(Serialize)]
struct SigJobResultView {
    label: String,
    report: Option<SigReportView>,
    cross: Option<CrossView>,
    error: Option<String>,
}

#[derive(Serialize)]
pub struct SigGenResponse {
    jobs: Vec<SigJobResultView>,
    warnings: Vec<String>,
}

fn sig_cand_view(c: &SigCandidate) -> SigCandView {
    SigCandView {
        aob: c.aob.clone(),
        suffix: c.suffix.as_str().to_string(),
        grade: c.grade.letter().to_string(),
        score: c.score,
        scores: ScoreView {
            uniqueness: c.scores.uniqueness,
            stability: c.scores.stability,
            entropy: c.scores.entropy,
            semantic: c.scores.semantic,
            resolver_confidence: c.scores.resolver_confidence,
            cross_build: c.scores.cross_build,
            final_score: c.scores.final_score,
        },
        reasons: c.reasons.clone(),
        bytes: c.bytes_len,
        fixed: c.fixed,
        wildcards: c.wildcards,
        fixed_ratio: c.fixed_ratio,
        reloc_safe: c.reloc_safe,
        per_version: c
            .per_version
            .iter()
            .map(|p| PerVerView {
                label: p.label.clone(),
                match_rva: p.match_rva.map(|v| format!("0x{v:X}")),
                resolved_target_rva: p.resolved_target_rva.map(|v| format!("0x{v:X}")),
                target_type: p.target_kind.map(|k| k.wire_str().to_string()),
                fingerprint_similarity: p.fingerprint_similarity,
                aob: p.aob.clone(),
            })
            .collect(),
        diags: c.diags.iter().map(|d| d.to_string()).collect(),
        relocation: c.relocation.as_ref().map(|l| RelocLedgerView {
            anchor: l.anchor.clone(),
            support: l.support,
            corroborators: l.corroborators.clone(),
            conflict: l.conflict,
        }),
    }
}

fn sig_report_view(r: &SigReport) -> SigReportView {
    SigReportView {
        arch: r.arch.label().to_string(),
        unique_builds: r.unique_builds,
        inputs: r
            .inputs
            .iter()
            .map(|i| SigInputView {
                label: i.label.clone(),
                packed: i.packed,
                reasons: i.reasons.clone(),
            })
            .collect(),
        duplicate_groups: r
            .duplicate_groups
            .iter()
            .map(|g| (format!("{:016X}", g.code_hash), g.labels.clone()))
            .collect(),
        chosen: r.chosen.as_ref().map(sig_cand_view),
        alternates: r.alternates.iter().map(sig_cand_view).collect(),
        rejected: r.rejected.iter().map(sig_cand_view).collect(),
        shortlists: r
            .shortlists
            .iter()
            .map(|s| ShortlistView {
                label: s.label.clone(),
                candidates: s
                    .entries
                    .iter()
                    .map(|e| ShortlistEntryView {
                        rva: format!("0x{:X}", e.rva),
                        similarity: e.similarity,
                        aob: e.aob.clone(),
                    })
                    .collect(),
            })
            .collect(),
        aob_ranges: r
            .aob_ranges
            .iter()
            .map(|rg| AobRangeView {
                aob: rg.aob.clone(),
                minted_in: rg.minted_in.clone(),
                first: rg.first_label.clone(),
                last: rg.last_label.clone(),
                labels: rg.labels.clone(),
            })
            .collect(),
        diagnostics: r.diagnostics.iter().map(|d| d.to_string()).collect(),
        holdout: Vec::new(),
        string_anchor: None,
        negative_hits: Vec::new(),
        negative_summary: None,
        bases: Vec::new(),
    }
}

fn holdout_views(
    inputs: &[ImageInput],
    spec: &TargetSpec,
    opts: &SigOptions,
) -> Vec<SigHoldoutView> {
    maple_core::holdout_validate(inputs, spec, opts)
        .into_iter()
        .map(|h| SigHoldoutView {
            held_out: h.held_out,
            generated: h.generated,
            matched: h.matched_holdout,
        })
        .collect()
}

// A string-anchored pattern for the chosen target: locate its matched build and rva and read the
// distinctive string the function references, so the user gets the patch-survivable form too.
fn string_anchor_line(r: &SigReport, inputs: &[ImageInput]) -> Option<String> {
    let chosen = r.chosen.as_ref()?;
    let anchor = chosen.per_version.iter().find_map(|pv| {
        let rva = pv.match_rva?;
        let img = inputs.iter().find(|i| i.label == pv.label)?;
        make_string_anchor(img, rva as usize)
    })?;
    Some(match &anchor.also {
        Some(also) => format!("@string={} @also={also}", anchor.text),
        None => format!("@string={}", anchor.text),
    })
}

fn enrich_report(
    r: &SigReport,
    inputs: &[ImageInput],
    negatives: &[ImageInput],
    spec: &TargetSpec,
    opts: &SigOptions,
) -> SigReportView {
    // Score the negative corpus once, then fold it into the chosen candidate before rendering so the
    // grade the UI shows already reflects that the signature also hits unrelated modules (the same
    // adjustment the CLI makes), rather than only listing the hits beside an unchanged grade.
    let hits = match &r.chosen {
        Some(chosen) if !negatives.is_empty() => negative_corpus_hits(&chosen.aob, negatives),
        _ => Vec::new(),
    };
    let mut adjusted = r.clone();
    // Score the negative corpus into the chosen candidate once and reuse the evidence for the view,
    // rather than building NegativeEvidence a second time for the summary (ARCH-8).
    let summary = (!negatives.is_empty()).then(|| {
        let counts: Vec<usize> = hits.iter().map(|h| h.count).collect();
        match adjusted.chosen.as_mut() {
            Some(chosen) => apply_negatives(chosen, negatives.len(), &counts),
            None => NegativeEvidence::from_hits(negatives.len(), &counts),
        }
    });

    let mut view = sig_report_view(&adjusted);
    view.holdout = holdout_views(inputs, spec, opts);
    view.string_anchor = string_anchor_line(&adjusted, inputs);
    // Per-build image bases, so the UI can render absolute addresses (base + rva) on demand.
    view.bases = inputs
        .iter()
        .map(|i| BuildBaseView {
            label: i.label.clone(),
            base: format!("0x{:X}", i.base),
        })
        .collect();
    if let Some(summary) = summary {
        view.negative_hits = hits
            .into_iter()
            .map(|h| NegHitView {
                label: h.label,
                count: h.count,
            })
            .collect();
        view.negative_summary = Some(NegSummaryView {
            modules_scanned: summary.modules_scanned,
            modules_hit: summary.modules_hit,
            total_hits: summary.total_hits,
            max_hits_per_module: summary.max_hits_per_module,
        });
    }
    view
}

fn image_input(
    label: String,
    img: &FileImage,
    packed: bool,
    reasons: Vec<String>,
) -> ImageInput<'_> {
    ImageInput {
        label,
        source: img,
        base: img.base(),
        size: img.size(),
        code_regions: img.code_regions(),
        regions: img.regions(),
        import: img.import_range(),
        arch: img.arch(),
        code_hash: img.code_hash(),
        packed,
        pack_reasons: reasons,
        reloc: Some(img),
    }
}

#[tauri::command]
pub fn inspect_pe(path: String) -> Result<PeInfoView, String> {
    let img = FileImage::open(std::path::Path::new(&path)).map_err(|e| e.to_string())?;
    let report = img.pack_report();
    let name = std::path::Path::new(&path)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.clone());
    Ok(PeInfoView {
        name,
        arch: img.arch().label().to_string(),
        packed: report.likely_packed,
        reasons: report.reasons,
        max_entropy: report.max_code_entropy,
    })
}

#[derive(Serialize)]
struct DisasmLineView {
    rva: String,
    bytes: String,
    text: String,
}

#[derive(Serialize)]
struct VtableInsightView {
    table_rva: String,
    slot: usize,
    slot_count: usize,
    class_name: Option<String>,
}

#[derive(Serialize)]
pub struct FunctionInsightView {
    /// Image base, so the UI can render absolute addresses (base + rva).
    base: String,
    query_rva: String,
    entry_rva: String,
    instr_count: usize,
    blocks: usize,
    calls: usize,
    branches: usize,
    returns: usize,
    xref_count: usize,
    constants: Vec<String>,
    strings: Vec<String>,
    callers: Vec<String>,
    callees: Vec<String>,
    imports: Vec<String>,
    string_anchor: Option<String>,
    vtable: Option<VtableInsightView>,
    disasm: Vec<DisasmLineView>,
}

fn insight_view(i: &FunctionInsight, base: usize) -> FunctionInsightView {
    let hex = |v: u64| format!("0x{v:X}");
    FunctionInsightView {
        base: format!("0x{base:X}"),
        query_rva: hex(i.query_rva),
        entry_rva: hex(i.entry_rva),
        instr_count: i.instr_count,
        blocks: i.blocks,
        calls: i.calls,
        branches: i.branches,
        returns: i.returns,
        xref_count: i.xref_count,
        constants: i.constants.iter().map(|c| format!("0x{c:X}")).collect(),
        strings: i.strings.clone(),
        callers: i.callers.iter().copied().map(hex).collect(),
        callees: i.callees.iter().copied().map(hex).collect(),
        imports: i.imports.clone(),
        string_anchor: i.string_anchor.clone(),
        vtable: i.vtable.as_ref().map(|v| VtableInsightView {
            table_rva: hex(v.table_rva),
            slot: v.slot,
            slot_count: v.slot_count,
            class_name: v.class_name.clone(),
        }),
        disasm: i
            .disasm
            .iter()
            .map(|d| DisasmLineView {
                rva: hex(d.rva),
                bytes: d.bytes.clone(),
                text: d.text.clone(),
            })
            .collect(),
    }
}

/// Deep per-function analysis of one address in a client binary, for the desktop "Investigate" panel:
/// the function's CFG-lite shape, cross-references, callers/callees, imported APIs, referenced strings and
/// constants, vtable/RTTI membership, and a disassembly listing.
#[tauri::command]
pub fn inspect_address(path: String, rva: String) -> Result<FunctionInsightView, String> {
    let img = FileImage::open(std::path::Path::new(&path)).map_err(|e| e.to_string())?;
    let report = img.pack_report();
    let name = std::path::Path::new(&path)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.clone());
    let input = image_input(name, &img, report.likely_packed, report.reasons);
    let clean = rva.trim().trim_start_matches("0x").trim_start_matches("0X");
    let rva_n = usize::from_str_radix(clean, 16).map_err(|_| format!("invalid address: {rva}"))?;
    if rva_n >= img.size() {
        return Err(format!("address 0x{rva_n:X} is outside the image"));
    }
    let insight = inspect_function(&input, rva_n);
    Ok(insight_view(&insight, img.base()))
}

#[derive(Clone, Serialize)]
struct SigProgress {
    phase: &'static str,
    label: String,
    index: u32,
    total: u32,
    job: u32,
    jobs: u32,
}

fn stage_phase(stage: SigStage) -> (&'static str, u32, u32) {
    match stage {
        SigStage::Deduplicating => ("dedup", 0, 0),
        SigStage::ReadingCode { build, total } => ("read", build as u32, total as u32),
        SigStage::LocatingTarget => ("locate", 0, 0),
        SigStage::ScanningDirect => ("direct", 0, 0),
        SigStage::ScanningCallJmp => ("branch", 0, 0),
        SigStage::ScanningPtr => ("ptr", 0, 0),
        SigStage::Scoring => ("score", 0, 0),
    }
}

const CANCELLED: &str = "signature generation cancelled";

struct LiveCapture {
    module: String,
    snapshot: ModuleSnapshot,
}

#[cfg(windows)]
fn capture_live(src: &LiveSource, cancel: &AtomicBool) -> Result<LiveCapture, String> {
    use maple_core::{AttachOptions, Locator, Target};

    let process = src.process.trim();
    if process.is_empty() {
        return Err("enter the live process to use as the reference".to_string());
    }
    let module = match src.module.trim() {
        "" => process,
        m => m,
    };
    let opts = AttachOptions {
        wait: false,
        timeout: None,
        poll: std::time::Duration::from_millis(300),
    };
    let failed = |what: String| {
        move |e: std::io::Error| {
            if e.kind() == std::io::ErrorKind::Interrupted {
                CANCELLED.to_string()
            } else {
                format!("{what}: {e}")
            }
        }
    };
    let target = Target::attach(&Locator::Name(process.to_string()), module, &opts, cancel)
        .map_err(failed(format!("attach to {process}")))?;
    let snapshot = ModuleSnapshot::capture(
        &target,
        target.module.base,
        target.module.size,
        &target.regions(),
        &target.code_regions(),
        Some(cancel),
    )
    .map_err(failed(format!("read {module} from {process}")))?;
    Ok(LiveCapture {
        module: module.to_string(),
        snapshot,
    })
}

#[cfg(not(windows))]
fn capture_live(_src: &LiveSource, _cancel: &AtomicBool) -> Result<LiveCapture, String> {
    Err("a live process reference is only available on Windows".to_string())
}

fn parse_hex(raw: &str) -> Option<u64> {
    let hex = raw.trim();
    let hex = hex
        .strip_prefix("0x")
        .or_else(|| hex.strip_prefix("0X"))
        .unwrap_or(hex);
    u64::from_str_radix(hex, 16).ok()
}

fn module_stem(name: &str) -> String {
    let lower = name.trim().to_ascii_lowercase();
    match lower.rsplit_once('.') {
        Some((stem, "exe" | "dll")) => stem.to_string(),
        _ => lower,
    }
}

/// Resolve an address typed against a live module to an RVA. A bare value is the absolute address a
/// debugger shows; `module+offset` (or `+offset`) gives the offset directly. The two forms are kept
/// distinct because on a 32-bit client a value like 0x4D6D95 is a valid RVA and a valid VA at once.
fn live_rva(raw: &str, module: &str, base: usize, size: usize) -> Result<u64, String> {
    let text = raw.trim();
    let end = base as u64 + size as u64;
    if let Some((name, off)) = text.rsplit_once('+') {
        if !name.trim().is_empty() && module_stem(name) != module_stem(module) {
            return Err(format!(
                "'{text}' names {}, but the live reference is {module}",
                name.trim()
            ));
        }
        let rva = parse_hex(off).ok_or_else(|| format!("invalid offset in '{text}'"))?;
        return if rva < size as u64 {
            Ok(rva)
        } else {
            Err(format!(
                "offset 0x{rva:X} is past the end of {module} (size 0x{size:X})"
            ))
        };
    }
    let va = parse_hex(text).ok_or_else(|| format!("invalid address '{text}'"))?;
    if va >= base as u64 && va < end {
        Ok(va - base as u64)
    } else {
        Err(format!(
            "0x{va:X} is outside {module} (0x{base:X} to 0x{end:X}); write {module}+0x<offset> to give an offset"
        ))
    }
}

fn run_generate_signature(
    app: &tauri::AppHandle,
    cancel: &AtomicBool,
    req: SigGenRequest,
) -> Result<SigGenResponse, String> {
    if req.clients.is_empty() && req.live.is_none() {
        return Err("add at least one client binary or a live process".to_string());
    }
    if req.jobs.is_empty() {
        return Err("add at least one target".to_string());
    }
    let label_of = |p: &str| {
        std::path::Path::new(p)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| p.to_string())
    };
    let jobs_total = req.jobs.len() as u32;
    let emit = |phase: &'static str, label: String, index: u32, total: u32, job: u32| {
        let _ = app.emit(
            "sig-progress",
            SigProgress {
                phase,
                label,
                index,
                total,
                job,
                jobs: jobs_total,
            },
        );
    };

    // Open and inspect every client once, then reuse the images across all jobs.
    let total = (req.clients.len() + usize::from(req.live.is_some())) as u32;
    let mut images: Vec<FileImage> = Vec::with_capacity(req.clients.len());
    for (k, p) in req.clients.iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            return Err(CANCELLED.to_string());
        }
        emit("load", label_of(p), k as u32 + 1, total, 0);
        images
            .push(FileImage::open(std::path::Path::new(p)).map_err(|e| format!("open {p}: {e}"))?);
    }
    let live = match &req.live {
        Some(src) => {
            emit(
                "load",
                format!("{} (live)", src.process.trim()),
                total,
                total,
                0,
            );
            Some(capture_live(src, cancel)?)
        }
        None => None,
    };
    let mut warnings = Vec::new();
    if let Some(cap) = live.as_ref().filter(|c| c.snapshot.unread_bytes() > 0) {
        warnings.push(format!(
            "0x{:X} bytes of {} could not be read from the live process and were left as zero",
            cap.snapshot.unread_bytes(),
            cap.module
        ));
    }
    emit("pack", String::new(), 0, 0, 0);
    let reports: Vec<_> = images.iter().map(FileImage::pack_report).collect();

    let mut inputs: Vec<ImageInput> = images
        .iter()
        .enumerate()
        .map(|(k, img)| {
            image_input(
                label_of(&req.clients[k]),
                img,
                reports[k].likely_packed,
                reports[k].reasons.clone(),
            )
        })
        .collect();
    let live_index = inputs.len();
    if let Some(cap) = &live {
        inputs.push(cap.snapshot.image_input(format!("{} (live)", cap.module)));
    }

    let neg_images: Vec<FileImage> = req
        .negatives
        .iter()
        .map(|p| {
            FileImage::open(std::path::Path::new(p)).map_err(|e| format!("open negative {p}: {e}"))
        })
        .collect::<Result<_, _>>()?;
    let neg_inputs: Vec<ImageInput> = neg_images
        .iter()
        .zip(&req.negatives)
        .map(|(img, p)| image_input(label_of(p), img, false, Vec::new()))
        .collect();

    // The reference image, the RVA inside it, and the label the job is reported under.
    let resolve = |reference: &RefSource, raw: &str| -> Result<(usize, u64, String), String> {
        match reference {
            RefSource::File { path } => {
                let idx = req
                    .clients
                    .iter()
                    .position(|c| c == path)
                    .ok_or("the reference must be one of the chosen clients")?;
                let rva = parse_hex(raw).ok_or_else(|| format!("invalid RVA '{}'", raw.trim()))?;
                Ok((idx, rva, format!("0x{rva:X}")))
            }
            RefSource::Live => {
                let cap = live
                    .as_ref()
                    .ok_or("the job references a live process, but none was given")?;
                let rva = live_rva(raw, &cap.module, cap.snapshot.base(), cap.snapshot.size())?;
                Ok((live_index, rva, format!("{}+0x{rva:X}", cap.module)))
            }
        }
    };

    let opts = SigOptions::default();
    let mut results: Vec<SigJobResultView> = Vec::with_capacity(req.jobs.len());
    for (ji, job) in req.jobs.iter().enumerate() {
        // Cancellation lands between jobs (and between client loads above): the Stop button flips this
        // job's token, so a long multi-client or multi-target run halts instead of being uninterruptible.
        if cancel.load(Ordering::Relaxed) {
            return Err(CANCELLED.to_string());
        }
        let job_n = ji as u32 + 1;
        let mut on_stage = |stage: SigStage| {
            let (phase, index, total) = stage_phase(stage);
            emit(phase, String::new(), index, total, job_n);
        };
        let result = match job {
            SigJob::Aob { sig } => {
                let line = sig.trim().to_string();
                match signature_line(&line) {
                    Err(e) => job_error(line, format!("invalid signature: {e}")),
                    Ok((name, sig)) => {
                        let spec = TargetSpec::Aob(sig.clone());
                        let report = generate_with_progress(&inputs, &spec, &opts, &mut on_stage);
                        SigJobResultView {
                            label: name.map_or_else(|| sig.clone(), |n| format!("{n} = {sig}")),
                            report: Some(enrich_report(
                                &report,
                                &inputs,
                                &neg_inputs,
                                &spec,
                                &opts,
                            )),
                            cross: None,
                            error: None,
                        }
                    }
                }
            }
            SigJob::Ref { reference, rva } => match resolve(reference, rva) {
                Ok((idx, rva_val, label)) => {
                    let spec = TargetSpec::Ref {
                        image: idx,
                        rva: rva_val,
                    };
                    let report = generate_with_progress(&inputs, &spec, &opts, &mut on_stage);
                    SigJobResultView {
                        label,
                        report: Some(enrich_report(&report, &inputs, &neg_inputs, &spec, &opts)),
                        cross: None,
                        error: None,
                    }
                }
                Err(e) => job_error(rva.clone(), e),
            },
            SigJob::Cross {
                sig,
                reference,
                rva,
            } => {
                let parsed = signature_line(sig.trim())
                    .map(|(_, aob)| aob)
                    .map_err(|e| format!("invalid signature: {e}"));
                let sig = parsed.clone().unwrap_or_else(|_| sig.trim().to_string());
                match parsed.and_then(|_| resolve(reference, rva)) {
                    Ok((idx, rva_val, label)) => {
                        let cr = generate_cross_with_progress(
                            &inputs,
                            &sig,
                            idx,
                            rva_val,
                            &opts,
                            &mut on_stage,
                        );
                        SigJobResultView {
                            label,
                            report: Some(enrich_report(
                                &cr.report,
                                &inputs,
                                &neg_inputs,
                                &TargetSpec::Aob(sig.clone()),
                                &opts,
                            )),
                            cross: Some(CrossView {
                                expected_rva: format!("0x{:X}", cr.expected_rva),
                                matched_rva: cr.matched_rva.map(|v| format!("0x{v:X}")),
                                agrees: cr.agrees,
                            }),
                            error: None,
                        }
                    }
                    Err(e) => job_error(rva.clone(), e),
                }
            }
        };
        results.push(result);
    }
    Ok(SigGenResponse {
        jobs: results,
        warnings,
    })
}

fn job_error(label: String, error: String) -> SigJobResultView {
    SigJobResultView {
        label,
        report: None,
        cross: None,
        error: Some(error),
    }
}

#[tauri::command]
pub async fn generate_signature(
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
    req: SigGenRequest,
) -> Result<SigGenResponse, String> {
    // Register the run as a job so the same Stop button that cancels a scan also reaches this work;
    // without a token here the command was uninterruptible no matter how long it ran.
    let (id, token) = state.jobs.start();
    let result = tauri::async_runtime::spawn_blocking(move || {
        run_generate_signature(&app, token.flag(), req)
    })
    .await;
    state.jobs.finish(id);
    match result {
        Ok(result) => result,
        Err(e) => Err(e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use maple_core::pattern::Arch;
    use maple_core::sigmaker::{AobRange, Shortlist, ShortlistEntry};
    use maple_core::{Diag, DupGroup, Grade, InputInfo, PerVersion, SubScores, Suffix, TargetKind};
    use serde_json::Value;

    fn fixture() -> SigReport {
        SigReport {
            arch: Arch::X64,
            inputs: vec![InputInfo {
                label: "v83".to_string(),
                packed: false,
                reasons: vec![],
            }],
            unique_builds: 1,
            duplicate_groups: vec![DupGroup {
                code_hash: 0xDEAD_BEEF,
                labels: vec!["v83".to_string(), "v84".to_string()],
            }],
            chosen: Some(SigCandidate {
                aob: "48 8B".to_string(),
                suffix: Suffix::Call,
                grade: Grade::A,
                score: 84,
                bytes_len: 16,
                fixed: 9,
                wildcards: 7,
                fixed_ratio: 0.5,
                reloc_safe: true,
                gated: false,
                packed: false,
                scores: SubScores {
                    uniqueness: 90,
                    stability: 80,
                    entropy: 70,
                    semantic: 60,
                    resolver_confidence: 88,
                    cross_build: 77,
                    final_score: 84,
                },
                reasons: vec![],
                per_version: vec![PerVersion {
                    label: "v83".to_string(),
                    match_rva: Some(0x0040_1000),
                    resolved_target_rva: Some(0x0040_2ABC),
                    target_kind: Some(TargetKind::Code),
                    fingerprint_similarity: Some(0.95),
                    aob: Some("AA BB".to_string()),
                }],
                diags: vec![Diag::CalleeMismatch],
                relocation: None,
            }),
            alternates: vec![],
            rejected: vec![],
            shortlists: vec![Shortlist {
                label: "v95".to_string(),
                entries: vec![ShortlistEntry {
                    rva: 0x0040_10F0,
                    similarity: 0.8,
                    aob: None,
                }],
            }],
            aob_ranges: vec![AobRange {
                aob: "48 8B".to_string(),
                minted_in: "v83".to_string(),
                first_label: "v83".to_string(),
                last_label: "v88".to_string(),
                labels: vec!["v83".to_string(), "v88".to_string()],
            }],
            diagnostics: vec![Diag::NotUnique],
        }
    }

    #[test]
    fn live_addresses_are_absolute_unless_written_as_module_plus_offset() {
        let (base, size) = (0x0040_0000, 0x0080_0000);
        assert_eq!(
            live_rva("0x8D6D95", "MapleStory.exe", base, size),
            Ok(0x4D_6D95)
        );
        assert_eq!(
            live_rva("MapleStory.exe+0x4D6D95", "MapleStory.exe", base, size),
            Ok(0x4D_6D95)
        );
        assert_eq!(
            live_rva("maplestory+4D6D95", "MapleStory.exe", base, size),
            Ok(0x4D_6D95)
        );
        assert_eq!(live_rva(" +0x10 ", "MapleStory.exe", base, size), Ok(0x10));
        assert!(
            live_rva("0x1000", "MapleStory.exe", base, size)
                .unwrap_err()
                .contains("+0x<offset>")
        );
        assert!(
            live_rva("other.dll+0x10", "MapleStory.exe", base, size)
                .unwrap_err()
                .contains("other.dll")
        );
        assert!(live_rva("MapleStory.exe+0x800000", "MapleStory.exe", base, size).is_err());
        assert!(live_rva("0xC00000", "MapleStory.exe", base, size).is_err());
        assert!(live_rva("zz", "MapleStory.exe", base, size).is_err());
    }

    #[test]
    fn sig_request_carries_a_tagged_reference_and_an_optional_live_source() {
        let req: SigGenRequest = serde_json::from_value(serde_json::json!({
            "clients": [],
            "jobs": [
                { "type": "ref", "reference": { "kind": "live" }, "rva": "0x8D6D95" },
                { "type": "cross", "sig": "E8", "reference": { "kind": "file", "path": "C:/a.exe" }, "rva": "0x10" },
            ],
            "live": { "process": "MapleStory.exe" },
        }))
        .unwrap();
        assert!(matches!(
            req.jobs[0],
            SigJob::Ref {
                reference: RefSource::Live,
                ..
            }
        ));
        assert!(
            matches!(&req.jobs[1], SigJob::Cross { reference: RefSource::File { path }, .. } if path == "C:/a.exe")
        );
        let live = req.live.unwrap();
        assert_eq!(
            (live.process.as_str(), live.module.as_str()),
            ("MapleStory.exe", "")
        );
        let bare: SigGenRequest =
            serde_json::from_value(serde_json::json!({ "clients": ["C:/a.exe"], "jobs": [] }))
                .unwrap();
        assert!(bare.live.is_none());
    }

    // The desktop view shares the CLI's hex address contract but is otherwise a DIFFERENT wire shape,
    // and the frontend depends on these differences. Pinning them keeps a future unification of the
    // report model (#27) from silently changing what the UI receives.
    #[test]
    fn sig_report_view_pins_the_desktop_wire_contract() {
        let v: Value = serde_json::to_value(sig_report_view(&fixture())).unwrap();

        assert_eq!(v["arch"], "x64");

        // duplicate_groups are [hash, [labels]] arrays here, not {code_hash, labels} objects.
        let dg = &v["duplicate_groups"][0];
        assert!(dg.is_array(), "duplicate group serializes as a tuple");
        assert_eq!(dg[0], "00000000DEADBEEF");
        assert_eq!(dg[1][0], "v83");

        // Addresses are hex strings; per_version now carries the minted per-build AOB so the user can
        // actually scan for a relocated function in a build the original bytes no longer match.
        let pv = &v["chosen"]["per_version"][0];
        assert_eq!(pv["match_rva"], "0x401000");
        assert_eq!(pv["target_type"], "code");
        assert_eq!(pv["aob"], "AA BB", "per_version surfaces the minted aob");

        // The structural-family shortlist is surfaced (the honest fallback for an un-pinnable target),
        // and an empty negative summary is null (not an object).
        let sl = &v["shortlists"][0];
        assert_eq!(sl["label"], "v95");
        assert_eq!(sl["candidates"][0]["rva"], "0x4010F0");
        assert!(v["negative_summary"].is_null());
    }
}
