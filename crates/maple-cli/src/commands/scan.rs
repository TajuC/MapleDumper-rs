use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use maple_core::output::{export, offsets_header};
use maple_core::pattern::Pattern;
use maple_core::{
    Arch, BuildStamp, FileImage, FindingStatus, MemorySource, Region, ScanResult, arch_mismatch,
};

use crate::attach::attach_target;
use crate::cli::ScanArgs;
use crate::config::{
    Config, parse_arch, resolve_arch, resolve_attach, resolve_patterns, resolve_strict,
};
use crate::exit::{CliError, ExitKind, scan_exit_kind};
use crate::json::scan_json;
use crate::patterns::require_patterns;

#[allow(clippy::too_many_arguments)]
fn write_outputs(
    out: &Path,
    ce: bool,
    offsets: bool,
    result: &ScanResult,
    module: &str,
    base: u64,
    stamp: Option<&BuildStamp>,
    quiet: bool,
) -> Result<(), String> {
    std::fs::create_dir_all(out).map_err(|e| format!("create {}: {e}", out.display()))?;

    let header = stamp.map(BuildStamp::header_line);
    let update = out.join("update.txt");
    let contents = export(
        &result.findings,
        module,
        base,
        header.as_deref(),
        if ce { "ce" } else { "txt" },
    );
    if !quiet && update.exists() {
        eprintln!("[i] overwriting existing {}", update.display());
    }
    std::fs::write(&update, contents).map_err(|e| format!("write {}: {e}", update.display()))?;
    if !quiet {
        println!("[+] wrote {}", update.display());
    }

    if offsets {
        let header = out.join("offsets.h");
        if !quiet && header.exists() {
            eprintln!("[i] overwriting existing {}", header.display());
        }
        std::fs::write(&header, offsets_header(&result.findings, module, base))
            .map_err(|e| format!("write {}: {e}", header.display()))?;
        if !quiet {
            println!("[+] wrote {}", header.display());
        }
    }
    Ok(())
}

struct Scanned {
    result: ScanResult,
    module: String,
    base: u64,
    stamp: BuildStamp,
}

struct Layout {
    base: usize,
    size: usize,
    regions: Vec<Region>,
    code_regions: Vec<Region>,
}

fn scan_source<S: MemorySource + Sync>(
    source: &S,
    layout: &Layout,
    patterns: &[Pattern],
    arch: Arch,
    json: bool,
) -> (ScanResult, BuildStamp) {
    if !json {
        println!("[+] scanning {} regions", layout.regions.len());
    }
    let result = maple_core::scan_live(
        source,
        layout.base,
        layout.size,
        &layout.regions,
        &layout.code_regions,
        patterns,
        arch,
        None,
    );
    let stamp = BuildStamp::capture(source, layout.base, &layout.code_regions);
    (result, stamp)
}

fn scan_file(path: &Path, a: &ScanArgs, cfg: &Config, json: bool) -> Result<Scanned, CliError> {
    let img = FileImage::open(path).map_err(|e| {
        CliError::new(
            ExitKind::InvalidInput,
            format!("open {}: {e}", path.display()),
        )
    })?;
    let arch = match a.arch.as_deref() {
        Some(s) => parse_arch(s)?,
        None => cfg.arch.unwrap_or(img.arch()),
    };
    let module = path.file_name().map_or_else(
        || path.display().to_string(),
        |n| n.to_string_lossy().into_owned(),
    );
    if let Some(msg) = arch_mismatch(arch, Some(img.arch()), &module) {
        return Err(CliError::new(ExitKind::InvalidInput, msg));
    }
    let patterns = load_patterns(a, cfg, arch, json)?;
    let layout = Layout {
        base: img.base(),
        size: img.size(),
        regions: img.regions(),
        code_regions: img.code_regions(),
    };
    let (result, stamp) = scan_source(&img, &layout, &patterns, arch, json);
    Ok(Scanned {
        result,
        module,
        base: img.base() as u64,
        stamp,
    })
}

fn scan_process(a: &ScanArgs, cfg: &Config, json: bool) -> Result<Scanned, CliError> {
    let arch = resolve_arch(a.arch.as_deref(), cfg)?;
    let patterns = load_patterns(a, cfg, arch, json)?;
    let at = resolve_attach(&a.attach, cfg);
    let cancel = AtomicBool::new(false);
    let target = attach_target(&at, &cancel, json)?;
    if let Some(msg) = arch_mismatch(arch, target.module_arch(), &at.module) {
        return Err(CliError::new(ExitKind::InvalidInput, msg));
    }
    let layout = Layout {
        base: target.module.base,
        size: target.module.size,
        regions: target.regions(),
        code_regions: target.code_regions(),
    };
    let (result, mut stamp) = scan_source(&target, &layout, &patterns, arch, json);
    stamp.version = target.file_version();
    Ok(Scanned {
        result,
        module: at.module,
        base: target.module.base as u64,
        stamp,
    })
}

fn load_patterns(
    a: &ScanArgs,
    cfg: &Config,
    arch: Arch,
    json: bool,
) -> Result<Vec<Pattern>, CliError> {
    let path = resolve_patterns(a.patterns.as_ref(), cfg);
    Ok(require_patterns(
        &path,
        arch,
        resolve_strict(a.lenient, cfg),
        json,
    )?)
}

pub(crate) fn cmd_scan(a: ScanArgs, cfg: &Config) -> Result<ExitKind, CliError> {
    let json = a.json;
    let out = a
        .out
        .clone()
        .or_else(|| cfg.out.clone())
        .unwrap_or_else(|| PathBuf::from("."));
    let Scanned {
        result,
        module,
        base,
        stamp,
    } = match a.file.as_deref() {
        Some(path) => scan_file(path, &a, cfg, json)?,
        None => scan_process(&a, cfg, json)?,
    };

    if json {
        // stdout is the JSON document only; everything else this command logged went to stderr.
        println!("{}", scan_json(&result, &module, base, &stamp)?);
    } else {
        println!();
        println!("[+] found {}", result.found.len());
        if !result.matched_unresolved.is_empty() {
            println!(
                "[!] matched but unresolved: {}",
                result.matched_unresolved.len()
            );
            for name in &result.matched_unresolved {
                println!("    {name}");
            }
        }
        if !result.not_found.is_empty() {
            println!("[-] not found: {}", result.not_found.len());
            for name in &result.not_found {
                println!("    {name}");
            }
        }
        let ambiguous: Vec<_> = result
            .rows
            .iter()
            .filter(|r| matches!(r.status, FindingStatus::FoundAmbiguous { .. }))
            .collect();
        if !ambiguous.is_empty() {
            println!(
                "[!] ambiguous (multiple matches, used the first): {}",
                ambiguous.len()
            );
            for r in &ambiguous {
                println!("    {} ({} matches)", r.name, r.matches);
            }
        }
        for w in &result.warnings {
            println!("[!] {w}");
        }
        println!("[+] total matches {}", result.total_matches);
        println!("[+] build {} ({} bytes)", stamp.short(), stamp.bytes);
    }

    // Duplicate symbol names collapse to one entry in the generated header (a C++ constant cannot be
    // declared twice). Surface that on stderr so a dropped row is not silent.
    let dups = maple_core::output::duplicate_names(&result.findings);
    if !dups.is_empty() {
        eprintln!(
            "[!] duplicate symbol name(s) collapsed in generated output: {}",
            dups.join(", ")
        );
    }

    write_outputs(
        &out,
        a.ce,
        !a.no_offsets,
        &result,
        &module,
        base,
        Some(&stamp),
        json,
    )?;
    Ok(scan_exit_kind(&result))
}
