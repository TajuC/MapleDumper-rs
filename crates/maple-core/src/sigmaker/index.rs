//! Facts about one image that several anchors need. Each is computed on first use and shared by every
//! clone of the image's [`ImageInput`], so the relocation channels, the held-out validation runs and the
//! next target all reuse them instead of re-reading and re-decoding the same code.

use std::borrow::Cow;
use std::collections::HashMap;
use std::ops::ControlFlow;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use rayon::prelude::*;

use super::encoding;
use super::fingerprint::Boundaries;
use super::graph::CallGraph;
use super::identity::prologue;
use super::imports::ImportIndex;
use super::lookup::{ConstantUse, Referrers};
use super::model::AnalysisModel;
use super::read_region;
use super::relocate::ENC_MIN_STREAM;
use super::types::ImageInput;
use super::vtable::Tables;
use crate::memory::{self, Region};
use crate::scanner::{CodeStats, CompiledPattern, each_match};

// Code is searched in pieces of this size, small enough to stay in a core's cache between the passes a
// search may make over it.
const PIECE: usize = 1 << 18;

/// The code regions as `(absolute base, bytes)`.
pub(super) type CodeRegions<'a> = Vec<(usize, Cow<'a, [u8]>)>;

/// Shared per-image facts. They are derived from the other fields of the [`ImageInput`] holding this, so
/// an input whose address range, regions or imports are changed afterwards needs a fresh one.
#[derive(Clone, Default)]
pub struct ImageIndex<'a>(Arc<Facts<'a>>);

#[derive(Default)]
struct Facts<'a> {
    code: OnceLock<CodeRegions<'a>>,
    stats: OnceLock<CodeStats>,
    boundaries: OnceLock<Boundaries>,
    // `None` when part of the image cannot be read, so a missing prologue would prove nothing.
    prologues: OnceLock<Option<Vec<usize>>>,
    model: OnceLock<AnalysisModel>,
    graph: OnceLock<CallGraph>,
    imports: OnceLock<ImportIndex>,
    tables: OnceLock<Tables>,
    strings: Mutex<HashMap<String, Referrers>>,
    constants: Mutex<HashMap<u64, ConstantUse>>,
    // The function last looked for by its encoding.
    encoding: Mutex<Option<(usize, Arc<encoding::Reference>)>>,
}

// Nothing is locked while a value is being computed. The computation may fan out over worker threads, and
// a worker that blocked here on a value further down its own stack would never wake up. Two threads
// racing for the same fact both compute it and one result is dropped.
fn once<T>(cell: &OnceLock<T>, make: impl FnOnce() -> T) -> &T {
    if cell.get().is_none() {
        let _ = cell.set(make());
    }
    cell.get().expect("the cell was just filled")
}

impl<'a> ImageInput<'a> {
    /// The bytes of each code region, borrowed from the source when it holds them contiguously. A region
    /// ends early where it stops being readable.
    pub(super) fn code(&self) -> &CodeRegions<'a> {
        once(&self.index.0.code, || {
            self.code_regions
                .iter()
                .map(|r| {
                    let bytes = match self.source.view(r.base, r.size) {
                        Some(view) => Cow::Borrowed(view),
                        None => Cow::Owned(read_region(self.source, r.base, r.size)),
                    };
                    (r.base, bytes)
                })
                .collect()
        })
    }

    /// A few evenly spread stretches of the code, to judge by what is common in it.
    pub(super) fn code_sample(&self) -> Vec<&[u8]> {
        const STRETCHES: usize = 16;
        const STRETCH: usize = 1 << 14;
        self.code()
            .iter()
            .flat_map(|(_, bytes)| {
                let step = (bytes.len() / STRETCHES).max(STRETCH);
                bytes.chunks(step).map(|c| &c[..c.len().min(STRETCH)])
            })
            .collect()
    }

    /// How common byte sequences are in this image's code.
    pub(super) fn code_stats(&self) -> &CodeStats {
        once(&self.index.0.stats, || CodeStats::of(&self.code_sample()))
    }

    /// Every instruction boundary of the code, with what a fingerprint needs from each instruction.
    pub(super) fn boundaries(&self) -> &Boundaries {
        once(&self.index.0.boundaries, || Boundaries::of(self))
    }

    /// The decode-verified direct calls of the code.
    pub(super) fn model(&self) -> &AnalysisModel {
        once(&self.index.0.model, || AnalysisModel::build(self))
    }

    /// Those calls as a graph between functions.
    pub(super) fn call_graph(&self) -> &CallGraph {
        once(&self.index.0.graph, || CallGraph::build(self, self.model()))
    }

    /// The imported functions, and which functions call which set of them.
    pub(super) fn imports(&self) -> &ImportIndex {
        once(&self.index.0.imports, || ImportIndex::build(self))
    }

    /// The vtables found in the image.
    pub(super) fn tables(&self) -> &Tables {
        once(&self.index.0.tables, || Tables::find(self))
    }

    /// The RVA of every frame prologue in the image, ascending.
    pub(super) fn prologues(&self) -> Option<&[usize]> {
        let found = once(&self.index.0.prologues, || {
            let pat = CompiledPattern::literal(prologue(self.arch))?;
            let whole = Region {
                base: self.base,
                size: self.size,
            };
            let covered = AtomicUsize::new(0);
            let parts = self.scan_region(&whole, pat.len(), |base, bytes, accept| {
                covered.fetch_add(accept.min(bytes.len()), Ordering::Relaxed);
                let mut out = Vec::new();
                each_match(bytes, &pat, 0, |start| {
                    if start < accept {
                        out.push(base - self.base + start);
                    }
                    ControlFlow::Continue(())
                });
                out
            });
            (covered.into_inner() == self.size).then(|| parts.concat())
        });
        found.as_deref()
    }

    /// [`Self::prologues`] if something already needed all of them.
    pub(super) fn known_prologues(&self) -> Option<&[usize]> {
        self.index.0.prologues.get()?.as_deref()
    }

    /// The function at `rva`, ready to be found by its encoding in any build. `None` if it is too short to
    /// be told apart that way.
    pub(super) fn encoding_reference(&self, rva: usize) -> Option<Arc<encoding::Reference>> {
        let last = || {
            let last = self.index.0.encoding.lock();
            last.unwrap_or_else(PoisonError::into_inner)
        };
        let known = last().as_ref().filter(|(at, _)| *at == rva).cloned();
        let (_, reference) = known.unwrap_or_else(|| {
            let made = (rva, Arc::new(encoding::Reference::new(self, rva)));
            *last() = Some(made.clone());
            made
        });
        (reference.tokens().len() >= ENC_MIN_STREAM).then_some(reference)
    }

    /// Consult or extend the referrers found so far, by string.
    pub(super) fn with_strings<T>(
        &self,
        f: impl FnOnce(&mut HashMap<String, Referrers>) -> T,
    ) -> T {
        f(&mut self
            .index
            .0
            .strings
            .lock()
            .unwrap_or_else(PoisonError::into_inner))
    }

    /// Consult or extend the constants looked up so far.
    pub(super) fn with_constants<T>(
        &self,
        f: impl FnOnce(&mut HashMap<u64, ConstantUse>) -> T,
    ) -> T {
        f(&mut self
            .index
            .0
            .constants
            .lock()
            .unwrap_or_else(PoisonError::into_inner))
    }

    /// Search one region of the image on several threads, up to its first unreadable byte. `scan` gets
    /// the absolute address of a piece, its bytes including up to `overlap` more behind it, and how many
    /// leading offsets are the piece's own. Results come back in address order.
    pub(super) fn scan_region<T: Send>(
        &self,
        region: &Region,
        overlap: usize,
        scan: impl Fn(usize, &[u8], usize) -> T + Sync,
    ) -> Vec<T> {
        let pieces: Vec<(usize, usize, usize)> = (0..region.size)
            .step_by(PIECE)
            .map(|at| {
                let left = region.size - at;
                (
                    region.base + at,
                    PIECE.min(left),
                    (PIECE + overlap).min(left),
                )
            })
            .collect();
        let results: Vec<(bool, T)> = pieces
            .into_par_iter()
            .map_init(Vec::new, |scratch, (base, accept, len)| {
                let bytes = memory::window(self.source, base, len, scratch);
                (bytes.len() < len, scan(base, bytes, accept))
            })
            .collect();
        // Everything behind a piece that came up short lies behind an unreadable byte.
        let readable = results
            .iter()
            .position(|(short, _)| *short)
            .map_or(results.len(), |k| k + 1);
        results.into_iter().take(readable).map(|(_, r)| r).collect()
    }

    /// Search the code on several threads. `scan` gets the RVA of a piece, its bytes including `overlap`
    /// more behind it where the region has them, and how many leading offsets are the piece's own.
    /// Results come back in address order.
    pub(super) fn scan_code<T: Send>(
        &self,
        overlap: usize,
        scan: impl Fn(usize, &[u8], usize) -> T + Sync,
    ) -> Vec<T> {
        let pieces: Vec<(usize, &[u8], usize)> = self
            .code()
            .iter()
            .flat_map(|(base, bytes)| {
                (0..bytes.len()).step_by(PIECE).map(move |at| {
                    let accept = PIECE.min(bytes.len() - at);
                    let end = (at + PIECE + overlap).min(bytes.len());
                    (base + at - self.base, &bytes[at..end], accept)
                })
            })
            .collect();
        pieces
            .into_par_iter()
            .map(|(rva, bytes, accept)| scan(rva, bytes, accept))
            .collect()
    }

    /// How often `pat` matches in the code, and the RVA of its lowest match.
    pub(super) fn locate(&self, pat: &CompiledPattern) -> (usize, Option<u64>) {
        self.scan_code(pat.len(), |rva, bytes, accept| {
            let mut count = 0;
            let mut first = None;
            each_match(bytes, pat, 0, |start| {
                if start >= accept {
                    return ControlFlow::Break(());
                }
                count += 1;
                first.get_or_insert((rva + start) as u64);
                ControlFlow::Continue(())
            });
            (count, first)
        })
        .into_iter()
        .fold((0, None), |(count, first), (n, at)| {
            (count + n, first.into_iter().chain(at).min())
        })
    }
}
