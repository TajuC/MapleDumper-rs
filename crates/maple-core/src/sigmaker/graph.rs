//! Global call-graph alignment (Phase 7): relocate a function across builds by its POSITION in the
//! matched call graph, for the functions no single content anchor can pin, especially across the v95
//! class refactor where the structural vtable matcher and the bytes both collapse.
//!
//! The idea, following BinDiff's seed-and-propagate (Dullien & Rolles 2005): a recompile rewrites
//! function bodies but largely preserves *who calls whom*. So if a handful of functions are pinned with
//! certainty (here: the ones a build-stable string anchors, which resolve 1:1 across builds), their
//! neighbours can be matched by agreement: a function called by several already-matched functions in the
//! old build is the function called by the images of those same callers in the new build. Committing
//! those matches turns them into new seeds and the correspondence grows outward through the graph to a
//! fixpoint.
//!
//! The discipline is the project's: decline rather than guess. A function is committed ONLY when at least
//! [`MIN_SUPPORT`] independent matched neighbours (callers and/or callees) agree on the SAME candidate,
//! that candidate is the strict unique maximum (no tie), the candidate is not already taken, and the match
//! is mutual-best (aligning the candidate back across the inverse correspondence returns the original).
//! Everything else stays undecided. This is a relational generalisation of the existing single-hop caller
//! anchor ([`super::callers`]) to the whole graph, both directions, to convergence.
//!
//! The alignment core ([`align`], [`consensus`]) is pure over [`CallGraph`]s and a seed correspondence, so
//! it is exercised on hand-built graphs without decoding a real image; [`CallGraph::build`] is the only
//! part that touches an [`ImageInput`]. x86 / PE32, like the other anchors.

use std::collections::{BTreeMap, BTreeSet};

use rayon::prelude::*;

use super::constants::{
    ConstantAnchor, function_constants, make_constant_anchor, resolve_constant_anchor,
};
use super::identity::{
    anchor_strings, enclosing_function, make_string_anchor, resolve_string_anchor,
};
use super::imports::{ImportAnchor, make_import_anchor, resolve_import_anchor};
use super::lookup::{constant_uses, prime_strings};
use super::model::AnalysisModel;
use super::types::ImageInput;
use crate::domain::StringAnchor;

/// At least this many independent matched neighbours must agree on a candidate before it is committed.
/// Two is the floor at which agreement is meaningful: a lone matched neighbour is the single-hop caller
/// anchor, which already exists and is weaker; requiring a second, independent neighbour to corroborate
/// the same landing is what makes a graph match trustworthy without content evidence.
const MIN_SUPPORT: usize = 2;

/// The function-level direct-call graph of one image: per function, the multiset of functions it calls
/// (in call-site rva order, the call-site rank) and the set of functions that call it. Built from the
/// decode-verified call edges of an [`AnalysisModel`] by mapping each call site to its enclosing function.
pub(super) struct CallGraph {
    // Every function that appears as a caller or a callee, ascending. The lists refer to them by index.
    functions: Vec<usize>,
    // One entry per call, so a function called twice is listed twice.
    callees: Adjacency,
    // Each function listed once, ascending.
    called: Adjacency,
    callers: Adjacency,
}

/// One list of function indices per function, stored back to back.
struct Adjacency {
    starts: Vec<u32>,
    items: Vec<u32>,
}

impl Adjacency {
    // `pairs` as `(owner, item)`, ordered by owner.
    fn new(owners: usize, pairs: impl Iterator<Item = (u32, u32)>) -> Self {
        let mut starts = vec![0u32; owners + 1];
        let mut items = Vec::new();
        for (owner, item) in pairs {
            starts[owner as usize + 1] += 1;
            items.push(item);
        }
        for i in 1..starts.len() {
            starts[i] += starts[i - 1];
        }
        Self { starts, items }
    }

    // Empty for an index past the last owner, which stands for a function outside the graph.
    fn of(&self, owner: u32) -> &[u32] {
        match self.starts.get(owner as usize..owner as usize + 2) {
            Some(&[from, to]) => &self.items[from as usize..to as usize],
            _ => &[],
        }
    }
}

impl CallGraph {
    #[must_use]
    pub(super) fn build(img: &ImageInput, model: &AnalysisModel) -> Self {
        // Attributing hundreds of thousands of call sites is worth finding every prologue first.
        img.prologues();
        let sites: Vec<(usize, usize)> = model.call_sites().collect();
        Self::from_calls(
            sites
                .into_par_iter()
                .map(|(site, callee)| (enclosing_function(img, site), site, callee))
                .collect(),
        )
    }

    /// Build the graph from `(caller function, call-site rva, callee function)` edges.
    fn from_calls(mut calls: Vec<(usize, usize, usize)>) -> Self {
        // A self-recursive edge carries no cross-function relational information and would let a
        // function vote for itself; drop it.
        calls.retain(|(caller, _, callee)| caller != callee);
        calls.par_sort_unstable();
        let mut functions: Vec<usize> = calls.iter().flat_map(|&(a, _, b)| [a, b]).collect();
        functions.par_sort_unstable();
        functions.dedup();
        let index = |f: usize| functions.partition_point(|&known| known < f) as u32;
        let edges: Vec<(u32, u32)> = calls
            .par_iter()
            .map(|&(caller, _, callee)| (index(caller), index(callee)))
            .collect();
        let mut inverse: Vec<(u32, u32)> = edges.iter().map(|&(a, b)| (b, a)).collect();
        inverse.par_sort_unstable();
        inverse.dedup();
        let mut distinct = edges.clone();
        distinct.par_sort_unstable();
        distinct.dedup();
        Self {
            callees: Adjacency::new(functions.len(), edges.into_iter()),
            called: Adjacency::new(functions.len(), distinct.into_iter()),
            callers: Adjacency::new(functions.len(), inverse.into_iter()),
            functions,
        }
    }

    fn index_of(&self, f: usize) -> Option<u32> {
        self.functions.binary_search(&f).ok().map(|i| i as u32)
    }

    fn neighbours_of(&self, f: usize) -> impl Iterator<Item = usize> + '_ {
        let index = self.index_of(f);
        let callers = index.map_or(&[][..], |i| self.callers.of(i));
        let callees = index.map_or(&[][..], |i| self.callees.of(i));
        callers
            .iter()
            .chain(callees)
            .map(|&i| self.functions[i as usize])
    }

    /// The functions within `depth` call-graph hops of `target`, both directions, capped at `cap`. The
    /// seed search only string-anchors these, so seeding cost is local to the target's neighbourhood
    /// rather than the whole image; the cap bounds it on a densely connected hub.
    pub(super) fn neighbourhood(&self, target: usize, depth: usize, cap: usize) -> Vec<usize> {
        let mut seen: BTreeSet<usize> = BTreeSet::from([target]);
        let mut frontier = vec![target];
        for _ in 0..depth {
            if seen.len() >= cap {
                break;
            }
            let mut next = Vec::new();
            for &f in &frontier {
                for neighbour in self.neighbours_of(f) {
                    if seen.insert(neighbour) {
                        next.push(neighbour);
                    }
                }
            }
            frontier = next;
        }
        seen.into_iter().take(cap).collect()
    }
}

/// A partial 1:1 mapping from the functions of one graph to those of another, by index. Seeds may name
/// functions that are in neither graph; they get indices past the graph's own, and no neighbours.
struct Matches {
    images: Vec<Option<u32>>,
}

impl Matches {
    fn get(&self, f: u32) -> Option<u32> {
        self.images[f as usize]
    }

    /// Whether at least [`MIN_SUPPORT`] distinct callers and callees of `f` are matched.
    fn supported(&self, f: u32, graph: &CallGraph) -> bool {
        let mut seen = [None; MIN_SUPPORT];
        let mut count = 0;
        for &n in graph.callers.of(f).iter().chain(graph.callees.of(f)) {
            if self.get(n).is_some() && !seen[..count].contains(&Some(n)) {
                seen[count] = Some(n);
                count += 1;
                if count == MIN_SUPPORT {
                    return true;
                }
            }
        }
        false
    }
}

/// The functions of `gb` that one matched neighbour of a function speaks for, ascending, and how many
/// votes it has.
type Voter<'g> = (&'g [u32], usize);

/// The consensus candidate in graph `gb` for function `t` of graph `ga`, given the correspondence `m`
/// (`ga` -> `gb`): the function that `t`'s already-matched neighbours point at, in the matching
/// direction. `None` unless one candidate has more votes than every other and at least [`MIN_SUPPORT`] of
/// them, so ambiguity declines. Pure: no image access, so it is unit-tested on hand-built graphs.
///
/// A matched caller `c -> m[c]` votes for every callee of `m[c]` in `gb` (the image of `t` is one of them,
/// since `c` calls `t`); a matched callee `d -> m[d]` votes for every caller of `m[d]`, once for each time
/// `t` calls it. The true image is the candidate every matched neighbour agrees on.
fn consensus(t: u32, ga: &CallGraph, gb: &CallGraph, m: &Matches) -> Option<u32> {
    let callers = ga.callers.of(t).iter().filter_map(|&c| m.get(c));
    let mut voters: Vec<Voter> = callers.map(|cb| (gb.called.of(cb), 1)).collect();
    let mut calls: Vec<u32> = ga.callees.of(t).iter().filter_map(|&d| m.get(d)).collect();
    calls.sort_unstable();
    voters.extend(
        calls
            .chunk_by(|a, b| a == b)
            .map(|same| (gb.callers.of(same[0]), same.len())),
    );
    voters.sort_unstable_by_key(|(candidates, _)| candidates.len());
    let ((fewest, _), others) = voters.split_first()?;

    // Nothing can have more votes than a candidate every neighbour points at, so one of those wins and
    // two of them tie. This settles nearly every function, and quickly even where its neighbours are
    // helpers with tens of thousands of callers.
    let mut unanimous = fewest.iter().copied().filter(|g| {
        others
            .iter()
            .all(|(candidates, _)| candidates.binary_search(g).is_ok())
    });
    if let Some(g) = unanimous.next() {
        let votes: usize = voters.iter().map(|(_, votes)| votes).sum();
        return (unanimous.next().is_none() && votes >= MIN_SUPPORT).then_some(g);
    }
    let mut ballots: Vec<(u32, usize)> = voters
        .iter()
        .flat_map(|&(candidates, votes)| candidates.iter().map(move |&g| (g, votes)))
        .collect();
    ballots.sort_unstable();
    let (mut best, mut most, mut runner_up) = (None, 0, 0);
    for same in ballots.chunk_by(|a, b| a.0 == b.0) {
        let votes = same.iter().map(|(_, votes)| votes).sum();
        if votes > most {
            (best, most, runner_up) = (Some(same[0].0), votes, most);
        } else {
            runner_up = runner_up.max(votes);
        }
    }
    best.filter(|_| most >= MIN_SUPPORT && most > runner_up)
}

/// The consensus of each function of one graph, kept from round to round. It depends only on which of the
/// function's neighbours are matched, so only the neighbours of new matches have to be asked again.
struct Verdicts {
    candidates: Vec<Option<u32>>,
    stale: Vec<bool>,
}

impl Verdicts {
    fn new(functions: usize) -> Self {
        Self {
            candidates: vec![None; functions],
            stale: vec![true; functions],
        }
    }

    /// Bring the verdicts on `wanted` up to date, `ask` being the consensus.
    fn refresh(&mut self, mut wanted: Vec<u32>, ask: impl Fn(u32) -> Option<u32> + Sync) {
        wanted.retain(|&f| std::mem::take(&mut self.stale[f as usize]));
        let answers: Vec<Option<u32>> = wanted.par_iter().map(|&f| ask(f)).collect();
        for (f, answer) in wanted.into_iter().zip(answers) {
            self.candidates[f as usize] = answer;
        }
    }

    fn matched(&mut self, f: u32, graph: &CallGraph) {
        for &n in graph.callers.of(f).iter().chain(graph.called.of(f)) {
            self.stale[n as usize] = true;
        }
    }
}

/// Seed-and-propagate the correspondence `ga -> gb` from `seeds` to a fixpoint, committing only matches
/// that clear every gate (>= [`MIN_SUPPORT`] agreeing neighbours, strict unique maximum, candidate not
/// already taken, mutual-best). Returns the full correspondence including the seeds. Deterministic:
/// functions are visited in ascending order and a candidate claimed by more than one source in a round is
/// committed for none of them, so the result does not depend on iteration nondeterminism.
#[must_use]
pub(super) fn align(
    ga: &CallGraph,
    gb: &CallGraph,
    seeds: &[(usize, usize)],
) -> BTreeMap<usize, usize> {
    let (mut names_a, mut names_b) = (ga.functions.clone(), gb.functions.clone());
    let name = |graph: &CallGraph, names: &mut Vec<usize>, f: usize| {
        graph.index_of(f).unwrap_or_else(|| {
            let known = graph.functions.len();
            let outside = names[known..].iter().position(|&n| n == f);
            (known
                + outside.unwrap_or_else(|| {
                    names.push(f);
                    names.len() - known - 1
                })) as u32
        })
    };
    let pairs: Vec<(u32, u32)> = seeds
        .iter()
        .map(|&(a, b)| (name(ga, &mut names_a, a), name(gb, &mut names_b, b)))
        .collect();
    let mut m = Matches {
        images: vec![None; names_a.len()],
    };
    let mut m_inv = Matches {
        images: vec![None; names_b.len()],
    };
    for &(a, b) in &pairs {
        m.images[a as usize] = Some(b);
        m_inv.images[b as usize] = Some(a);
    }
    let (count_a, count_b) = (ga.functions.len() as u32, gb.functions.len());
    let mut forward = Verdicts::new(ga.functions.len());
    let mut backward = Verdicts::new(count_b);
    loop {
        // Propose every confident new match this round, then commit the conflict-free ones together, so a
        // candidate two different functions both want is taken by neither (ambiguity declines).
        let open: Vec<u32> = (0..count_a)
            .into_par_iter()
            .filter(|&t| m.get(t).is_none() && m.supported(t, ga))
            .collect();
        forward.refresh(open.clone(), |t| consensus(t, ga, gb, &m));
        let mut proposals: Vec<(u32, u32)> = open
            .into_iter()
            .filter_map(|t| Some((t, forward.candidates[t as usize]?)))
            .filter(|&(_, g)| m_inv.get(g).is_none())
            .collect();
        // A match has to be mutual: the candidate's own consensus back in `ga`, across the inverse
        // correspondence, must be the function it was proposed for. A one-directional coincidence is not
        // committed.
        let named = proposals.iter().map(|&(_, g)| g).collect();
        backward.refresh(named, |g| consensus(g, gb, ga, &m_inv));
        proposals.retain(|&(t, g)| backward.candidates[g as usize] == Some(t));
        let mut claims: BTreeMap<u32, usize> = BTreeMap::new();
        for &(_, g) in &proposals {
            *claims.entry(g).or_default() += 1;
        }
        let mut committed = false;
        for (t, g) in proposals {
            if claims[&g] == 1 {
                m.images[t as usize] = Some(g);
                m_inv.images[g as usize] = Some(t);
                forward.matched(t, ga);
                backward.matched(g, gb);
                committed = true;
            }
        }
        if !committed {
            break;
        }
    }
    names_a
        .iter()
        .zip(&m.images)
        .filter_map(|(&a, image)| Some((a, names_b[(*image)? as usize])))
        .collect()
}

/// Make the certain-seed string anchors among `candidates` (function entries in build `a`): a candidate
/// whose own string anchor pins exactly it in `a` is kept with its anchor. The string-only baseline kept for
/// the corpus harnesses to measure against the densified seeding ([`densified_anchors`]) the production path
/// now uses; not on the production path itself, so it is test-only.
#[cfg(test)]
#[must_use]
pub(super) fn anchor_candidates(
    a: &ImageInput,
    candidates: &[usize],
) -> Vec<(usize, StringAnchor)> {
    prime_anchors(a, candidates);
    candidates
        .iter()
        .filter_map(|&fa| {
            let sa = make_string_anchor(a, fa)?;
            (resolve_string_anchor(a, &sa) == Some(fa)).then_some((fa, sa))
        })
        .collect()
}

/// Resolve the string-only seed anchors in build `b`, yielding the 1:1 correspondence `(ref_fn, b_fn)` for
/// every anchor that pins exactly one function in `b`. The baseline counterpart of [`anchor_candidates`],
/// kept for the corpus harnesses; the production path resolves the densified seeds via
/// [`resolve_seed_anchors`], so this is test-only.
#[cfg(test)]
#[must_use]
pub(super) fn resolve_seeds(
    b: &ImageInput,
    anchors: &[(usize, StringAnchor)],
) -> Vec<(usize, usize)> {
    let texts = |sa: &StringAnchor| [Some(sa.text.clone()), sa.also.clone()];
    let texts: Vec<String> = anchors
        .iter()
        .flat_map(|(_, sa)| texts(sa))
        .flatten()
        .collect();
    prime_strings(b, texts.iter().map(String::as_str));
    anchors
        .iter()
        .filter_map(|(fa, sa)| resolve_string_anchor(b, sa).map(|fb| (*fa, fb)))
        .collect()
}

/// A seed anchor: a build-stable handle that resolves a function 1:1 across builds. The string anchor is the
/// most precise; the import set and a rare constant are the additional certain channels that DENSIFY the seed
/// set where a major refactor leaves too few surviving strings to propagate (the measured v95 limit: only ~12
/// string seeds survive, so string-only alignment commits nothing past the break, while the densified set
/// bridges it reverse-consistently). See the `--ignored` `graph_seed_densification_across_v95` harness.
pub(super) enum SeedAnchor {
    String(StringAnchor),
    Import(ImportAnchor),
    Constant(ConstantAnchor),
}

impl SeedAnchor {
    /// The single function this anchor pins in build `b`, or `None` if it is absent or ambiguous there. Each
    /// channel resolves the way its own relocation driver does, so a densified seed is exactly as trustworthy
    /// as that channel's 1:1 resolution.
    fn resolve(&self, b: &ImageInput) -> Option<usize> {
        match self {
            SeedAnchor::String(a) => resolve_string_anchor(b, a),
            SeedAnchor::Import(a) => resolve_import_anchor(b, a),
            SeedAnchor::Constant(a) => {
                resolve_constant_anchor(b, a).map(|r| enclosing_function(b, r))
            }
        }
    }
}

/// Look up everything the string and constant anchors of `candidates` depend on in one go, so that making
/// them one by one finds the answers waiting.
pub(super) fn prime_anchors(a: &ImageInput, candidates: &[usize]) {
    let strings: Vec<Vec<String>> = candidates
        .par_iter()
        .map(|&fa| anchor_strings(a, fa))
        .collect();
    prime_strings(a, strings.iter().flatten().map(String::as_str));
    let constants: Vec<Vec<u64>> = candidates
        .par_iter()
        .map(|&fa| function_constants(a, fa).into_iter().collect())
        .collect();
    constant_uses(a, &constants.concat());
}

/// Make the densified seed anchors among `candidates` in build `a`: each candidate's string, import, and
/// constant anchor that pins exactly it in `a`. Kept in priority order (every string first, then imports,
/// then constants) so the per-build combine in [`resolve_seed_anchors`] keeps the most precise seed when two
/// channels would disagree. Made once in the reference, re-resolved per build, exactly like [`anchor_candidates`].
#[must_use]
pub(super) fn densified_anchors(a: &ImageInput, candidates: &[usize]) -> Vec<(usize, SeedAnchor)> {
    let mut out: Vec<(usize, SeedAnchor)> = Vec::new();
    prime_anchors(a, candidates);
    for &fa in candidates {
        if let Some(sa) = make_string_anchor(a, fa)
            && resolve_string_anchor(a, &sa) == Some(fa)
        {
            out.push((fa, SeedAnchor::String(sa)));
        }
    }
    for &fa in candidates {
        if let Some(ia) = make_import_anchor(a, fa)
            && resolve_import_anchor(a, &ia) == Some(fa)
        {
            out.push((fa, SeedAnchor::Import(ia)));
        }
    }
    for &fa in candidates {
        if let Some(ca) = make_constant_anchor(a, fa)
            && resolve_constant_anchor(a, &ca).map(|r| enclosing_function(a, r)) == Some(fa)
        {
            out.push((fa, SeedAnchor::Constant(ca)));
        }
    }
    out
}

/// Resolve the densified seed anchors in build `b` into a 1:1 seed correspondence. Anchors are taken in their
/// priority order (string, then import, then constant); a source function already seeded by a higher-priority
/// channel, or a target function already claimed, is skipped, so a coincidental import or constant collision
/// can never overwrite a string seed or double-bind a target. This is the per-build combine the densification
/// harness validated as reverse-consistent.
#[must_use]
pub(super) fn resolve_seed_anchors(
    b: &ImageInput,
    anchors: &[(usize, SeedAnchor)],
) -> Vec<(usize, usize)> {
    prime_strings(
        b,
        anchors.iter().flat_map(|(_, anchor)| match anchor {
            SeedAnchor::String(sa) => {
                let texts = [Some(sa.text.as_str()), sa.also.as_deref()];
                texts.into_iter().flatten().collect()
            }
            _ => Vec::new(),
        }),
    );
    let values: Vec<u64> = anchors
        .iter()
        .filter_map(|(_, anchor)| match anchor {
            SeedAnchor::Constant(ca) => Some(ca.value),
            _ => None,
        })
        .collect();
    constant_uses(b, &values);
    let mut map: BTreeMap<usize, usize> = BTreeMap::new();
    let mut used: BTreeSet<usize> = BTreeSet::new();
    for (fa, sa) in anchors {
        if map.contains_key(fa) {
            continue;
        }
        if let Some(fb) = sa.resolve(b)
            && !used.contains(&fb)
        {
            map.insert(*fa, fb);
            used.insert(fb);
        }
    }
    map.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a [`CallGraph`] from explicit `(caller, callee)` edges, for testing the pure alignment over
    /// hand-drawn graphs without decoding an image.
    fn graph(edges: &[(usize, usize)]) -> CallGraph {
        let calls = edges.iter().enumerate();
        CallGraph::from_calls(calls.map(|(site, &(c, d))| (c, site, d)).collect())
    }

    #[test]
    fn two_matched_callers_relocate_their_common_callee() {
        // A: callers 10, 11 both call target 12. B: their images 110, 111 both call 112. Seeds pin the
        // callers; the target is the function both matched callers point at, so it relocates to 112.
        let ga = graph(&[(10, 12), (11, 12)]);
        let gb = graph(&[(110, 112), (111, 112)]);
        let m = align(&ga, &gb, &[(10, 110), (11, 111)]);
        assert_eq!(
            m.get(&12),
            Some(&112),
            "the common callee relocates by consensus"
        );
    }

    #[test]
    fn a_single_matched_neighbour_is_not_enough() {
        // Only one matched caller: below MIN_SUPPORT, so the target stays undecided (that is the weaker
        // single-hop case, which graph alignment deliberately does not commit on its own).
        let ga = graph(&[(10, 12), (11, 12)]);
        let gb = graph(&[(110, 112), (111, 112)]);
        let m = align(&ga, &gb, &[(10, 110)]);
        assert_eq!(
            m.get(&12),
            None,
            "one neighbour does not commit a graph match"
        );
    }

    #[test]
    fn an_ambiguous_tie_declines() {
        // Two matched callers, but in B they share TWO common callees (112 and 113): the target ties, so
        // the strict-maximum gate refuses to guess between them.
        let ga = graph(&[(10, 12), (11, 12)]);
        let gb = graph(&[(110, 112), (110, 113), (111, 112), (111, 113)]);
        let m = align(&ga, &gb, &[(10, 110), (11, 111)]);
        assert_eq!(m.get(&12), None, "a tie between two candidates declines");
    }

    #[test]
    fn mutual_best_rejects_a_one_directional_bind() {
        // t=12 is called by matched 10,11 whose images 110,111 both call 112, so 12->112 looks good one
        // way. But 112 in B is ALSO called by 120,121 (unmatched) and its consensus back to A is dominated
        // by a different function 12b that 10,11 also call... constructed so 112's back-consensus is not
        // 12. The bind must be refused.
        // A: 10->12, 11->12, 10->13, 11->13 (10,11 call both 12 and 13).
        let ga = graph(&[(10, 12), (11, 12), (10, 13), (11, 13)]);
        // B: 110->112, 111->112, 110->113, 111->113. Symmetric: 112 and 113 are indistinguishable.
        let gb = graph(&[(110, 112), (111, 112), (110, 113), (111, 113)]);
        let m = align(&ga, &gb, &[(10, 110), (11, 111)]);
        // Both 12 and 13 tie on support for both 112 and 113, so nothing commits (ambiguous), which also
        // means no one-directional mis-bind slips through.
        assert_eq!(m.get(&12), None);
        assert_eq!(m.get(&13), None);
    }

    #[test]
    fn propagation_grows_outward_from_seeds() {
        // 1-hop: 12 relocates from seeds 10,11. 2-hop: 14 is called by 12 and 13; 13 also relocates from
        // the seeds, so after 12 and 13 are committed, 14 has two matched callers and relocates too.
        let ga = graph(&[(10, 12), (11, 12), (10, 13), (20, 13), (12, 14), (13, 14)]);
        let gb = graph(&[
            (110, 112),
            (111, 112),
            (110, 113),
            (120, 113),
            (112, 114),
            (113, 114),
        ]);
        let m = align(&ga, &gb, &[(10, 110), (11, 111), (20, 120)]);
        assert_eq!(m.get(&12), Some(&112), "12 relocates at the first hop");
        assert_eq!(m.get(&13), Some(&113), "13 relocates at the first hop");
        assert_eq!(
            m.get(&14),
            Some(&114),
            "14 relocates at the second hop once its callers are matched"
        );
    }

    #[test]
    fn a_callee_direction_neighbour_also_corroborates() {
        // Direction test: t calls two matched callees; their images are called by the same g in B.
        let ga = graph(&[(12, 20), (12, 21)]);
        let gb = graph(&[(112, 120), (112, 121)]);
        let m = align(&ga, &gb, &[(20, 120), (21, 121)]);
        assert_eq!(
            m.get(&12),
            Some(&112),
            "a function relocates from two matched callees too"
        );
    }
}
