//! Security-aware, bounded, cycle-safe graph traversal over any [`GraphBackend`].
//!
//! The algorithm is storage-independent: PostgreSQL implements [`GraphBackend`] today
//! (`axiom-ontology-store-pg`); a graph engine projection can implement it later without changing
//! the security semantics, which live here:
//!
//! * the start object must itself be visible, or the result is `None` (indistinguishable from a
//!   missing object);
//! * every candidate object passes [`SecurityContext::present`] before it is added; a hidden
//!   object is never added and never expanded, so nothing behind it can be reached through it;
//! * an edge is returned only when BOTH endpoints are visible;
//! * depth is capped at [`MAX_DEPTH`] and the node count at [`MAX_NODES`]; `truncated` is computed
//!   over visible nodes only, so it carries no information about hidden objects;
//! * each object is visited at most once (cycle-safe), and expansion order is deterministic
//!   (sorted by id), so equal inputs give equal outputs.

use std::collections::{BTreeMap, BTreeSet};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::OntologyError;
use crate::model::OntologyDefinition;
use crate::security::{LinkRecord, ObjectRecord, SecurityContext, VisibleObject};

/// Hard ceiling on traversal depth (hops from the start object).
pub const MAX_DEPTH: usize = 6;
/// Hard ceiling on the number of visible nodes one traversal returns.
pub const MAX_NODES: usize = 10_000;

/// Raw graph access. Implementations return stored records WITHOUT any security filtering; the
/// traversal applies it. Implementations must be tenant-confined (PostgreSQL: RLS on a
/// tenant-bound transaction).
#[async_trait]
pub trait GraphBackend: Send {
    /// Objects by id (missing ids are simply absent). Objects not valid at `as_of` must be
    /// returned too; the traversal filters them.
    async fn objects(&mut self, ids: &[Uuid], as_of: DateTime<Utc>) -> Result<Vec<ObjectRecord>, OntologyError>;
    /// Links valid at `as_of` with either endpoint in `ids`.
    async fn links_around(&mut self, ids: &[Uuid], as_of: DateTime<Utc>) -> Result<Vec<LinkRecord>, OntologyError>;
}

/// Which link directions to follow from each node.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Outgoing,
    Incoming,
    #[default]
    Both,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraversalRequest {
    pub start: Uuid,
    /// Hops; clamped to [`MAX_DEPTH`].
    pub depth: usize,
    /// Link types to follow; all when empty.
    #[serde(default)]
    pub link_types: Vec<String>,
    #[serde(default)]
    pub direction: Direction,
    /// Node cap; clamped to [`MAX_NODES`]. `None` means [`MAX_NODES`].
    #[serde(default)]
    pub max_nodes: Option<usize>,
    /// Valid-time instant; `None` means the security context's `now`.
    #[serde(default)]
    pub as_of: Option<DateTime<Utc>>,
}

impl TraversalRequest {
    pub fn new(start: Uuid, depth: usize) -> Self {
        Self { start, depth, link_types: Vec::new(), direction: Direction::Both, max_nodes: None, as_of: None }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Subgraph {
    pub nodes: Vec<VisibleObject>,
    pub edges: Vec<LinkRecord>,
    /// Deepest hop at which a visible node was added.
    pub depth_reached: usize,
    /// True when the node cap stopped expansion (counted over visible nodes only).
    pub truncated: bool,
}

/// A visible path between two objects.
#[derive(Debug, Clone, Serialize)]
pub struct GraphPath {
    pub nodes: Vec<Uuid>,
    pub edges: Vec<Uuid>,
}

fn follows(req: &TraversalRequest, l: &LinkRecord, from: &BTreeSet<Uuid>) -> bool {
    if !req.link_types.is_empty() && !req.link_types.contains(&l.link_type) {
        return false;
    }
    match req.direction {
        Direction::Outgoing => from.contains(&l.source),
        Direction::Incoming => from.contains(&l.target),
        Direction::Both => true,
    }
}

/// Outcome of the shared BFS: visible nodes, the link that first reached each node (parent
/// pointers for path reconstruction) and every link seen between visible nodes.
struct Bfs {
    nodes: BTreeMap<Uuid, VisibleObject>,
    parent: BTreeMap<Uuid, (Uuid, Uuid)>,
    edges: BTreeMap<Uuid, LinkRecord>,
    depth_reached: usize,
    truncated: bool,
}

async fn bfs<B: GraphBackend + ?Sized>(
    b: &mut B,
    sec: &SecurityContext,
    def: Option<&OntologyDefinition>,
    req: &TraversalRequest,
    stop_at: Option<Uuid>,
) -> Result<Option<Bfs>, OntologyError> {
    let as_of = req.as_of.unwrap_or(sec.now);
    let depth = req.depth.min(MAX_DEPTH);
    let cap = req.max_nodes.unwrap_or(MAX_NODES).clamp(1, MAX_NODES);
    let visible_at = |o: &ObjectRecord| sec.is_current(o.valid_from, o.valid_to, as_of);

    let root = b.objects(&[req.start], as_of).await?;
    let Some(root) = root.iter().find(|o| o.id == req.start).filter(|o| visible_at(o)).and_then(|o| sec.present(o, def)) else {
        return Ok(None);
    };
    let mut out = Bfs {
        nodes: BTreeMap::from([(req.start, root)]),
        parent: BTreeMap::new(),
        edges: BTreeMap::new(),
        depth_reached: 0,
        truncated: false,
    };
    // Objects already examined and found hidden: never re-fetched, never expanded.
    let mut hidden: BTreeSet<Uuid> = BTreeSet::new();
    let mut frontier: BTreeSet<Uuid> = BTreeSet::from([req.start]);
    for hop in 1..=depth {
        if frontier.is_empty() || out.truncated || stop_at.is_some_and(|t| out.nodes.contains_key(&t)) {
            break;
        }
        let ids: Vec<Uuid> = frontier.iter().copied().collect();
        let mut links: Vec<LinkRecord> = b.links_around(&ids, as_of).await?.into_iter().filter(|l| follows(req, l, &frontier)).collect();
        links.sort_by_key(|l| l.id);
        // Candidate -> first link (by id) from the frontier that reaches it.
        let mut reach: BTreeMap<Uuid, (Uuid, Uuid)> = BTreeMap::new();
        for l in &links {
            for (from, to) in [(l.source, l.target), (l.target, l.source)] {
                if frontier.contains(&from) && !out.nodes.contains_key(&to) && !hidden.contains(&to) {
                    reach.entry(to).or_insert((from, l.id));
                }
            }
        }
        let cand: Vec<Uuid> = reach.keys().copied().collect();
        let fetched = if cand.is_empty() { Vec::new() } else { b.objects(&cand, as_of).await? };
        let by_id: BTreeMap<Uuid, &ObjectRecord> = fetched.iter().map(|o| (o.id, o)).collect();
        let mut next = BTreeSet::new();
        for id in cand {
            let shown = by_id.get(&id).filter(|o| visible_at(o)).and_then(|o| sec.present(o, def));
            match shown {
                Some(v) => {
                    if out.nodes.len() >= cap {
                        out.truncated = true;
                        break;
                    }
                    out.nodes.insert(id, v);
                    if let Some(p) = reach.get(&id) {
                        out.parent.insert(id, *p);
                    }
                    out.depth_reached = hop;
                    next.insert(id);
                }
                None => {
                    hidden.insert(id);
                }
            }
        }
        for l in links {
            if out.nodes.contains_key(&l.source) && out.nodes.contains_key(&l.target) {
                out.edges.insert(l.id, l);
            }
        }
        frontier = next;
    }
    Ok(Some(out))
}

/// Breadth-first traversal; `None` when the start object is missing or not visible.
pub async fn traverse<B: GraphBackend + ?Sized>(
    b: &mut B,
    sec: &SecurityContext,
    def: Option<&OntologyDefinition>,
    req: &TraversalRequest,
) -> Result<Option<Subgraph>, OntologyError> {
    Ok(bfs(b, sec, def, req, None).await?.map(|r| Subgraph {
        nodes: r.nodes.into_values().collect(),
        edges: r.edges.into_values().collect(),
        depth_reached: r.depth_reached,
        truncated: r.truncated,
    }))
}

/// Shortest path (fewest hops) from `req.start` to `to` through VISIBLE objects only, within
/// `req.depth`. `None` when either endpoint is invisible or no visible path exists: a path that
/// exists only through a hidden object is reported exactly like no path.
pub async fn shortest_path<B: GraphBackend + ?Sized>(
    b: &mut B,
    sec: &SecurityContext,
    def: Option<&OntologyDefinition>,
    req: &TraversalRequest,
    to: Uuid,
) -> Result<Option<GraphPath>, OntologyError> {
    let Some(r) = bfs(b, sec, def, req, Some(to)).await? else { return Ok(None) };
    if !r.nodes.contains_key(&to) {
        return Ok(None);
    }
    let (mut nodes, mut edges) = (vec![to], Vec::new());
    let mut cur = to;
    while let Some((prev, link)) = r.parent.get(&cur) {
        edges.push(*link);
        nodes.push(*prev);
        cur = *prev;
        if nodes.len() > MAX_DEPTH + 1 {
            return Err(OntologyError::Corrupt("path reconstruction exceeded the depth bound".into()));
        }
    }
    nodes.reverse();
    edges.reverse();
    Ok(Some(GraphPath { nodes, edges }))
}

/// In-memory backend for tests (here and in dependent crates). Never enable in deployed builds.
#[cfg(any(test, feature = "test-impls"))]
pub mod memory {
    use super::*;

    #[derive(Debug, Clone)]
    pub struct MemLink {
        pub record: LinkRecord,
        pub valid_from: DateTime<Utc>,
        pub valid_to: Option<DateTime<Utc>>,
    }

    /// A single-tenant graph held in memory.
    #[derive(Debug, Clone, Default)]
    pub struct MemoryGraph {
        pub objects: BTreeMap<Uuid, ObjectRecord>,
        pub links: Vec<MemLink>,
        /// Number of backend calls made (for tests that check batching).
        pub calls: usize,
    }

    impl MemoryGraph {
        pub fn add_object(&mut self, o: ObjectRecord) {
            self.objects.insert(o.id, o);
        }
        pub fn add_link(&mut self, record: LinkRecord, valid_from: DateTime<Utc>, valid_to: Option<DateTime<Utc>>) {
            self.links.push(MemLink { record, valid_from, valid_to });
        }
    }

    #[async_trait]
    impl GraphBackend for MemoryGraph {
        async fn objects(&mut self, ids: &[Uuid], _as_of: DateTime<Utc>) -> Result<Vec<ObjectRecord>, OntologyError> {
            self.calls += 1;
            Ok(ids.iter().filter_map(|i| self.objects.get(i).cloned()).collect())
        }
        async fn links_around(&mut self, ids: &[Uuid], as_of: DateTime<Utc>) -> Result<Vec<LinkRecord>, OntologyError> {
            self.calls += 1;
            let set: BTreeSet<&Uuid> = ids.iter().collect();
            Ok(self
                .links
                .iter()
                .filter(|l| l.valid_from <= as_of && l.valid_to.is_none_or(|t| as_of < t))
                .filter(|l| set.contains(&l.record.source) || set.contains(&l.record.target))
                .map(|l| l.record.clone())
                .collect())
        }
    }
}
