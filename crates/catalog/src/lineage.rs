//! Table- and column-level lineage with dependency (upstream) and impact (downstream) analysis.
//!
//! The traversal is storage-independent ([`LineageBackend`]; PostgreSQL implements it in
//! `axiom-catalog-store-pg`) and carries the security semantics, shared with the ontology
//! graph traversal:
//!
//! * the start asset must be visible, or the result is `None` (identical to a missing asset);
//! * a candidate asset passes [`Visibility::visible`] before it is added; a hidden asset is never
//!   added, never expanded, and nothing behind it is reachable through it;
//! * an edge is returned only when both endpoints are visible; its `process` asset is shown only
//!   when that process is visible too;
//! * depth is capped at [`MAX_DEPTH`] and nodes at [`MAX_NODES`]; `truncated` and every count are
//!   computed over visible assets only, so the result carries no information about hidden ones;
//! * cycle-safe and deterministic (expansion in id order).

use std::collections::{BTreeMap, BTreeSet};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::CatalogError;
use crate::model::AssetType;
use crate::security::{AssetSec, Visibility};

pub const MAX_DEPTH: usize = 10;
pub const MAX_NODES: usize = 5_000;
pub const MAX_TRANSFORMATION: usize = 4_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LineageLevel {
    Table,
    Column,
}

impl LineageLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            LineageLevel::Table => "table",
            LineageLevel::Column => "column",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "table" => Some(LineageLevel::Table),
            "column" => Some(LineageLevel::Column),
            _ => None,
        }
    }
    /// Asset types each level connects.
    pub fn accepts(self, t: AssetType) -> bool {
        match self {
            LineageLevel::Column => t == AssetType::Column,
            LineageLevel::Table => !matches!(t, AssetType::Column | AssetType::Process),
        }
    }
}

/// A stored lineage edge: data flows from `source` to `target`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeRecord {
    pub id: Uuid,
    pub source: Uuid,
    pub target: Uuid,
    pub level: LineageLevel,
    pub process: Option<Uuid>,
    pub transformation: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    /// Dependencies: where the data comes from.
    Upstream,
    /// Impact: what consumes the data.
    #[default]
    Downstream,
    Both,
}

impl Direction {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "upstream" => Some(Direction::Upstream),
            "downstream" => Some(Direction::Downstream),
            "both" => Some(Direction::Both),
            _ => None,
        }
    }
}

/// Raw lineage access, tenant-confined, WITHOUT security filtering (the traversal applies it).
#[async_trait]
pub trait LineageBackend: Send {
    /// Security records of assets by id (missing ids are absent).
    async fn assets(&mut self, ids: &[Uuid]) -> Result<Vec<AssetSec>, CatalogError>;
    /// Edges with either endpoint in `ids`, optionally of one level.
    async fn edges_around(&mut self, ids: &[Uuid], level: Option<LineageLevel>) -> Result<Vec<EdgeRecord>, CatalogError>;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineageRequest {
    pub start: Uuid,
    #[serde(default)]
    pub direction: Direction,
    /// Clamped to [`MAX_DEPTH`].
    pub depth: usize,
    #[serde(default)]
    pub level: Option<LineageLevel>,
    /// Clamped to [`MAX_NODES`].
    #[serde(default)]
    pub max_nodes: Option<usize>,
}

impl LineageRequest {
    pub fn new(start: Uuid, direction: Direction, depth: usize) -> Self {
        Self { start, direction, depth, level: None, max_nodes: None }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LineageNode {
    pub id: Uuid,
    pub asset_type: AssetType,
    /// Hops from the start asset (0 = start).
    pub hop: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LineageGraph {
    pub nodes: Vec<LineageNode>,
    pub edges: Vec<EdgeRecord>,
    pub depth_reached: usize,
    pub truncated: bool,
}

fn follows(dir: Direction, e: &EdgeRecord, frontier: &BTreeSet<Uuid>) -> Vec<(Uuid, Uuid)> {
    let mut v = Vec::new();
    if matches!(dir, Direction::Downstream | Direction::Both) && frontier.contains(&e.source) {
        v.push((e.source, e.target));
    }
    if matches!(dir, Direction::Upstream | Direction::Both) && frontier.contains(&e.target) {
        v.push((e.target, e.source));
    }
    v
}

/// Security-aware breadth-first lineage traversal. `None` when the start asset is missing or
/// hidden.
pub async fn traverse<B, V>(b: &mut B, vis: &V, req: &LineageRequest) -> Result<Option<LineageGraph>, CatalogError>
where
    B: LineageBackend + ?Sized,
    V: Visibility + Sync + ?Sized,
{
    let depth = req.depth.min(MAX_DEPTH);
    let cap = req.max_nodes.unwrap_or(MAX_NODES).clamp(1, MAX_NODES);
    let root = b.assets(&[req.start]).await?;
    let Some(root) = root.into_iter().find(|a| a.id == req.start).filter(|a| vis.visible(a)) else {
        return Ok(None);
    };
    let mut nodes: BTreeMap<Uuid, LineageNode> =
        BTreeMap::from([(root.id, LineageNode { id: root.id, asset_type: root.asset_type, hop: 0 })]);
    let mut hidden: BTreeSet<Uuid> = BTreeSet::new();
    let mut edges: BTreeMap<Uuid, EdgeRecord> = BTreeMap::new();
    let mut frontier = BTreeSet::from([root.id]);
    let (mut depth_reached, mut truncated) = (0, false);
    for hop in 1..=depth {
        if frontier.is_empty() || truncated {
            break;
        }
        let ids: Vec<Uuid> = frontier.iter().copied().collect();
        let mut around = b.edges_around(&ids, req.level).await?;
        if let Some(l) = req.level {
            around.retain(|e| e.level == l);
        }
        around.sort_by_key(|e| e.id);
        let mut seen_edges: Vec<EdgeRecord> = Vec::new();
        let mut cand: BTreeSet<Uuid> = BTreeSet::new();
        for e in around {
            let steps = follows(req.direction, &e, &frontier);
            if steps.is_empty() {
                continue;
            }
            for (_, to) in steps {
                if !nodes.contains_key(&to) && !hidden.contains(&to) {
                    cand.insert(to);
                }
            }
            seen_edges.push(e);
        }
        let fetched = if cand.is_empty() { Vec::new() } else { b.assets(&cand.iter().copied().collect::<Vec<_>>()).await? };
        let by_id: BTreeMap<Uuid, AssetSec> = fetched.into_iter().map(|a| (a.id, a)).collect();
        let mut next = BTreeSet::new();
        for id in cand {
            match by_id.get(&id).filter(|a| vis.visible(a)) {
                Some(a) => {
                    if nodes.len() >= cap {
                        truncated = true;
                        break;
                    }
                    nodes.insert(id, LineageNode { id, asset_type: a.asset_type, hop });
                    depth_reached = hop;
                    next.insert(id);
                }
                None => {
                    hidden.insert(id);
                }
            }
        }
        for e in seen_edges {
            if nodes.contains_key(&e.source) && nodes.contains_key(&e.target) {
                edges.insert(e.id, e);
            }
        }
        frontier = next;
    }
    // Mask process assets the caller may not see (an edge never reveals a hidden process).
    let procs: Vec<Uuid> = edges.values().filter_map(|e| e.process).collect::<BTreeSet<_>>().into_iter().collect();
    if !procs.is_empty() {
        let visible: BTreeSet<Uuid> = b.assets(&procs).await?.into_iter().filter(|a| vis.visible(a)).map(|a| a.id).collect();
        for e in edges.values_mut() {
            if e.process.is_some_and(|p| !visible.contains(&p)) {
                e.process = None;
                e.transformation = None;
            }
        }
    }
    Ok(Some(LineageGraph { nodes: nodes.into_values().collect(), edges: edges.into_values().collect(), depth_reached, truncated }))
}

/// One affected asset in an impact report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Impacted {
    pub id: Uuid,
    pub asset_type: AssetType,
    pub hop: usize,
}

/// What a change to an asset affects downstream, as far as the caller can see.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ImpactReport {
    pub root: Uuid,
    pub affected: Vec<Impacted>,
    /// Visible affected assets per type.
    pub by_type: BTreeMap<String, usize>,
    /// Visible affected AI assets (models, agents, prompts, tools, workflows, evaluation sets).
    pub ai_assets: usize,
    pub depth_reached: usize,
    pub truncated: bool,
}

/// Downstream impact analysis (dependency analysis is `traverse` with [`Direction::Upstream`]).
pub async fn impact<B, V>(b: &mut B, vis: &V, start: Uuid, depth: usize) -> Result<Option<ImpactReport>, CatalogError>
where
    B: LineageBackend + ?Sized,
    V: Visibility + Sync + ?Sized,
{
    let Some(g) = traverse(b, vis, &LineageRequest::new(start, Direction::Downstream, depth)).await? else { return Ok(None) };
    let affected: Vec<Impacted> =
        g.nodes.iter().filter(|n| n.hop > 0).map(|n| Impacted { id: n.id, asset_type: n.asset_type, hop: n.hop }).collect();
    let mut by_type: BTreeMap<String, usize> = BTreeMap::new();
    for a in &affected {
        *by_type.entry(a.asset_type.as_str().to_string()).or_default() += 1;
    }
    let ai_assets = affected.iter().filter(|a| a.asset_type.is_ai()).count();
    Ok(Some(ImpactReport { root: start, affected, by_type, ai_assets, depth_reached: g.depth_reached, truncated: g.truncated }))
}

/// Validate a new edge given both endpoint types (and the process type, if any).
pub fn validate_edge(
    level: LineageLevel,
    source: (Uuid, AssetType),
    target: (Uuid, AssetType),
    process: Option<AssetType>,
    transformation: Option<&str>,
) -> Result<(), CatalogError> {
    if source.0 == target.0 {
        return Err(crate::invalid("an asset cannot feed itself"));
    }
    if !level.accepts(source.1) || !level.accepts(target.1) {
        return Err(crate::invalid(format!("{} lineage cannot connect {} -> {}", level.as_str(), source.1.as_str(), target.1.as_str())));
    }
    if process.is_some_and(|p| p != AssetType::Process) {
        return Err(crate::invalid("process must be a process asset"));
    }
    if let Some(t) = transformation
        && !crate::is_text(t, MAX_TRANSFORMATION)
    {
        return Err(crate::invalid("transformation must be 1..=4000 bytes without control characters"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels_connect_the_right_types() {
        assert!(LineageLevel::Column.accepts(AssetType::Column));
        assert!(!LineageLevel::Column.accepts(AssetType::Table));
        assert!(LineageLevel::Table.accepts(AssetType::Model));
        assert!(!LineageLevel::Table.accepts(AssetType::Process));
        let (a, b) = (Uuid::from_u128(1), Uuid::from_u128(2));
        assert!(validate_edge(LineageLevel::Table, (a, AssetType::Table), (b, AssetType::Dashboard), None, None).is_ok());
        assert!(validate_edge(LineageLevel::Table, (a, AssetType::Table), (a, AssetType::Table), None, None).is_err());
        assert!(validate_edge(LineageLevel::Column, (a, AssetType::Table), (b, AssetType::Column), None, None).is_err());
        assert!(validate_edge(LineageLevel::Table, (a, AssetType::Table), (b, AssetType::Model), Some(AssetType::Table), None).is_err());
    }
}
