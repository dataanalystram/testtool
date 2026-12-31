//! Property tests of lineage masking: hidden assets never appear, never carry traversal, and
//! cannot influence the result (non-interference), and the visible result is complete.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use async_trait::async_trait;
use axiom_authorization::Classification;
use axiom_catalog::CatalogError;
use axiom_catalog::lineage::{Direction, EdgeRecord, LineageBackend, LineageLevel, LineageRequest, impact, traverse};
use axiom_catalog::model::{AssetStatus, AssetType};
use axiom_catalog::security::{AllowList, AssetSec};
use proptest::prelude::*;
use uuid::Uuid;

/// In-memory backend (test double; lives in the test file, never in the crate).
#[derive(Debug, Clone, Default)]
struct Mem {
    assets: BTreeMap<Uuid, AssetSec>,
    edges: Vec<EdgeRecord>,
}

#[async_trait]
impl LineageBackend for Mem {
    async fn assets(&mut self, ids: &[Uuid]) -> Result<Vec<AssetSec>, CatalogError> {
        Ok(ids.iter().filter_map(|i| self.assets.get(i).cloned()).collect())
    }
    async fn edges_around(&mut self, ids: &[Uuid], level: Option<LineageLevel>) -> Result<Vec<EdgeRecord>, CatalogError> {
        let set: BTreeSet<&Uuid> = ids.iter().collect();
        Ok(self
            .edges
            .iter()
            .filter(|e| level.is_none_or(|l| e.level == l))
            .filter(|e| set.contains(&e.source) || set.contains(&e.target))
            .cloned()
            .collect())
    }
}

fn node(n: u128) -> Uuid {
    Uuid::from_u128(n + 1)
}

fn asset(id: Uuid, ai: bool) -> AssetSec {
    AssetSec {
        id,
        asset_type: if ai { AssetType::Model } else { AssetType::Table },
        owner: None,
        effective_classification: Classification::Internal,
        domain: None,
        status: AssetStatus::Active,
        markings: BTreeSet::new(),
    }
}

fn build(n: usize, pairs: &[(usize, usize)], ai: &[bool]) -> Mem {
    let mut m = Mem::default();
    for i in 0..n {
        m.assets.insert(node(i as u128), asset(node(i as u128), ai.get(i).copied().unwrap_or(false)));
    }
    for (k, (a, b)) in pairs.iter().enumerate() {
        if a != b && *a < n && *b < n {
            m.edges.push(EdgeRecord {
                id: Uuid::from_u128(1_000_000 + k as u128),
                source: node(*a as u128),
                target: node(*b as u128),
                level: LineageLevel::Table,
                process: None,
                transformation: None,
            });
        }
    }
    m
}

fn run<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(f)
}

/// Reference: BFS over the visible subgraph only.
fn reference(m: &Mem, vis: &BTreeSet<Uuid>, start: Uuid, depth: usize, dir: Direction) -> BTreeMap<Uuid, usize> {
    let mut out = BTreeMap::new();
    if !vis.contains(&start) || !m.assets.contains_key(&start) {
        return out;
    }
    out.insert(start, 0);
    let mut q = VecDeque::from([(start, 0usize)]);
    while let Some((n, h)) = q.pop_front() {
        if h >= depth {
            continue;
        }
        for e in &m.edges {
            let mut nexts = Vec::new();
            if matches!(dir, Direction::Downstream | Direction::Both) && e.source == n {
                nexts.push(e.target);
            }
            if matches!(dir, Direction::Upstream | Direction::Both) && e.target == n {
                nexts.push(e.source);
            }
            for t in nexts {
                if vis.contains(&t) && !out.contains_key(&t) {
                    out.insert(t, h + 1);
                    q.push_back((t, h + 1));
                }
            }
        }
    }
    out
}

fn dir_of(k: u8) -> Direction {
    match k % 3 {
        0 => Direction::Downstream,
        1 => Direction::Upstream,
        _ => Direction::Both,
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    // LM-001 hidden assets never appear; every edge joins two visible assets.
    // LM-002 non-interference: rewiring everything that touches hidden assets changes nothing.
    // LM-003 completeness: the visible result equals a BFS over the visible subgraph.
    #[test]
    fn lineage_masks_hidden_assets(
        n in 2usize..14,
        pairs in prop::collection::vec((0usize..14, 0usize..14), 0..40),
        noise in prop::collection::vec((0usize..14, 0usize..14), 0..20),
        hidden_mask in prop::collection::vec(any::<bool>(), 14),
        ai in prop::collection::vec(any::<bool>(), 14),
        start in 0usize..14,
        depth in 0usize..6,
        dirk in any::<u8>(),
    ) {
        let start = start % n;
        let dir = dir_of(dirk);
        let g = build(n, &pairs, &ai);
        let visible: BTreeSet<Uuid> = (0..n).filter(|i| !hidden_mask[*i]).map(|i| node(i as u128)).collect();
        let hidden: BTreeSet<Uuid> = (0..n).filter(|i| hidden_mask[*i]).map(|i| node(i as u128)).collect();
        let vis = AllowList(visible.clone());
        let req = LineageRequest::new(node(start as u128), dir, depth);

        let mut g1 = g.clone();
        let r1 = run(traverse(&mut g1, &vis, &req)).unwrap();

        // LM-001
        if let Some(r) = &r1 {
            prop_assert!(r.nodes.iter().all(|x| visible.contains(&x.id)));
            prop_assert!(r.edges.iter().all(|e| visible.contains(&e.source) && visible.contains(&e.target)));
        } else {
            prop_assert!(hidden.contains(&node(start as u128)));
        }

        // LM-002: drop every edge touching a hidden asset, add random edges touching hidden ones.
        let mut g2 = g.clone();
        g2.edges.retain(|e| !hidden.contains(&e.source) && !hidden.contains(&e.target));
        for (k, (a, b)) in noise.iter().enumerate() {
            let (a, b) = (node((*a % n) as u128), node((*b % n) as u128));
            if a != b && (hidden.contains(&a) || hidden.contains(&b)) {
                g2.edges.push(EdgeRecord { id: Uuid::from_u128(2_000_000 + k as u128), source: a, target: b, level: LineageLevel::Table, process: None, transformation: None });
            }
        }
        let r2 = run(traverse(&mut g2, &vis, &req)).unwrap();
        prop_assert_eq!(&r1, &r2);

        // LM-003
        let want = reference(&g, &visible, node(start as u128), depth, dir);
        let got: BTreeMap<Uuid, usize> = r1.as_ref().map(|r| r.nodes.iter().map(|x| (x.id, x.hop)).collect()).unwrap_or_default();
        prop_assert_eq!(got, want);
    }

    // LM-004 impact counts are computed over visible assets only and are identical whatever
    // hidden assets exist downstream.
    #[test]
    fn impact_counts_ignore_hidden(
        n in 2usize..12,
        pairs in prop::collection::vec((0usize..12, 0usize..12), 0..30),
        hidden_mask in prop::collection::vec(any::<bool>(), 12),
        ai in prop::collection::vec(any::<bool>(), 12),
        extra_hidden in 0usize..6,
    ) {
        let mut hidden_mask = hidden_mask;
        hidden_mask[0] = false;
        let g = build(n, &pairs, &ai);
        let visible: BTreeSet<Uuid> = (0..n).filter(|i| !hidden_mask[*i]).map(|i| node(i as u128)).collect();
        let vis = AllowList(visible.clone());
        let mut g1 = g.clone();
        let a = run(impact(&mut g1, &vis, node(0), 6)).unwrap().unwrap();
        // Add hidden downstream assets hanging off every visible node.
        let mut g2 = g.clone();
        for k in 0..extra_hidden {
            let h = Uuid::from_u128(9_000_000 + k as u128);
            g2.assets.insert(h, asset(h, k % 2 == 0));
            for (j, v) in visible.iter().enumerate() {
                g2.edges.push(EdgeRecord { id: Uuid::from_u128(3_000_000 + (k * 100 + j) as u128), source: *v, target: h, level: LineageLevel::Table, process: None, transformation: None });
            }
        }
        let b = run(impact(&mut g2, &vis, node(0), 6)).unwrap().unwrap();
        prop_assert_eq!(&a, &b);
        prop_assert_eq!(a.affected.len(), a.by_type.values().sum::<usize>());
        prop_assert!(a.affected.iter().all(|x| visible.contains(&x.id)));
    }
}

#[test]
fn hidden_start_is_indistinguishable_from_missing() {
    let g = build(3, &[(0, 1), (1, 2)], &[]);
    let vis = AllowList([node(1), node(2)].into_iter().collect());
    let mut g1 = g.clone();
    let hidden = run(traverse(&mut g1, &vis, &LineageRequest::new(node(0), Direction::Downstream, 3))).unwrap();
    let missing = run(traverse(&mut g1, &vis, &LineageRequest::new(Uuid::from_u128(777), Direction::Downstream, 3))).unwrap();
    assert!(hidden.is_none() && missing.is_none());
}

#[test]
fn hidden_process_is_masked_on_visible_edges() {
    let mut g = build(2, &[(0, 1)], &[]);
    let p = Uuid::from_u128(55);
    g.assets.insert(p, AssetSec { asset_type: AssetType::Process, ..asset(p, false) });
    g.edges[0].process = Some(p);
    g.edges[0].transformation = Some("join on secret_key".into());
    let vis = AllowList([node(0), node(1)].into_iter().collect());
    let r = run(traverse(&mut g, &vis, &LineageRequest::new(node(0), Direction::Downstream, 2))).unwrap().unwrap();
    assert_eq!(r.edges.len(), 1);
    assert_eq!(r.edges[0].process, None);
    assert_eq!(r.edges[0].transformation, None);
    let vis2 = AllowList([node(0), node(1), p].into_iter().collect());
    let r2 = run(traverse(&mut g, &vis2, &LineageRequest::new(node(0), Direction::Downstream, 2))).unwrap().unwrap();
    assert_eq!(r2.edges[0].process, Some(p));
}

#[test]
fn cycles_terminate_and_depth_is_capped() {
    let g = build(3, &[(0, 1), (1, 2), (2, 0)], &[]);
    let vis = AllowList((0..3).map(node).collect());
    let mut g1 = g.clone();
    let r = run(traverse(&mut g1, &vis, &LineageRequest::new(node(0), Direction::Both, 100))).unwrap().unwrap();
    assert_eq!(r.nodes.len(), 3);
    assert_eq!(r.edges.len(), 3);
    let mut capped = LineageRequest::new(node(0), Direction::Downstream, 5);
    capped.max_nodes = Some(2);
    let r = run(traverse(&mut g1, &vis, &capped)).unwrap().unwrap();
    assert_eq!(r.nodes.len(), 2);
    assert!(r.truncated);
}
