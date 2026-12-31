//! Traversal security and correctness against the in-memory backend: leak tests (path through a
//! hidden node, truncation side channel, hidden start, search-free count channel) and a property
//! test comparing the traversal with a reference BFS over the visible induced subgraph.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use axiom_authorization::{Classification, Subject, SubjectKind, default_policy};
use chrono::{Duration, TimeZone, Utc};
use proptest::prelude::*;
use serde_json::json;
use uuid::Uuid;

use crate::security::{LinkRecord, ObjectRecord, SecurityContext};
use crate::traverse::memory::MemoryGraph;
use crate::traverse::{Direction, MAX_DEPTH, TraversalRequest, shortest_path, traverse};

const TENANT: Uuid = Uuid::from_u128(0x0193_0000_0000_7000_8000_0000_0000_0001);

fn id(n: u32) -> Uuid {
    Uuid::from_u128(0x0193_0000_0000_7000_8000_0000_0000_0000 | (u128::from(n) << 16))
}

fn obj(n: u32, hidden: bool) -> ObjectRecord {
    ObjectRecord {
        id: id(n),
        object_type: "node".into(),
        classification: "internal".into(),
        markings: if hidden { vec!["finance".into()] } else { vec![] },
        owner: None,
        properties: BTreeMap::from([("name".to_string(), json!(format!("n{n}")))]),
        provenance: json!({}),
        valid_from: Utc.with_ymd_and_hms(2020, 1, 1, 0, 0, 0).unwrap(),
        valid_to: None,
        synthetic: true,
        version: 1,
    }
}

fn link(n: u32, a: u32, b: u32, lt: &str) -> LinkRecord {
    LinkRecord {
        id: Uuid::from_u128(0x0194_0000_0000_7000_8000_0000_0000_0000 | u128::from(n)),
        link_type: lt.into(),
        source: id(a),
        target: id(b),
        assertion: "fact".into(),
        confidence: None,
        evidence_ids: vec![],
        provenance: json!({}),
        synthetic: true,
    }
}

fn sec(markings: &[&str]) -> SecurityContext {
    let s = Subject {
        tenant_id: TENANT,
        id: "u".into(),
        kind: SubjectKind::Human,
        roles: BTreeSet::from(["analyst".to_string()]),
        attributes: BTreeMap::new(),
        clearance: Classification::Confidential,
        mfa: true,
        agent_id: None,
        on_behalf_of: None,
    };
    SecurityContext::new(s, Arc::new(default_policy(TENANT)), markings.iter().map(|m| m.to_string()).collect())
}

fn graph(nodes: &[(u32, bool)], edges: &[(u32, u32)]) -> MemoryGraph {
    let mut g = MemoryGraph::default();
    for (n, h) in nodes {
        g.add_object(obj(*n, *h));
    }
    let from = Utc.with_ymd_and_hms(2020, 1, 1, 0, 0, 0).unwrap();
    for (i, (a, b)) in edges.iter().enumerate() {
        g.add_link(link(u32::try_from(i).unwrap(), *a, *b, "rel"), from, None);
    }
    g
}

fn block<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(f)
}

#[test]
fn path_through_hidden_node_is_indistinguishable_from_no_path() {
    // 1 - 2(hidden) - 3 ; 3 is reachable only through 2.
    let mut g = graph(&[(1, false), (2, true), (3, false)], &[(1, 2), (2, 3)]);
    let plain = sec(&[]);
    let fin = sec(&["finance"]);
    let req = TraversalRequest::new(id(1), 6);
    let p_plain = block(shortest_path(&mut g, &plain, None, &req, id(3))).unwrap();
    let p_fin = block(shortest_path(&mut g, &fin, None, &req, id(3))).unwrap().unwrap();
    assert!(p_plain.is_none(), "path through hidden node leaked: {p_plain:?}");
    assert_eq!(p_fin.nodes, vec![id(1), id(2), id(3)]);
    let sg = block(traverse(&mut g, &plain, None, &req)).unwrap().unwrap();
    let ids: Vec<Uuid> = sg.nodes.iter().map(|n| n.object.id).collect();
    assert_eq!(ids, vec![id(1)]);
    assert!(sg.edges.is_empty());
    // A no-path graph gives the identical answer.
    let mut g2 = graph(&[(1, false), (3, false)], &[]);
    let p2 = block(shortest_path(&mut g2, &plain, None, &req, id(3))).unwrap();
    assert!(p2.is_none());
}

#[test]
fn hidden_start_is_indistinguishable_from_missing() {
    let mut g = graph(&[(1, true), (2, false)], &[(1, 2)]);
    let r_hidden = block(traverse(&mut g, &sec(&[]), None, &TraversalRequest::new(id(1), 2))).unwrap();
    let r_missing = block(traverse(&mut g, &sec(&[]), None, &TraversalRequest::new(id(99), 2))).unwrap();
    assert!(r_hidden.is_none() && r_missing.is_none());
}

#[test]
fn truncation_counts_visible_nodes_only() {
    // Star: root 0, visible 1..=3, hidden 10..=19. Cap 4 fits root + 3 visible exactly.
    let mut nodes = vec![(0, false), (1, false), (2, false), (3, false)];
    let mut edges = vec![(0, 1), (0, 2), (0, 3)];
    let mut g_clean = graph(&nodes, &edges);
    for h in 10..20 {
        nodes.push((h, true));
        edges.push((0, h));
    }
    let mut g_dirty = graph(&nodes, &edges);
    let mut req = TraversalRequest::new(id(0), 1);
    req.max_nodes = Some(4);
    let a = block(traverse(&mut g_clean, &sec(&[]), None, &req)).unwrap().unwrap();
    let b = block(traverse(&mut g_dirty, &sec(&[]), None, &req)).unwrap().unwrap();
    assert!(!a.truncated && !b.truncated, "hidden nodes changed truncation");
    assert_eq!(a.nodes, b.nodes);
    assert_eq!(a.edges.len(), b.edges.len());
    req.max_nodes = Some(3);
    let c = block(traverse(&mut g_dirty, &sec(&[]), None, &req)).unwrap().unwrap();
    assert!(c.truncated && c.nodes.len() == 3);
}

#[test]
fn depth_is_clamped_and_cycles_terminate() {
    // A ring of 20 nodes: depth 100 is clamped to MAX_DEPTH, giving 2*MAX_DEPTH+1 nodes.
    let nodes: Vec<(u32, bool)> = (0..20).map(|n| (n, false)).collect();
    let edges: Vec<(u32, u32)> = (0..20).map(|n| (n, (n + 1) % 20)).collect();
    let mut g = graph(&nodes, &edges);
    let sg = block(traverse(&mut g, &sec(&[]), None, &TraversalRequest::new(id(0), 100))).unwrap().unwrap();
    assert_eq!(sg.nodes.len(), 2 * MAX_DEPTH + 1);
    assert_eq!(sg.depth_reached, MAX_DEPTH);
}

#[test]
fn direction_and_link_type_filters() {
    let mut g = graph(&[(1, false), (2, false), (3, false)], &[(1, 2), (3, 1)]);
    let mut req = TraversalRequest::new(id(1), 1);
    req.direction = Direction::Outgoing;
    let out = block(traverse(&mut g, &sec(&[]), None, &req)).unwrap().unwrap();
    assert_eq!(out.nodes.iter().map(|n| n.object.id).collect::<Vec<_>>(), vec![id(1), id(2)]);
    req.direction = Direction::Incoming;
    let inc = block(traverse(&mut g, &sec(&[]), None, &req)).unwrap().unwrap();
    assert_eq!(inc.nodes.iter().map(|n| n.object.id).collect::<Vec<_>>(), vec![id(1), id(3)]);
    req.direction = Direction::Both;
    req.link_types = vec!["other".into()];
    let none = block(traverse(&mut g, &sec(&[]), None, &req)).unwrap().unwrap();
    assert_eq!(none.nodes.len(), 1);
}

#[test]
fn links_follow_valid_time() {
    let mut g = graph(&[(1, false), (2, false)], &[]);
    let t0 = Utc.with_ymd_and_hms(2025, 1, 1, 0, 0, 0).unwrap();
    g.add_link(link(7, 1, 2, "rel"), t0, Some(t0 + Duration::days(30)));
    let mut req = TraversalRequest::new(id(1), 1);
    let now = block(traverse(&mut g, &sec(&[]), None, &req)).unwrap().unwrap();
    assert_eq!(now.nodes.len(), 1, "an ended link must not be followed now");
    req.as_of = Some(t0 + Duration::days(1));
    let then = block(traverse(&mut g, &sec(&[]), None, &req)).unwrap().unwrap();
    assert_eq!(then.nodes.len(), 2, "the link was valid at as_of");
}

/// Reference: BFS over the visible induced subgraph; edges are those between result nodes with
/// at least one endpoint expanded (depth < limit).
fn reference(n: u32, hidden: &BTreeSet<u32>, edges: &[(u32, u32)], start: u32, depth: usize) -> Option<(BTreeSet<u32>, BTreeSet<usize>)> {
    if hidden.contains(&start) || start >= n {
        return None;
    }
    let mut dist: BTreeMap<u32, usize> = BTreeMap::from([(start, 0)]);
    let mut q = VecDeque::from([start]);
    while let Some(u) = q.pop_front() {
        let d = dist[&u];
        if d == depth {
            continue;
        }
        for (a, b) in edges {
            for (x, y) in [(*a, *b), (*b, *a)] {
                if x == u && !hidden.contains(&y) && !dist.contains_key(&y) {
                    dist.insert(y, d + 1);
                    q.push_back(y);
                }
            }
        }
    }
    let es = edges
        .iter()
        .enumerate()
        .filter(|(_, (a, b))| {
            let (Some(da), Some(db)) = (dist.get(a), dist.get(b)) else { return false };
            *da < depth || *db < depth
        })
        .map(|(i, _)| i)
        .collect();
    Some((dist.keys().copied().collect(), es))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(200))]
    #[test]
    fn traversal_matches_reference_and_never_leaks(
        n in 1u32..25,
        raw_edges in proptest::collection::vec((0u32..25, 0u32..25), 0..60),
        hidden_raw in proptest::collection::btree_set(0u32..25, 0..10),
        start in 0u32..25,
        depth in 0usize..8,
    ) {
        let edges: Vec<(u32, u32)> = raw_edges.into_iter().filter(|(a, b)| *a < n && *b < n).collect();
        let hidden: BTreeSet<u32> = hidden_raw.into_iter().filter(|h| *h < n).collect();
        let nodes: Vec<(u32, bool)> = (0..n).map(|i| (i, hidden.contains(&i))).collect();
        let mut g = graph(&nodes, &edges);
        let got = block(traverse(&mut g, &sec(&[]), None, &TraversalRequest::new(id(start), depth))).unwrap();
        let want = reference(n, &hidden, &edges, start, depth.min(MAX_DEPTH));
        match (got, want) {
            (None, None) => {}
            (Some(sg), Some((wn, we))) => {
                let gn: BTreeSet<Uuid> = sg.nodes.iter().map(|o| o.object.id).collect();
                let wn: BTreeSet<Uuid> = wn.into_iter().map(id).collect();
                prop_assert_eq!(&gn, &wn);
                let ge: BTreeSet<Uuid> = sg.edges.iter().map(|l| l.id).collect();
                let we: BTreeSet<Uuid> = we.into_iter().map(|i| link(u32::try_from(i).unwrap(), 0, 0, "rel").id).collect();
                prop_assert_eq!(ge, we);
                for h in &hidden {
                    prop_assert!(!gn.contains(&id(*h)));
                }
                for l in &sg.edges {
                    prop_assert!(gn.contains(&l.source) && gn.contains(&l.target));
                }
            }
            (g, w) => prop_assert!(false, "mismatch: got {:?} want {:?}", g.map(|s| s.nodes.len()), w),
        }
    }
}
