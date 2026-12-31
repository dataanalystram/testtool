//! Sensitivity labels and their propagation through lineage.
//!
//! Each label has a minimum sensitivity level. The EFFECTIVE classification of an asset is the
//! maximum of its declared level and the level of every label it carries, whether assigned
//! directly or propagated from upstream. Propagation follows lineage edges downstream (data
//! derived from PCI data is PCI), is cycle-safe and bounded, and records the origin asset of
//! every propagated label so it can be explained and withdrawn.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use axiom_authorization::Classification;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{CatalogError, invalid, is_ident};

/// Maximum hops a label travels downstream.
pub const MAX_PROPAGATION_DEPTH: usize = 64;

/// Built-in labels and their minimum level.
pub const BUILTIN_LABELS: [(&str, Classification); 6] = [
    ("pii", Classification::Confidential),
    ("financial", Classification::Confidential),
    ("phi", Classification::Restricted),
    ("pci", Classification::Restricted),
    ("credentials", Classification::Restricted),
    ("trade_secret", Classification::Restricted),
];

/// How an asset came to carry a label.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LabelSource {
    Manual,
    Discovered,
    Propagated,
}

impl LabelSource {
    pub fn as_str(self) -> &'static str {
        match self {
            LabelSource::Manual => "manual",
            LabelSource::Discovered => "discovered",
            LabelSource::Propagated => "propagated",
        }
    }
}

/// Level of a label: built-in, else from the tenant's custom label registry.
pub fn label_level(label: &str, custom: &BTreeMap<String, Classification>) -> Option<Classification> {
    BUILTIN_LABELS.iter().find(|(n, _)| *n == label).map(|(_, c)| *c).or_else(|| custom.get(label).copied())
}

pub fn validate_label(label: &str) -> Result<(), CatalogError> {
    if !is_ident(label, 40) {
        return Err(invalid("label must match ^[a-z][a-z0-9_]{0,39}$"));
    }
    Ok(())
}

/// Effective classification: never below the declared level or any carried label.
pub fn effective(declared: Classification, labels: &[Classification]) -> Classification {
    labels.iter().copied().fold(declared, std::cmp::max)
}

/// Downstream propagation. `edges` are (upstream, downstream) pairs; `seeds` are (asset, label)
/// pairs assigned with propagation on. Returns, for every asset reached (seed assets excluded
/// for their own label), each propagated label with its origin seed. Deterministic: the origin
/// recorded is the seed with the smallest id among those reaching the asset at the fewest hops.
pub fn propagate(edges: &[(Uuid, Uuid)], seeds: &[(Uuid, String)]) -> BTreeMap<Uuid, BTreeMap<String, Uuid>> {
    let mut down: BTreeMap<Uuid, BTreeSet<Uuid>> = BTreeMap::new();
    for (u, d) in edges {
        if u != d {
            down.entry(*u).or_default().insert(*d);
        }
    }
    let mut by_label: BTreeMap<&str, BTreeSet<Uuid>> = BTreeMap::new();
    for (a, l) in seeds {
        by_label.entry(l.as_str()).or_default().insert(*a);
    }
    let mut out: BTreeMap<Uuid, BTreeMap<String, Uuid>> = BTreeMap::new();
    for (label, origins) in by_label {
        // Multi-source BFS; each node keeps the first origin that reached it.
        let mut origin_of: BTreeMap<Uuid, Uuid> = origins.iter().map(|o| (*o, *o)).collect();
        let mut q: VecDeque<(Uuid, usize)> = origins.iter().map(|o| (*o, 0)).collect();
        while let Some((n, hop)) = q.pop_front() {
            if hop >= MAX_PROPAGATION_DEPTH {
                continue;
            }
            let Some(origin) = origin_of.get(&n).copied() else { continue };
            for next in down.get(&n).into_iter().flatten() {
                if !origin_of.contains_key(next) {
                    origin_of.insert(*next, origin);
                    q.push_back((*next, hop + 1));
                }
            }
        }
        for (asset, origin) in origin_of {
            if !origins.contains(&asset) {
                out.entry(asset).or_default().insert(label.to_string(), origin);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u128) -> Uuid {
        Uuid::from_u128(n)
    }

    #[test]
    fn levels_and_effective() {
        let custom = BTreeMap::from([("customer_ref".to_string(), Classification::Internal)]);
        assert_eq!(label_level("pci", &custom), Some(Classification::Restricted));
        assert_eq!(label_level("customer_ref", &custom), Some(Classification::Internal));
        assert_eq!(label_level("unknown", &custom), None);
        assert_eq!(
            effective(Classification::Public, &[Classification::Confidential, Classification::Internal]),
            Classification::Confidential
        );
        assert_eq!(effective(Classification::Restricted, &[]), Classification::Restricted);
    }

    #[test]
    fn propagates_downstream_only_and_survives_cycles() {
        // 1 -> 2 -> 3 -> 2 (cycle), 4 -> 1 (upstream of the seed)
        let edges = [(id(1), id(2)), (id(2), id(3)), (id(3), id(2)), (id(4), id(1))];
        let out = propagate(&edges, &[(id(1), "pii".into())]);
        assert_eq!(out.keys().copied().collect::<Vec<_>>(), vec![id(2), id(3)]);
        assert_eq!(out[&id(3)]["pii"], id(1));
        assert!(!out.contains_key(&id(4)), "labels never flow upstream");
        assert!(!out.contains_key(&id(1)), "the seed keeps its own manual label");
    }

    #[test]
    fn nearest_origin_wins_deterministically() {
        // 1 -> 3, 2 -> 3, both seeds
        let edges = [(id(2), id(3)), (id(1), id(3))];
        let out = propagate(&edges, &[(id(2), "pci".into()), (id(1), "pci".into())]);
        assert_eq!(out[&id(3)]["pci"], id(1));
    }

    #[test]
    fn labels_validate() {
        assert!(validate_label("pii").is_ok());
        assert!(validate_label("PII").is_err());
    }
}
