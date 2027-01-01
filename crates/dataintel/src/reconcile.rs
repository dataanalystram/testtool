//! Reconciliation of one approved mapping: what the source holds now vs what the ontology holds.
//!
//! The source side is the mapping applied to a fresh read (tombstoned records excluded); the
//! target side is the materialised objects recorded for that mapping (retired ones excluded).
//! The report gives counts, order-independent checksums of both sides and per-field
//! differences (capped), so a steward can tell "in sync" from "drifted" without trusting either
//! system's own counters.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use uuid::Uuid;

use crate::sha256_bytes;

/// One source record as the mapping renders it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SourceRow {
    pub record_id: String,
    pub properties: Map<String, Value>,
}

/// One materialised object for the mapping.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TargetRow {
    pub record_id: String,
    pub entity_id: Uuid,
    pub properties: Map<String, Value>,
    pub retired: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FieldDiff {
    pub record_id: String,
    pub property: String,
    pub source: Value,
    pub target: Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReconReport {
    pub source_count: usize,
    pub target_count: usize,
    pub matched: usize,
    /// In the source, not (or no longer) in the ontology.
    pub missing_in_target: Vec<String>,
    /// Active in the ontology, gone from the source (a deletion that did not propagate).
    pub orphaned_in_target: Vec<String>,
    pub field_diffs: Vec<FieldDiff>,
    pub field_diffs_truncated: bool,
    pub source_checksum: String,
    pub target_checksum: String,
    pub in_sync: bool,
}

/// Default cap on listed field differences.
pub const MAX_DIFFS: usize = 1_000;

fn checksum<'a>(rows: impl Iterator<Item = (&'a String, &'a Map<String, Value>)>) -> String {
    let mut lines: Vec<String> = rows.map(|(id, p)| format!("{}\u{1f}{}", id, serde_json::to_string(p).unwrap_or_default())).collect();
    lines.sort_unstable();
    sha256_bytes(lines.join("\n").as_bytes())
}

/// Compare the two sides. Properties are compared over the union of keys of each pair.
pub fn reconcile(source: &[SourceRow], target: &[TargetRow], max_diffs: usize) -> ReconReport {
    let src: BTreeMap<&String, &Map<String, Value>> = source.iter().map(|r| (&r.record_id, &r.properties)).collect();
    let tgt: BTreeMap<&String, &Map<String, Value>> = target.iter().filter(|t| !t.retired).map(|t| (&t.record_id, &t.properties)).collect();
    let mut missing = Vec::new();
    let mut diffs = Vec::new();
    let mut truncated = false;
    let mut matched = 0;
    for (id, sp) in &src {
        let Some(tp) = tgt.get(id) else {
            missing.push((*id).clone());
            continue;
        };
        matched += 1;
        let mut keys: Vec<&String> = sp.keys().chain(tp.keys()).collect();
        keys.sort_unstable();
        keys.dedup();
        for k in keys {
            let a = sp.get(k).unwrap_or(&Value::Null);
            let b = tp.get(k).unwrap_or(&Value::Null);
            if a != b {
                if diffs.len() >= max_diffs {
                    truncated = true;
                } else {
                    diffs.push(FieldDiff { record_id: (*id).clone(), property: k.clone(), source: a.clone(), target: b.clone() });
                }
            }
        }
    }
    let orphaned: Vec<String> = tgt.keys().filter(|id| !src.contains_key(*id)).map(|id| (*id).clone()).collect();
    let source_checksum = checksum(src.iter().map(|(k, v)| (*k, *v)));
    let target_checksum = checksum(tgt.iter().map(|(k, v)| (*k, *v)));
    let in_sync = missing.is_empty() && orphaned.is_empty() && diffs.is_empty() && !truncated && source_checksum == target_checksum;
    ReconReport {
        source_count: src.len(),
        target_count: tgt.len(),
        matched,
        missing_in_target: missing,
        orphaned_in_target: orphaned,
        field_diffs: diffs,
        field_diffs_truncated: truncated,
        source_checksum,
        target_checksum,
        in_sync,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn props(v: Value) -> Map<String, Value> {
        v.as_object().cloned().unwrap()
    }

    #[test]
    fn in_sync_then_each_kind_of_difference() {
        let s = vec![
            SourceRow { record_id: "a".into(), properties: props(json!({"name": "A", "arr": 10})) },
            SourceRow { record_id: "b".into(), properties: props(json!({"name": "B"})) },
        ];
        let mut t = vec![
            TargetRow { record_id: "b".into(), entity_id: Uuid::now_v7(), properties: props(json!({"name": "B"})), retired: false },
            TargetRow {
                record_id: "a".into(),
                entity_id: Uuid::now_v7(),
                properties: props(json!({"name": "A", "arr": 10})),
                retired: false,
            },
        ];
        let r = reconcile(&s, &t, MAX_DIFFS);
        assert!(r.in_sync, "{r:?}");
        assert_eq!(r.source_checksum, r.target_checksum, "order independent");

        t[1].properties.insert("arr".into(), json!(11));
        t.push(TargetRow { record_id: "z".into(), entity_id: Uuid::now_v7(), properties: Map::new(), retired: false });
        t.push(TargetRow { record_id: "gone".into(), entity_id: Uuid::now_v7(), properties: Map::new(), retired: true });
        let s2 = [s.clone(), vec![SourceRow { record_id: "c".into(), properties: Map::new() }]].concat();
        let r = reconcile(&s2, &t, MAX_DIFFS);
        assert!(!r.in_sync);
        assert_eq!(r.missing_in_target, vec!["c"]);
        assert_eq!(r.orphaned_in_target, vec!["z"], "retired objects are not orphans");
        assert_eq!(r.field_diffs.len(), 1);
        assert_eq!(
            (r.field_diffs[0].property.as_str(), &r.field_diffs[0].source, &r.field_diffs[0].target),
            ("arr", &json!(10), &json!(11))
        );
        assert_eq!((r.source_count, r.target_count, r.matched), (3, 3, 2));
        let capped = reconcile(&s2, &t, 0);
        assert!(capped.field_diffs.is_empty() && capped.field_diffs_truncated && !capped.in_sync);
    }
}
