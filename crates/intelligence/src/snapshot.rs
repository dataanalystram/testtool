//! The secure snapshot: the only data the intelligence engine reads.
//!
//! [`Snapshot::secure`] is the single gate. It keeps an object only when it is valid at the
//! caller's instant AND [`SecurityContext::present`] returns a view for it (default-deny
//! authorization, markings, classification, property redaction - the decision every M1 read
//! makes), and keeps a link only when BOTH endpoints were kept. Storage layers hand it raw,
//! tenant-confined records; tests hand it generated ones, so the gate under test is the gate in
//! production.

use std::collections::{BTreeMap, BTreeSet};

use axiom_ontology::{LinkRecord, ObjectRecord, OntologyDefinition, SecurityContext, VisibleObject};
use chrono::NaiveDate;
use serde_json::Value;
use uuid::Uuid;

use crate::explain::EvidenceRef;

/// Visible objects and links of one tenant, for one caller, at one instant.
#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    objects: BTreeMap<Uuid, VisibleObject>,
    links: Vec<LinkRecord>,
    by_type: BTreeMap<String, Vec<Uuid>>,
    /// (source, link type) -> link indexes; (target, link type) -> link indexes.
    out_idx: BTreeMap<(Uuid, String), Vec<usize>>,
    in_idx: BTreeMap<(Uuid, String), Vec<usize>>,
}

impl Snapshot {
    /// Build the caller's snapshot from raw records (see the module docs).
    pub fn secure(
        records: impl IntoIterator<Item = ObjectRecord>,
        links: impl IntoIterator<Item = LinkRecord>,
        sec: &SecurityContext,
        def: Option<&OntologyDefinition>,
    ) -> Snapshot {
        let mut objects = BTreeMap::new();
        for o in records {
            if !sec.is_current(o.valid_from, o.valid_to, sec.now) {
                continue;
            }
            if let Some(v) = sec.present(&o, def) {
                objects.insert(v.object.id, v);
            }
        }
        let mut links: Vec<LinkRecord> =
            links.into_iter().filter(|l| objects.contains_key(&l.source) && objects.contains_key(&l.target)).collect();
        links.sort_by_key(|l| l.id);
        links.dedup_by_key(|l| l.id);
        let mut s = Snapshot { objects, links, ..Default::default() };
        for (id, o) in &s.objects {
            s.by_type.entry(o.object.object_type.clone()).or_default().push(*id);
        }
        for (i, l) in s.links.iter().enumerate() {
            s.out_idx.entry((l.source, l.link_type.clone())).or_default().push(i);
            s.in_idx.entry((l.target, l.link_type.clone())).or_default().push(i);
        }
        s
    }

    pub fn len(&self) -> usize {
        self.objects.len()
    }

    pub fn is_empty(&self) -> bool {
        self.objects.is_empty()
    }

    pub fn link_count(&self) -> usize {
        self.links.len()
    }

    pub fn get(&self, id: Uuid) -> Option<&VisibleObject> {
        self.objects.get(&id)
    }

    /// Visible objects of one type, in id order.
    pub fn of_type<'a>(&'a self, t: &str) -> impl Iterator<Item = &'a VisibleObject> + use<'a> {
        self.by_type.get(t).into_iter().flatten().filter_map(|id| self.objects.get(id))
    }

    pub fn objects(&self) -> impl Iterator<Item = &VisibleObject> {
        self.objects.values()
    }

    /// Whether every visible object is synthetic (and there is at least one).
    pub fn all_synthetic(&self) -> bool {
        !self.objects.is_empty() && self.objects.values().all(|o| o.object.synthetic)
    }

    /// Links of `link_type` whose SOURCE is `id`, with their (visible) targets, in link-id order.
    pub fn outgoing<'a>(&'a self, id: Uuid, link_type: &str) -> impl Iterator<Item = (&'a LinkRecord, &'a VisibleObject)> + use<'a> {
        self.out_idx
            .get(&(id, link_type.to_string()))
            .into_iter()
            .flatten()
            .filter_map(|i| self.links.get(*i))
            .filter_map(|l| self.objects.get(&l.target).map(|o| (l, o)))
    }

    /// Links of `link_type` whose TARGET is `id`, with their (visible) sources, in link-id order.
    pub fn incoming<'a>(&'a self, id: Uuid, link_type: &str) -> impl Iterator<Item = (&'a LinkRecord, &'a VisibleObject)> + use<'a> {
        self.in_idx
            .get(&(id, link_type.to_string()))
            .into_iter()
            .flatten()
            .filter_map(|i| self.links.get(*i))
            .filter_map(|l| self.objects.get(&l.source).map(|o| (l, o)))
    }

    /// Object types present in the snapshot.
    pub fn types(&self) -> BTreeSet<String> {
        self.by_type.keys().cloned().collect()
    }
}

/// Typed accessors over a visible object's (post-redaction) properties.
pub trait Props {
    fn str_prop(&self, k: &str) -> Option<&str>;
    fn int_prop(&self, k: &str) -> Option<i64>;
    fn bool_prop(&self, k: &str) -> Option<bool>;
    fn date_prop(&self, k: &str) -> Option<NaiveDate>;
    fn prop(&self, k: &str) -> Option<&Value>;
    /// True when `k` was withheld from this caller.
    fn redacted(&self, k: &str) -> bool;
    fn name(&self) -> String;
    /// The evidence record the object's provenance cites, if any.
    fn evidence_ref(&self) -> Option<EvidenceRef>;
}

impl Props for VisibleObject {
    fn str_prop(&self, k: &str) -> Option<&str> {
        self.object.properties.get(k).and_then(Value::as_str)
    }
    fn int_prop(&self, k: &str) -> Option<i64> {
        self.object.properties.get(k).and_then(Value::as_i64)
    }
    fn bool_prop(&self, k: &str) -> Option<bool> {
        self.object.properties.get(k).and_then(Value::as_bool)
    }
    fn date_prop(&self, k: &str) -> Option<NaiveDate> {
        self.str_prop(k).and_then(|s| NaiveDate::parse_from_str(s, "%Y-%m-%d").ok())
    }
    fn prop(&self, k: &str) -> Option<&Value> {
        self.object.properties.get(k)
    }
    fn redacted(&self, k: &str) -> bool {
        self.redacted_fields.iter().any(|f| f == k)
    }
    fn name(&self) -> String {
        self.str_prop("name").map(str::to_string).unwrap_or_else(|| self.object.id.to_string())
    }
    fn evidence_ref(&self) -> Option<EvidenceRef> {
        let id = self.object.provenance.get("evidence_id").and_then(Value::as_str).and_then(|s| Uuid::parse_str(s).ok())?;
        Some(EvidenceRef { evidence_id: id, object_id: self.object.id, object_type: self.object.object_type.clone() })
    }
}
