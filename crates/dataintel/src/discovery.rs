//! Automatic schema and custom-object discovery.
//!
//! [`discover`] inventories one connection READ-ONLY through the M2 connector contract
//! (`discover_objects` + `describe_object`; nothing else is called) and returns a
//! [`DiscoveredSchema`]: every object the connection can see, standard and custom, with fields,
//! keys, cursor field and relationships in the vendor's own terms. The store keeps consecutive
//! snapshots as numbered versions; [`drift`] compares two of them.
//!
//! Hostile or oversized metadata never reaches storage: object and field names outside
//! [`crate::ident::source_name_ok`] are dropped (and listed in `rejected`, names truncated and
//! escaped), objects with more than [`MAX_FIELDS`] fields are refused whole, at most
//! [`MAX_OBJECTS`] objects are kept, duplicate field names keep the first, labels are capped and
//! unmodelled vendor metadata is not stored (snapshots are metadata only, never records).

use std::collections::{BTreeMap, BTreeSet};

use axiom_connector_sdk::connector::Connector;
use axiom_connector_sdk::schema::{ObjectKind, ObjectSchema, detect_drift};
use serde::{Deserialize, Serialize};

use crate::contract_shim::{DriftChange, SchemaDriftEvent};
use crate::ident::source_name_ok;
use crate::sha256_bytes;

/// Most objects kept per connection snapshot.
pub const MAX_OBJECTS: usize = 5_000;
/// Most fields accepted on one object (an object above this is refused, not truncated: a
/// partial schema would make later drift detection report phantom removals).
pub const MAX_FIELDS: usize = 10_000;
/// Longest label kept (characters).
pub const MAX_LABEL: usize = 256;

/// Something discovery refused to keep, with the reason (names shown escaped and truncated).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rejected {
    pub object: String,
    pub field: Option<String>,
    pub reason: String,
}

/// One connection's discovered schema (a snapshot body).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiscoveredSchema {
    pub connector: String,
    /// Objects sorted by name.
    pub objects: Vec<ObjectSchema>,
    pub rejected: Vec<Rejected>,
    /// SHA-256 over every object's fingerprint (order independent).
    pub fingerprint: String,
}

/// Counts shown with a snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaCounts {
    pub objects: usize,
    pub custom_objects: usize,
    pub fields: usize,
    pub custom_fields: usize,
    pub relationships: usize,
    pub rejected: usize,
}

impl DiscoveredSchema {
    pub fn object(&self, name: &str) -> Option<&ObjectSchema> {
        self.objects.iter().find(|o| o.name == name)
    }

    pub fn counts(&self) -> SchemaCounts {
        SchemaCounts {
            objects: self.objects.len(),
            custom_objects: self.objects.iter().filter(|o| o.kind == ObjectKind::Custom).count(),
            fields: self.objects.iter().map(|o| o.fields.len()).sum(),
            custom_fields: self.objects.iter().map(|o| o.fields.iter().filter(|f| f.custom).count()).sum(),
            relationships: self.objects.iter().map(|o| o.relationships.len()).sum(),
            rejected: self.rejected.len(),
        }
    }

    /// Custom objects only (Salesforce `__c`, HubSpot `2-...`, Gainsight custom MDA objects).
    pub fn custom_objects(&self) -> Vec<&ObjectSchema> {
        self.objects.iter().filter(|o| o.kind == ObjectKind::Custom).collect()
    }
}

/// Discovery failed as a whole (a single bad object never fails the run; it is rejected).
#[derive(Debug, thiserror::Error)]
pub enum DiscoveryError {
    #[error("connector failed: {0}")]
    Connector(String),
}

/// A name made safe to show: control characters escaped, at most 64 characters.
pub fn shown(name: &str) -> String {
    name.chars().flat_map(char::escape_default).take(64).collect()
}

fn cap_label(l: Option<String>) -> Option<String> {
    l.map(|s| s.chars().filter(|c| !c.is_control()).take(MAX_LABEL).collect())
}

/// Sanitise one described object. `Err` = the whole object is refused.
pub fn sanitise(mut o: ObjectSchema, rejected: &mut Vec<Rejected>) -> Result<ObjectSchema, String> {
    if !source_name_ok(&o.name) {
        return Err("object name outside the accepted identifier set".into());
    }
    if o.fields.len() > MAX_FIELDS {
        return Err(format!("{} fields exceed the limit of {MAX_FIELDS}", o.fields.len()));
    }
    let obj = o.name.clone();
    let mut seen = BTreeSet::new();
    let mut fields = Vec::with_capacity(o.fields.len());
    for mut f in std::mem::take(&mut o.fields) {
        if !source_name_ok(&f.name) {
            rejected.push(Rejected {
                object: obj.clone(),
                field: Some(shown(&f.name)),
                reason: "field name outside the accepted identifier set".into(),
            });
            continue;
        }
        if !seen.insert(f.name.clone()) {
            rejected.push(Rejected {
                object: obj.clone(),
                field: Some(f.name.clone()),
                reason: "duplicate field name (first kept)".into(),
            });
            continue;
        }
        if f.data_type.len() > 128 || f.data_type.chars().any(char::is_control) {
            f.data_type = "unknown".into();
        }
        f.label = cap_label(f.label);
        f.references.retain(|r| source_name_ok(r));
        fields.push(f);
    }
    o.fields = fields;
    o.label = cap_label(o.label);
    o.primary_key.retain(|k| seen.contains(k));
    if o.cursor_field.as_ref().is_some_and(|c| !seen.contains(c)) {
        o.cursor_field = None;
    }
    o.relationships.retain(|r| {
        source_name_ok(&r.from_object) && source_name_ok(&r.to_object) && r.from_field.as_ref().is_none_or(|f| source_name_ok(f))
    });
    for r in &mut o.relationships {
        r.name = cap_label(r.name.take());
    }
    o.vendor_metadata = serde_json::Value::Null;
    Ok(o)
}

fn fingerprint(objects: &[ObjectSchema]) -> String {
    let mut s = String::new();
    for o in objects {
        s.push_str(&o.fingerprint());
        s.push('\n');
    }
    sha256_bytes(s.as_bytes())
}

/// Build a snapshot from already-described objects (used by [`discover`] and by tests).
pub fn from_objects(connector: &str, described: Vec<ObjectSchema>, mut rejected: Vec<Rejected>) -> DiscoveredSchema {
    let mut by_name: BTreeMap<String, ObjectSchema> = BTreeMap::new();
    for o in described {
        let name = shown(&o.name);
        match sanitise(o, &mut rejected) {
            Ok(o) => {
                if by_name.len() >= MAX_OBJECTS {
                    rejected.push(Rejected { object: name, field: None, reason: format!("object limit of {MAX_OBJECTS} reached") });
                } else if by_name.contains_key(&o.name) {
                    rejected.push(Rejected { object: name, field: None, reason: "duplicate object name (first kept)".into() });
                } else {
                    by_name.insert(o.name.clone(), o);
                }
            }
            Err(reason) => rejected.push(Rejected { object: name, field: None, reason }),
        }
    }
    let objects: Vec<ObjectSchema> = by_name.into_values().collect();
    let fingerprint = fingerprint(&objects);
    DiscoveredSchema { connector: connector.to_owned(), objects, rejected, fingerprint }
}

/// Inventory a connection read-only. Names are checked BEFORE `describe_object` is called, so a
/// hostile object name from `discover_objects` is never sent back to the vendor.
pub async fn discover(c: &dyn Connector) -> Result<DiscoveredSchema, DiscoveryError> {
    let refs = c.discover_objects().await.map_err(|e| DiscoveryError::Connector(e.to_string()))?;
    let mut rejected = Vec::new();
    let mut described = Vec::new();
    for r in refs {
        if !source_name_ok(&r.name) {
            rejected.push(Rejected {
                object: shown(&r.name),
                field: None,
                reason: "object name outside the accepted identifier set".into(),
            });
            continue;
        }
        if described.len() >= MAX_OBJECTS {
            rejected.push(Rejected { object: r.name.clone(), field: None, reason: format!("object limit of {MAX_OBJECTS} reached") });
            continue;
        }
        match c.describe_object(&r.name).await {
            Ok(mut o) => {
                // The listing's kind wins when the describe could not tell (custom objects).
                if r.kind == ObjectKind::Custom {
                    o.kind = ObjectKind::Custom;
                }
                described.push(o);
            }
            Err(e) => rejected.push(Rejected {
                object: r.name.clone(),
                field: None,
                reason: format!("describe failed: {}", shown(&e.to_string())),
            }),
        }
    }
    Ok(from_objects(c.connector_id(), described, rejected))
}

/// Drift from `prev` to `next` for one connection: one event per added, removed or changed object.
pub fn drift(connection: &str, prev: &DiscoveredSchema, next: &DiscoveredSchema) -> Vec<SchemaDriftEvent> {
    let base = |object: &str, change: DriftChange, breaking: bool| SchemaDriftEvent {
        connector: next.connector.clone(),
        connection: connection.to_owned(),
        object: object.to_owned(),
        change,
        added: vec![],
        removed: vec![],
        type_changed: vec![],
        nullability_changed: vec![],
        primary_key_changed: false,
        breaking,
    };
    let mut out = Vec::new();
    for n in &next.objects {
        match prev.object(&n.name) {
            None => out.push(base(&n.name, DriftChange::ObjectAdded, false)),
            Some(p) => {
                let d = detect_drift(p, n);
                if !d.is_empty() {
                    out.push(SchemaDriftEvent {
                        added: d.added.clone(),
                        removed: d.removed.clone(),
                        type_changed: d.type_changed.clone(),
                        nullability_changed: d.nullability_changed.clone(),
                        primary_key_changed: d.primary_key_changed,
                        ..base(&n.name, DriftChange::ObjectChanged, d.is_breaking())
                    });
                }
            }
        }
    }
    for p in &prev.objects {
        if next.object(&p.name).is_none() {
            out.push(base(&p.name, DriftChange::ObjectRemoved, true));
        }
    }
    out.sort_by(|a, b| a.object.cmp(&b.object));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures;
    use axiom_connector_sdk::schema::FieldSchema;

    #[tokio::test]
    async fn discovers_standard_and_custom_objects_of_every_representative_system() {
        for (c, has_custom) in fixtures::all_connectors() {
            let s = discover(c.as_ref()).await.unwrap();
            assert!(s.rejected.is_empty(), "{}: {:?}", s.connector, s.rejected);
            assert_eq!(!s.custom_objects().is_empty(), has_custom, "{} custom objects", s.connector);
            assert!(c.call_log().iter().all(|c| c == "discover_objects" || c.starts_with("describe_object:")), "read-only inventory");
            assert_eq!(s.fingerprint.len(), 64);
            let again = discover(c.as_ref()).await.unwrap();
            assert_eq!(s.fingerprint, again.fingerprint, "stable fingerprint");
        }
    }

    #[test]
    fn hostile_metadata_is_dropped_not_stored() {
        let mut o = fixtures::salesforce_account();
        o.fields.push(FieldSchema {
            name: "Evil\"; DROP TABLE x;--".into(),
            label: Some("x".repeat(5000)),
            data_type: "string".into(),
            nullable: true,
            custom: true,
            references: vec![],
        });
        o.fields.push(o.fields[0].clone());
        o.vendor_metadata = serde_json::json!({"huge": "y".repeat(10_000)});
        let mut bad = fixtures::salesforce_account();
        bad.name = "../../x".into();
        let s = from_objects("salesforce", vec![o, bad], vec![]);
        assert_eq!(s.objects.len(), 1);
        assert_eq!(s.rejected.len(), 3, "{:?}", s.rejected);
        assert!(s.objects[0].vendor_metadata.is_null());
        assert!(s.objects[0].fields.iter().all(|f| source_name_ok(&f.name)));
        assert!(s.rejected.iter().all(|r| r.object.len() <= 64 && r.field.as_ref().is_none_or(|f| f.len() <= 64)));
    }

    #[test]
    fn ten_thousand_fields_are_accepted_and_one_more_is_refused() {
        let wide = |n: usize| {
            let mut o = fixtures::postgres_orders();
            o.fields = (0..n)
                .map(|i| FieldSchema {
                    name: format!("c{i}"),
                    label: None,
                    data_type: "text".into(),
                    nullable: true,
                    custom: false,
                    references: vec![],
                })
                .collect();
            o.primary_key = vec!["c0".into()];
            o.cursor_field = None;
            o
        };
        let ok = from_objects("postgres", vec![wide(MAX_FIELDS)], vec![]);
        assert_eq!(ok.objects.len(), 1);
        assert_eq!(ok.objects[0].fields.len(), MAX_FIELDS);
        let refused = from_objects("postgres", vec![wide(MAX_FIELDS + 1)], vec![]);
        assert!(refused.objects.is_empty());
        assert!(refused.rejected[0].reason.contains("exceed"));
    }

    #[test]
    fn drift_reports_added_removed_and_changed_objects() {
        let prev = from_objects("salesforce", vec![fixtures::salesforce_account(), fixtures::salesforce_renewal()], vec![]);
        let mut acct = fixtures::salesforce_account();
        acct.fields.retain(|f| f.name != "Industry");
        acct.fields.push(FieldSchema {
            name: "Health__c".into(),
            label: None,
            data_type: "double".into(),
            nullable: true,
            custom: true,
            references: vec![],
        });
        let mut contact = fixtures::salesforce_account();
        contact.name = "Contact".into();
        let next = from_objects("salesforce", vec![acct, contact], vec![]);
        let d = drift("prod", &prev, &next);
        let by: BTreeMap<&str, &SchemaDriftEvent> = d.iter().map(|e| (e.object.as_str(), e)).collect();
        assert_eq!(by["Account"].change, DriftChange::ObjectChanged);
        assert_eq!(by["Account"].removed, vec!["Industry"]);
        assert_eq!(by["Account"].added, vec!["Health__c"]);
        assert!(by["Account"].breaking);
        assert_eq!(by["Contact"].change, DriftChange::ObjectAdded);
        assert!(!by["Contact"].breaking);
        assert_eq!(by["Synthetic_Renewal__c"].change, DriftChange::ObjectRemoved);
        assert!(by["Synthetic_Renewal__c"].breaking);
        assert!(drift("prod", &prev, &prev).is_empty());
    }
}
