//! Read-only environment discovery and schema drift.
//!
//! [`inventory`] takes a `&dyn Connector` (the M2 connector contract) and calls ONLY
//! `discover_objects` and `describe_object`: it reads no records and has no write path (the
//! connector write path does not exist unless `axiom-connector-sdk` is compiled with
//! `write-capability`, which no Axiom crate enables). The inventory becomes the catalog's
//! `connector.schema_discovered` payload ([`catalog_payload`], consumed idempotently by M3) and
//! is compared with the previous inventory of the same source ([`drift`]): added and removed
//! objects, and per object the M2 [`detect_drift`] result (added / removed fields, type,
//! nullability and primary-key changes; breaking = removed field, type or key change).

use std::collections::BTreeMap;

use axiom_catalog::discovery::{DiscoveredField, DiscoveredObject, SchemaDiscoveredV1};
use axiom_connector_sdk::schema::{ObjectKind, ObjectSchema, SchemaDrift, detect_drift};
use axiom_connector_sdk::{Connector, ConnectorError};
use serde::{Deserialize, Serialize};

/// Most objects one discovery run inventories (larger sources are refused, never truncated).
pub const MAX_OBJECTS: usize = 2_000;
/// Shortest schedule interval for a discovery source (seconds).
pub const MIN_INTERVAL_SECONDS: i32 = 300;
/// Longest schedule interval (seconds): 7 days.
pub const MAX_INTERVAL_SECONDS: i32 = 7 * 24 * 3600;

/// A source's schema at one point in time, objects and fields sorted by name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Inventory {
    pub objects: Vec<ObjectSchema>,
}

impl Inventory {
    /// Normalise: objects sorted by name, fields sorted by name (fingerprints are order-free).
    pub fn normalized(mut objects: Vec<ObjectSchema>) -> Self {
        objects.sort_by(|a, b| a.name.cmp(&b.name));
        for o in &mut objects {
            o.fields.sort_by(|a, b| a.name.cmp(&b.name));
        }
        Self { objects }
    }

    /// Fingerprint of the whole inventory (hash over the object fingerprints, in name order).
    pub fn fingerprint(&self) -> String {
        let mut s = String::new();
        for o in &self.objects {
            s.push_str(&o.name);
            s.push('\u{0}');
            s.push_str(&o.fingerprint());
            s.push('\u{0}');
        }
        crate::sha256_hex(s.as_bytes())
    }

    pub fn object(&self, name: &str) -> Option<&ObjectSchema> {
        self.objects.iter().find(|o| o.name == name)
    }
}

/// Inventory a connected system, read-only (metadata only; no records are read).
pub async fn inventory(c: &dyn Connector) -> Result<Inventory, ConnectorError> {
    let refs = c.discover_objects().await?;
    if refs.len() > MAX_OBJECTS {
        return Err(ConnectorError::Unsupported(format!("source lists more than {MAX_OBJECTS} objects; narrow the connection scope")));
    }
    let mut objects = Vec::with_capacity(refs.len());
    for r in &refs {
        objects.push(c.describe_object(&r.name).await?);
    }
    Ok(Inventory::normalized(objects))
}

fn kind_str(k: ObjectKind) -> &'static str {
    match k {
        ObjectKind::Standard => "standard",
        ObjectKind::Custom => "custom",
        ObjectKind::System => "system",
    }
}

/// The catalog payload (`connector.schema_discovered`, `axiom.catalog.schema_discovered.v1`):
/// names, types and nullability only, never records or credentials. `complete = true`: the
/// inventory is the source's full schema, so the catalog marks vanished assets `removed`.
pub fn catalog_payload(source_name: &str, snapshot_id: &str, inv: &Inventory) -> SchemaDiscoveredV1 {
    SchemaDiscoveredV1 {
        source_name: source_name.to_string(),
        snapshot_id: snapshot_id.to_string(),
        complete: true,
        objects: inv
            .objects
            .iter()
            .map(|o| DiscoveredObject {
                name: o.name.clone(),
                label: o.label.clone(),
                kind: Some(kind_str(o.kind).to_string()),
                primary_key: o.primary_key.clone(),
                fingerprint: Some(o.fingerprint()),
                fields: o
                    .fields
                    .iter()
                    .map(|f| DiscoveredField {
                        name: f.name.clone(),
                        label: f.label.clone(),
                        data_type: f.data_type.clone(),
                        nullable: f.nullable,
                        custom: f.custom,
                        references: f.references.clone(),
                        classification_hints: vec![],
                    })
                    .collect(),
            })
            .collect(),
    }
}

/// How one object changed between two inventories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    ObjectAdded,
    ObjectRemoved,
    ObjectChanged,
}

impl ChangeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ChangeKind::ObjectAdded => "object_added",
            ChangeKind::ObjectRemoved => "object_removed",
            ChangeKind::ObjectChanged => "object_changed",
        }
    }
}

/// One drift finding (a FACT: two metadata snapshots compared).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectDrift {
    pub object: String,
    pub change: ChangeKind,
    /// Field-level drift for `object_changed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fields: Option<SchemaDrift>,
    /// Removing an object, or removing a field / changing a type or key, breaks mappings.
    pub breaking: bool,
}

/// Drift from `prev` to `next`, sorted by object name (empty when nothing changed).
pub fn drift(prev: &Inventory, next: &Inventory) -> Vec<ObjectDrift> {
    let p: BTreeMap<&str, &ObjectSchema> = prev.objects.iter().map(|o| (o.name.as_str(), o)).collect();
    let n: BTreeMap<&str, &ObjectSchema> = next.objects.iter().map(|o| (o.name.as_str(), o)).collect();
    let mut out = Vec::new();
    for (name, o) in &n {
        match p.get(name) {
            None => out.push(ObjectDrift { object: (*name).to_string(), change: ChangeKind::ObjectAdded, fields: None, breaking: false }),
            Some(old) => {
                let d = detect_drift(old, o);
                if !d.is_empty() {
                    let breaking = d.is_breaking();
                    out.push(ObjectDrift { object: (*name).to_string(), change: ChangeKind::ObjectChanged, fields: Some(d), breaking });
                }
            }
        }
    }
    for name in p.keys().filter(|k| !n.contains_key(*k)) {
        out.push(ObjectDrift { object: (*name).to_string(), change: ChangeKind::ObjectRemoved, fields: None, breaking: true });
    }
    out.sort_by(|a, b| a.object.cmp(&b.object));
    out
}

/// A one-line, value-free summary of a drift finding for feed items.
pub fn summary(source: &str, d: &ObjectDrift) -> String {
    match (d.change, &d.fields) {
        (ChangeKind::ObjectAdded, _) => format!("{source}: new object {}", d.object),
        (ChangeKind::ObjectRemoved, _) => format!("{source}: object {} was removed", d.object),
        (ChangeKind::ObjectChanged, Some(f)) => format!(
            "{source}: {} changed (+{} fields, -{} fields, {} type changes{})",
            d.object,
            f.added.len(),
            f.removed.len(),
            f.type_changed.len(),
            if f.primary_key_changed { ", primary key changed" } else { "" }
        ),
        (ChangeKind::ObjectChanged, None) => format!("{source}: {} changed", d.object),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axiom_connector_sdk::schema::FieldSchema;

    fn f(name: &str, t: &str) -> FieldSchema {
        FieldSchema { name: name.into(), label: None, data_type: t.into(), nullable: true, custom: false, references: vec![] }
    }

    fn o(name: &str, fields: Vec<FieldSchema>) -> ObjectSchema {
        ObjectSchema {
            name: name.into(),
            label: None,
            kind: ObjectKind::Standard,
            primary_key: vec!["id".into()],
            cursor_field: None,
            fields,
            relationships: vec![],
            vendor_metadata: serde_json::Value::Null,
        }
    }

    #[test]
    fn drift_between_inventories() {
        let a = Inventory::normalized(vec![o("contract", vec![f("id", "id"), f("total", "decimal")]), o("legacy", vec![f("id", "id")])]);
        let b = Inventory::normalized(vec![
            o("contract", vec![f("total", "string"), f("id", "id"), f("region", "string")]),
            o("invoice", vec![f("id", "id")]),
        ]);
        let d = drift(&a, &b);
        let kinds: Vec<(&str, ChangeKind, bool)> = d.iter().map(|x| (x.object.as_str(), x.change, x.breaking)).collect();
        assert_eq!(
            kinds,
            vec![
                ("contract", ChangeKind::ObjectChanged, true),
                ("invoice", ChangeKind::ObjectAdded, false),
                ("legacy", ChangeKind::ObjectRemoved, true)
            ]
        );
        assert!(drift(&b, &b).is_empty());
        assert_ne!(a.fingerprint(), b.fingerprint());
        let p = catalog_payload("crm", "snap-1", &b);
        assert!(p.complete && p.objects.len() == 2 && p.objects[0].name == "contract");
    }
}
