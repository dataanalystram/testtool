//! Metadata discovery: the consumer contract for connector schema-discovery events.
//!
//! Connectors (workstream D) discover objects, fields and references in the vendor's own terms
//! and publish them as an [`axiom_contracts::EventEnvelope`] with `event_type` =
//! [`EVENT_TYPE`] and a [`SchemaDiscoveredV1`] payload (schema id [`PAYLOAD_SCHEMA`]). The
//! catalog consumes it idempotently (`event_id` de-duplicates at-least-once delivery):
//!
//! * every object becomes a `table` asset `<source>/<object>` and every field a `column` asset
//!   `<source>/<object>/<field>`, upserted by qualified name (a real change creates a new asset
//!   version; an identical re-delivery changes nothing);
//! * field `classification_hints` that name a known label are attached with source
//!   `discovered` (and propagate through lineage like any label);
//! * with `complete = true`, assets of that source missing from the snapshot are marked
//!   `removed` (soft; history and lineage stay auditable);
//! * the envelope's tenant must equal the tenant of the consuming transaction, and payloads carry
//!   metadata only (names, types, nullability) - never records or credentials.

use std::collections::BTreeSet;

use axiom_contracts::EventEnvelope;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::classification::validate_label;
use crate::model::AssetType;
use crate::{CatalogError, invalid, is_ident};

pub const EVENT_TYPE: &str = "connector.schema_discovered";
pub const PAYLOAD_SCHEMA: &str = "axiom.catalog.schema_discovered.v1";
pub const MAX_OBJECTS: usize = 2_000;
pub const MAX_FIELDS_PER_OBJECT: usize = 1_000;
pub const MAX_FIELDS_TOTAL: usize = 50_000;

/// Payload v1. Unknown fields are ignored (forward compatible within v1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaDiscoveredV1 {
    /// Name of the registered catalog source the connector discovers.
    pub source_name: String,
    /// Connector-side snapshot id (for tracing; de-duplication uses the envelope's event_id).
    pub snapshot_id: String,
    /// When true, the snapshot is the source's full schema: anything absent is removed.
    #[serde(default)]
    pub complete: bool,
    pub objects: Vec<DiscoveredObject>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredObject {
    pub name: String,
    #[serde(default)]
    pub label: Option<String>,
    /// `standard`, `custom` or `system`.
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub primary_key: Vec<String>,
    #[serde(default)]
    pub fingerprint: Option<String>,
    pub fields: Vec<DiscoveredField>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredField {
    pub name: String,
    #[serde(default)]
    pub label: Option<String>,
    pub data_type: String,
    #[serde(default = "yes")]
    pub nullable: bool,
    #[serde(default)]
    pub custom: bool,
    #[serde(default)]
    pub references: Vec<String>,
    /// Label names suggested by the connector (e.g. `pii` for an email field).
    #[serde(default)]
    pub classification_hints: Vec<String>,
}

fn yes() -> bool {
    true
}

/// One asset the ingest will upsert, parent before child.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PlannedAsset {
    pub qualified_name: String,
    pub parent_qualified_name: Option<String>,
    pub asset_type: AssetType,
    pub name: String,
    pub attributes: Value,
    pub label_hints: Vec<String>,
}

fn vendor_name(s: &str, what: &str) -> Result<(), CatalogError> {
    if s.is_empty() || s.len() > 255 || s.contains('/') || s.trim() != s || s.chars().any(char::is_control) {
        return Err(invalid(format!("{what} name must be 1..=255 bytes, trimmed, without '/' or control characters")));
    }
    Ok(())
}

fn short(s: &Option<String>, what: &str) -> Result<(), CatalogError> {
    if let Some(v) = s
        && (v.len() > 255 || v.chars().any(char::is_control))
    {
        return Err(invalid(format!("{what} must be at most 255 bytes without control characters")));
    }
    Ok(())
}

/// Check an envelope against the consuming tenant and decode its payload.
pub fn decode(env: &EventEnvelope, consuming_tenant: Uuid) -> Result<SchemaDiscoveredV1, CatalogError> {
    if env.event_type != EVENT_TYPE {
        return Err(invalid(format!("event_type must be {EVENT_TYPE}")));
    }
    if env.tenant_id.as_uuid() != consuming_tenant {
        return Err(CatalogError::Forbidden("event belongs to another tenant".into()));
    }
    serde_json::from_value(env.payload.clone()).map_err(|e| invalid(format!("payload is not a valid {PAYLOAD_SCHEMA}: {e}")))
}

/// Validate a payload and plan the upserts (deterministic order: objects then their fields,
/// sorted by name; duplicates refused).
pub fn plan(p: &SchemaDiscoveredV1) -> Result<Vec<PlannedAsset>, CatalogError> {
    if !is_ident(&p.source_name, 63) {
        return Err(invalid("source_name must match ^[a-z][a-z0-9_]{0,62}$"));
    }
    if p.snapshot_id.is_empty() || p.snapshot_id.len() > 128 || p.snapshot_id.chars().any(char::is_control) {
        return Err(invalid("snapshot_id must be 1..=128 bytes"));
    }
    if p.objects.len() > MAX_OBJECTS {
        return Err(CatalogError::TooLarge(format!("at most {MAX_OBJECTS} objects per event")));
    }
    let total: usize = p.objects.iter().map(|o| o.fields.len()).sum();
    if total > MAX_FIELDS_TOTAL {
        return Err(CatalogError::TooLarge(format!("at most {MAX_FIELDS_TOTAL} fields per event")));
    }
    let mut objects: Vec<&DiscoveredObject> = p.objects.iter().collect();
    objects.sort_by(|a, b| a.name.cmp(&b.name));
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(objects.len() + total);
    for o in objects {
        vendor_name(&o.name, "object")?;
        short(&o.label, "object label")?;
        short(&o.kind, "object kind")?;
        short(&o.fingerprint, "fingerprint")?;
        if o.fields.len() > MAX_FIELDS_PER_OBJECT {
            return Err(CatalogError::TooLarge(format!("object {} has more than {MAX_FIELDS_PER_OBJECT} fields", o.name)));
        }
        if !seen.insert(o.name.clone()) {
            return Err(invalid(format!("object {} is listed twice", o.name)));
        }
        o.primary_key.iter().try_for_each(|k| vendor_name(k, "primary key"))?;
        let oq = format!("{}/{}", p.source_name, o.name);
        out.push(PlannedAsset {
            qualified_name: oq.clone(),
            parent_qualified_name: None,
            asset_type: AssetType::Table,
            name: o.label.clone().filter(|l| !l.trim().is_empty()).unwrap_or_else(|| o.name.clone()),
            attributes: json!({
                "source_object": o.name,
                "object_kind": o.kind,
                "primary_key": o.primary_key,
                "schema_fingerprint": o.fingerprint,
                "discovered": true,
            }),
            label_hints: Vec::new(),
        });
        let mut fields: Vec<&DiscoveredField> = o.fields.iter().collect();
        fields.sort_by(|a, b| a.name.cmp(&b.name));
        let mut fseen = BTreeSet::new();
        for f in fields {
            vendor_name(&f.name, "field")?;
            short(&f.label, "field label")?;
            if f.data_type.is_empty() || f.data_type.len() > 128 || f.data_type.chars().any(char::is_control) {
                return Err(invalid("data_type must be 1..=128 bytes"));
            }
            if !fseen.insert(f.name.clone()) {
                return Err(invalid(format!("field {}.{} is listed twice", o.name, f.name)));
            }
            f.references.iter().try_for_each(|r| vendor_name(r, "reference"))?;
            f.classification_hints.iter().try_for_each(|h| validate_label(h))?;
            out.push(PlannedAsset {
                qualified_name: format!("{oq}/{}", f.name),
                parent_qualified_name: Some(oq.clone()),
                asset_type: AssetType::Column,
                name: f.name.clone(),
                attributes: json!({
                    "data_type": f.data_type,
                    "nullable": f.nullable,
                    "custom": f.custom,
                    "references": f.references,
                    "label": f.label,
                    "discovered": true,
                }),
                label_hints: f.classification_hints.clone(),
            });
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axiom_contracts::TenantId;
    use chrono::Utc;

    fn payload() -> Value {
        json!({
            "source_name": "crm_primary",
            "snapshot_id": "snap-1",
            "complete": true,
            "objects": [
                {"name": "contact", "kind": "standard", "primary_key": ["id"], "fields": [
                    {"name": "id", "data_type": "string", "nullable": false},
                    {"name": "email", "data_type": "string", "classification_hints": ["pii"]}
                ]},
                {"name": "account", "fields": [{"name": "id", "data_type": "string"}]}
            ],
            "future_field": "ignored"
        })
    }

    fn env(tenant: Uuid, event_type: &str, payload: Value) -> EventEnvelope {
        EventEnvelope {
            event_id: Uuid::from_u128(9),
            tenant_id: TenantId::from_uuid(tenant),
            event_type: event_type.into(),
            aggregate_type: "connector".into(),
            aggregate_id: Uuid::from_u128(5),
            idempotency_key: "k".into(),
            correlation_id: None,
            occurred_at: Utc::now(),
            attempt: 1,
            payload,
            payload_schema: None,
        }
    }

    #[test]
    fn plans_objects_then_fields_deterministically() {
        let t = Uuid::from_u128(1);
        let p = decode(&env(t, EVENT_TYPE, payload()), t).unwrap();
        let plan = plan(&p).unwrap();
        let names: Vec<&str> = plan.iter().map(|a| a.qualified_name.as_str()).collect();
        assert_eq!(
            names,
            ["crm_primary/account", "crm_primary/account/id", "crm_primary/contact", "crm_primary/contact/email", "crm_primary/contact/id"]
        );
        assert_eq!(plan[3].label_hints, ["pii"]);
        assert_eq!(plan[3].parent_qualified_name.as_deref(), Some("crm_primary/contact"));
        assert_eq!(plan[0].asset_type, AssetType::Table);
    }

    #[test]
    fn foreign_tenant_and_wrong_type_are_refused() {
        let t = Uuid::from_u128(1);
        assert!(matches!(decode(&env(Uuid::from_u128(2), EVENT_TYPE, payload()), t), Err(CatalogError::Forbidden(_))));
        assert!(decode(&env(t, "connector.sync_completed", payload()), t).is_err());
    }

    #[test]
    fn bad_names_and_duplicates_are_refused() {
        let t = Uuid::from_u128(1);
        let mut v = payload();
        v["objects"][0]["fields"][0]["name"] = json!("a/b");
        assert!(plan(&decode(&env(t, EVENT_TYPE, v), t).unwrap()).is_err());
        let mut v = payload();
        v["objects"][1]["name"] = json!("contact");
        assert!(plan(&decode(&env(t, EVENT_TYPE, v), t).unwrap()).is_err());
        let mut v = payload();
        v["objects"][0]["fields"][1]["classification_hints"] = json!(["Not A Label"]);
        assert!(plan(&decode(&env(t, EVENT_TYPE, v), t).unwrap()).is_err());
    }
}
