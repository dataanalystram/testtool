//! Materialisation: one connector record + one APPROVED mapping -> one ontology object draft with
//! field-level [`SourceProvenance`] on every property it carries, or a tombstone.
//!
//! The draft is what the store upserts into the ontology (`axiom.entities`, keyed by the
//! source-system identity so repeated runs are idempotent) together with one provenance row per
//! property. A value that fails its transform is left out (the property is absent rather than
//! wrong) and reported for the validity metric.

use axiom_connector_sdk::connector::Record;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use uuid::Uuid;

use crate::contract_shim::SourceProvenance;
use crate::ident::source_name_ok;
use crate::mapping::{MappingSpec, apply, field_value, record_key};
use crate::{sha256_bytes, sha256_json};

/// The run a record is materialised in.
#[derive(Debug, Clone)]
pub struct SyncContext {
    pub run_id: Uuid,
    pub fetched_at: DateTime<Utc>,
    pub mapping_key: String,
    pub mapping_version: i32,
}

/// An ontology object ready to upsert.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ObjectDraft {
    pub record_id: String,
    /// The mapping key value (JSON array text of the key parts).
    pub key: String,
    pub properties: Map<String, Value>,
    /// One entry per property in `properties` (and only those).
    pub provenance: Vec<SourceProvenance>,
    /// SHA-256 of the properties (unchanged content => idempotent no-op).
    pub content_sha256: String,
    /// Fields whose value failed its transform: (source field, reason).
    pub invalid: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Materialised {
    Upsert(ObjectDraft),
    /// The vendor reported the record deleted: retire the object (soft delete, lineage kept).
    Tombstone {
        record_id: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MaterialiseError {
    #[error("record belongs to another object")]
    WrongObject,
    #[error("record id missing or not acceptable")]
    BadRecordId,
    #[error("record key missing")]
    MissingKey,
}

/// Longest accepted vendor record id.
pub const MAX_RECORD_ID: usize = 255;

fn record_id_ok(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_RECORD_ID && !id.chars().any(char::is_control)
}

/// Materialise one record.
pub fn materialise(spec: &MappingSpec, rec: &Record, cx: &SyncContext) -> Result<Materialised, MaterialiseError> {
    if rec.object != spec.source_object {
        return Err(MaterialiseError::WrongObject);
    }
    if !record_id_ok(&rec.id) {
        return Err(MaterialiseError::BadRecordId);
    }
    if rec.deleted {
        return Ok(Materialised::Tombstone { record_id: rec.id.clone() });
    }
    let key = record_key(spec, &rec.fields).ok_or(MaterialiseError::MissingKey)?;
    let mut properties = Map::new();
    let mut provenance = Vec::new();
    let mut invalid = Vec::new();
    for m in &spec.fields {
        debug_assert!(source_name_ok(&m.source));
        let raw = field_value(&rec.fields, &m.source).unwrap_or(&Value::Null);
        match apply(m.transform, raw) {
            Ok(Value::Null) => {}
            Ok(v) => {
                provenance.push(SourceProvenance {
                    connector: spec.connector.clone(),
                    connection: spec.connection.clone(),
                    object: spec.source_object.clone(),
                    record_id: rec.id.clone(),
                    field: m.source.clone(),
                    property: m.target.clone(),
                    transform: m.transform.as_str().to_string(),
                    fetched_at: cx.fetched_at,
                    sync_run_id: cx.run_id,
                    mapping_key: cx.mapping_key.clone(),
                    mapping_version: cx.mapping_version,
                    value_sha256: sha256_json(&v),
                });
                properties.insert(m.target.clone(), v);
            }
            Err(reason) => invalid.push((m.source.clone(), reason)),
        }
    }
    let content_sha256 = sha256_bytes(&serde_json::to_vec(&properties).unwrap_or_default());
    Ok(Materialised::Upsert(ObjectDraft { record_id: rec.id.clone(), key, properties, provenance, content_sha256, invalid }))
}

/// Every property carries exactly one provenance entry naming this record (the completeness
/// invariant the store and its tests check).
pub fn provenance_complete(d: &ObjectDraft) -> bool {
    d.properties.len() == d.provenance.len()
        && d.properties.keys().all(|k| d.provenance.iter().filter(|p| &p.property == k && p.record_id == d.record_id).count() == 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mapping::tests::sf_spec;
    use serde_json::json;

    fn cx() -> SyncContext {
        SyncContext { run_id: Uuid::now_v7(), fetched_at: Utc::now(), mapping_key: "sf_account".into(), mapping_version: 1 }
    }

    fn rec(fields: Value, deleted: bool) -> Record {
        Record { object: "Account".into(), id: "001SYNTHETIC0001AAA".into(), fields, modified_at: None, watermark: None, deleted }
    }

    #[test]
    fn provenance_on_every_property() {
        let r = rec(
            json!({"Id": "001SYNTHETIC0001AAA", "Name": " Example Alpha Ltd ", "Industry": null, "AnnualRevenue": 250000,
                   "Synthetic_Tier__c": "Gold", "SystemModstamp": "2026-11-01T10:00:00.000+0000"}),
            false,
        );
        let Materialised::Upsert(d) = materialise(&sf_spec(), &r, &cx()).unwrap() else { panic!("upsert expected") };
        assert_eq!(d.properties.get("name"), Some(&json!("Example Alpha Ltd")));
        assert!(!d.properties.contains_key("industry"), "null stays absent");
        assert_eq!(d.properties.len(), 4);
        assert!(provenance_complete(&d));
        let p = d.provenance.iter().find(|p| p.property == "tier").unwrap();
        assert_eq!((p.field.as_str(), p.transform.as_str(), p.object.as_str()), ("Synthetic_Tier__c", "lower", "Account"));
        assert_eq!(d.key, "[\"001SYNTHETIC0001AAA\"]");
        let again = materialise(&sf_spec(), &r, &cx()).unwrap();
        let Materialised::Upsert(d2) = again else { panic!() };
        assert_eq!(d.content_sha256, d2.content_sha256, "same content, same hash (idempotent)");
    }

    #[test]
    fn invalid_values_are_left_out_and_reported() {
        let r = rec(json!({"Id": "001SYNTHETIC0001AAA", "Name": "X", "AnnualRevenue": "lots", "SystemModstamp": "yesterday"}), false);
        let Materialised::Upsert(d) = materialise(&sf_spec(), &r, &cx()).unwrap() else { panic!() };
        assert_eq!(d.invalid.len(), 2);
        assert!(!d.properties.contains_key("annual_revenue") && !d.properties.contains_key("last_modified"));
        assert!(provenance_complete(&d));
    }

    #[test]
    fn tombstones_and_refusals() {
        assert_eq!(
            materialise(&sf_spec(), &rec(json!({}), true), &cx()).unwrap(),
            Materialised::Tombstone { record_id: "001SYNTHETIC0001AAA".into() }
        );
        assert_eq!(materialise(&sf_spec(), &rec(json!({"Name": "no id field"}), false), &cx()), Err(MaterialiseError::MissingKey));
        let mut other = rec(json!({"Id": "1"}), false);
        other.object = "Contact".into();
        assert_eq!(materialise(&sf_spec(), &other, &cx()), Err(MaterialiseError::WrongObject));
        let mut bad = rec(json!({"Id": "1"}), false);
        bad.id = "a\nb".into();
        assert_eq!(materialise(&sf_spec(), &bad, &cx()), Err(MaterialiseError::BadRecordId));
    }
}
