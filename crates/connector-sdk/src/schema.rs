//! Discovered vendor schema: objects, properties and relationships, kept in the vendor's own
//! terms (API names, data types, custom suffixes such as Salesforce `__c` or Gainsight `__gc`).
//! Canonical mapping happens later (M3/M4); nothing is renamed or dropped here.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObjectKind {
    Standard,
    Custom,
    System,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldSchema {
    /// Vendor API name, verbatim.
    pub name: String,
    pub label: Option<String>,
    /// Vendor data type, verbatim (e.g. `reference`, `GSID`, `enumeration`, `timestamptz`).
    pub data_type: String,
    pub nullable: bool,
    pub custom: bool,
    /// Target object(s) for reference/lookup fields.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub references: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Cardinality {
    ManyToOne,
    OneToMany,
    ManyToMany,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Relationship {
    pub name: Option<String>,
    pub from_object: String,
    pub from_field: Option<String>,
    pub to_object: String,
    pub cardinality: Cardinality,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectSchema {
    pub name: String,
    pub label: Option<String>,
    pub kind: ObjectKind,
    pub primary_key: Vec<String>,
    /// Field used as incremental watermark, if the vendor offers one.
    pub cursor_field: Option<String>,
    pub fields: Vec<FieldSchema>,
    pub relationships: Vec<Relationship>,
    /// Anything else the vendor's describe returned that we do not model, kept verbatim.
    #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
    pub vendor_metadata: serde_json::Value,
}

impl ObjectSchema {
    pub fn field(&self, name: &str) -> Option<&FieldSchema> {
        self.fields.iter().find(|f| f.name == name)
    }

    /// Stable fingerprint over object name, keys and (name, type, nullability) of every field,
    /// independent of the order the vendor listed them in.
    pub fn fingerprint(&self) -> String {
        let mut fields: Vec<(&str, &str, bool)> = self.fields.iter().map(|f| (f.name.as_str(), f.data_type.as_str(), f.nullable)).collect();
        fields.sort_unstable();
        let mut h = Sha256::new();
        h.update(self.name.as_bytes());
        h.update([0u8]);
        for k in &self.primary_key {
            h.update(k.as_bytes());
            h.update([1u8]);
        }
        for (n, t, null) in fields {
            h.update(n.as_bytes());
            h.update([0u8]);
            h.update(t.as_bytes());
            h.update([u8::from(null)]);
        }
        hex::encode(h.finalize())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TypeChange {
    pub field: String,
    pub from: String,
    pub to: String,
}

/// Difference between a stored schema and a freshly discovered one.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaDrift {
    pub object: String,
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub type_changed: Vec<TypeChange>,
    pub nullability_changed: Vec<String>,
    pub primary_key_changed: bool,
}

impl SchemaDrift {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty()
            && self.removed.is_empty()
            && self.type_changed.is_empty()
            && self.nullability_changed.is_empty()
            && !self.primary_key_changed
    }

    /// Removed fields, changed types or keys break downstream mappings; additions do not.
    pub fn is_breaking(&self) -> bool {
        !self.removed.is_empty() || !self.type_changed.is_empty() || self.primary_key_changed
    }
}

pub fn detect_drift(old: &ObjectSchema, new: &ObjectSchema) -> SchemaDrift {
    let o: BTreeMap<&str, &FieldSchema> = old.fields.iter().map(|f| (f.name.as_str(), f)).collect();
    let n: BTreeMap<&str, &FieldSchema> = new.fields.iter().map(|f| (f.name.as_str(), f)).collect();
    let mut d = SchemaDrift { object: new.name.clone(), primary_key_changed: old.primary_key != new.primary_key, ..Default::default() };
    for (name, nf) in &n {
        match o.get(name) {
            None => d.added.push((*name).to_owned()),
            Some(of) => {
                if of.data_type != nf.data_type {
                    d.type_changed.push(TypeChange { field: (*name).to_owned(), from: of.data_type.clone(), to: nf.data_type.clone() });
                }
                if of.nullable != nf.nullable {
                    d.nullability_changed.push((*name).to_owned());
                }
            }
        }
    }
    d.removed = o.keys().filter(|k| !n.contains_key(*k)).map(|k| (*k).to_owned()).collect();
    d
}

/// How a run reacts to drift.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriftPolicy {
    /// Record the drift event and keep ingesting (additive changes are always accepted).
    Record,
    /// Record and stop the run on breaking drift until a human accepts the new schema.
    HaltOnBreaking,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(name: &str, t: &str) -> FieldSchema {
        FieldSchema {
            name: name.into(),
            label: None,
            data_type: t.into(),
            nullable: true,
            custom: name.ends_with("__c"),
            references: vec![],
        }
    }

    fn obj(fields: Vec<FieldSchema>) -> ObjectSchema {
        ObjectSchema {
            name: "Account".into(),
            label: None,
            kind: ObjectKind::Standard,
            primary_key: vec!["Id".into()],
            cursor_field: Some("SystemModstamp".into()),
            fields,
            relationships: vec![],
            vendor_metadata: serde_json::Value::Null,
        }
    }

    #[test]
    fn fingerprint_ignores_field_order() {
        let a = obj(vec![f("Id", "id"), f("Name", "string"), f("Tier__c", "picklist")]);
        let b = obj(vec![f("Tier__c", "picklist"), f("Id", "id"), f("Name", "string")]);
        assert_eq!(a.fingerprint(), b.fingerprint());
        let c = obj(vec![f("Id", "id"), f("Name", "textarea"), f("Tier__c", "picklist")]);
        assert_ne!(a.fingerprint(), c.fingerprint());
    }

    #[test]
    fn drift_classification() {
        let old = obj(vec![f("Id", "id"), f("Name", "string"), f("Legacy__c", "string")]);
        let added_only = obj(vec![f("Id", "id"), f("Name", "string"), f("Legacy__c", "string"), f("Health__c", "double")]);
        let d = detect_drift(&old, &added_only);
        assert_eq!(d.added, vec!["Health__c"]);
        assert!(!d.is_breaking() && !d.is_empty());

        let broken = obj(vec![f("Id", "id"), f("Name", "textarea")]);
        let d = detect_drift(&old, &broken);
        assert_eq!(d.removed, vec!["Legacy__c"]);
        assert_eq!(d.type_changed, vec![TypeChange { field: "Name".into(), from: "string".into(), to: "textarea".into() }]);
        assert!(d.is_breaking());
        assert!(detect_drift(&old, &old).is_empty());
    }
}
