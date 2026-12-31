//! Sources, assets (business data and AI infrastructure), certification, ownership and the
//! canonical snapshot used for asset versioning.

use std::collections::{BTreeMap, BTreeSet};

use axiom_authorization::Classification;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{CatalogError, invalid, is_ident, is_text};

/// Maximum serialized size of an asset's typed attributes.
pub const MAX_ATTRIBUTES_BYTES: usize = 16 * 1024;
/// Maximum nesting depth of an asset's typed attributes.
pub const MAX_ATTRIBUTES_DEPTH: usize = 6;
pub const MAX_NAME: usize = 256;
pub const MAX_QUALIFIED_NAME: usize = 512;
pub const MAX_DESCRIPTION: usize = 8_000;

/// Attribute keys that look like credentials. Catalog metadata never stores secrets.
const SECRET_KEY_MARKERS: [&str; 8] = ["password", "passwd", "secret", "token", "api_key", "apikey", "private_key", "credential"];

/// Everything the catalog can describe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetType {
    Database,
    Schema,
    Table,
    View,
    Column,
    File,
    Api,
    Dashboard,
    Model,
    Agent,
    Prompt,
    Tool,
    Workflow,
    EvaluationDataset,
    /// A transformation job; carried by lineage edges.
    Process,
}

impl AssetType {
    pub const ALL: [AssetType; 15] = [
        AssetType::Database,
        AssetType::Schema,
        AssetType::Table,
        AssetType::View,
        AssetType::Column,
        AssetType::File,
        AssetType::Api,
        AssetType::Dashboard,
        AssetType::Model,
        AssetType::Agent,
        AssetType::Prompt,
        AssetType::Tool,
        AssetType::Workflow,
        AssetType::EvaluationDataset,
        AssetType::Process,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            AssetType::Database => "database",
            AssetType::Schema => "schema",
            AssetType::Table => "table",
            AssetType::View => "view",
            AssetType::Column => "column",
            AssetType::File => "file",
            AssetType::Api => "api",
            AssetType::Dashboard => "dashboard",
            AssetType::Model => "model",
            AssetType::Agent => "agent",
            AssetType::Prompt => "prompt",
            AssetType::Tool => "tool",
            AssetType::Workflow => "workflow",
            AssetType::EvaluationDataset => "evaluation_dataset",
            AssetType::Process => "process",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|t| t.as_str() == s)
    }

    /// AI infrastructure (the AI asset catalog).
    pub fn is_ai(self) -> bool {
        matches!(
            self,
            AssetType::Model | AssetType::Agent | AssetType::Prompt | AssetType::Tool | AssetType::Workflow | AssetType::EvaluationDataset
        )
    }

    /// Parent types an asset of this type may hang under. Empty = top level only.
    pub fn allowed_parents(self) -> &'static [AssetType] {
        match self {
            AssetType::Schema => &[AssetType::Database],
            AssetType::Table | AssetType::View => &[AssetType::Schema, AssetType::Database],
            AssetType::Column => &[AssetType::Table, AssetType::View, AssetType::File, AssetType::Api, AssetType::EvaluationDataset],
            AssetType::Prompt | AssetType::Tool => &[AssetType::Agent, AssetType::Workflow],
            _ => &[],
        }
    }

    /// Whether a parent is mandatory.
    pub fn requires_parent(self) -> bool {
        matches!(self, AssetType::Column)
    }
}

/// Certification status (certified assets rank first in search and show in lineage).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Certification {
    #[default]
    Draft,
    Certified,
    Deprecated,
}

impl Certification {
    pub fn as_str(self) -> &'static str {
        match self {
            Certification::Draft => "draft",
            Certification::Certified => "certified",
            Certification::Deprecated => "deprecated",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        [Certification::Draft, Certification::Certified, Certification::Deprecated].into_iter().find(|c| c.as_str() == s)
    }
}

/// Lifecycle of an asset. Removal is soft: history and lineage stay auditable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetStatus {
    #[default]
    Active,
    Deprecated,
    Removed,
}

impl AssetStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            AssetStatus::Active => "active",
            AssetStatus::Deprecated => "deprecated",
            AssetStatus::Removed => "removed",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        [AssetStatus::Active, AssetStatus::Deprecated, AssetStatus::Removed].into_iter().find(|c| c.as_str() == s)
    }
}

/// Ownership roles. The technical owner is the hands-on operator; the business owner is
/// accountable; stewards curate metadata and approve access requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnerRole {
    TechnicalOwner,
    BusinessOwner,
    Steward,
}

impl OwnerRole {
    pub fn as_str(self) -> &'static str {
        match self {
            OwnerRole::TechnicalOwner => "technical_owner",
            OwnerRole::BusinessOwner => "business_owner",
            OwnerRole::Steward => "steward",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        [OwnerRole::TechnicalOwner, OwnerRole::BusinessOwner, OwnerRole::Steward].into_iter().find(|c| c.as_str() == s)
    }
}

/// Lowercase wire name of a sensitivity level.
pub fn class_str(c: Classification) -> &'static str {
    match c {
        Classification::Public => "public",
        Classification::Internal => "internal",
        Classification::Confidential => "confidential",
        Classification::Restricted => "restricted",
    }
}

/// A registered data source (system of record, warehouse, file store, AI platform).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewSource {
    /// Unique per tenant, e.g. `crm_primary`.
    pub name: String,
    /// Source system family, e.g. `postgres`, `crm`, `object_store`, `model_registry`.
    pub source_system: String,
    #[serde(default)]
    pub description: Option<String>,
    /// Connector instance id (workstream D) that discovers this source, when any.
    #[serde(default)]
    pub connector_id: Option<String>,
    #[serde(default = "default_class")]
    pub classification: Classification,
}

fn default_class() -> Classification {
    Classification::Internal
}

impl NewSource {
    pub fn validate(&self) -> Result<(), CatalogError> {
        if !is_ident(&self.name, 63) {
            return Err(invalid("source name must match ^[a-z][a-z0-9_]{0,62}$"));
        }
        if !is_ident(&self.source_system, 40) {
            return Err(invalid("source_system must match ^[a-z][a-z0-9_]{0,39}$"));
        }
        if let Some(d) = &self.description
            && !is_text(d, MAX_DESCRIPTION)
        {
            return Err(invalid("description is empty, too long or has control characters"));
        }
        if let Some(c) = &self.connector_id
            && !(1..=128).contains(&c.len())
        {
            return Err(invalid("connector_id must be 1..=128 bytes"));
        }
        Ok(())
    }
}

/// Input for creating an asset.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewAsset {
    pub asset_type: AssetType,
    /// Unique per tenant, e.g. `warehouse.sales.orders.amount`.
    pub qualified_name: String,
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub parent_id: Option<Uuid>,
    #[serde(default)]
    pub source_id: Option<Uuid>,
    #[serde(default = "empty_object")]
    pub attributes: Value,
    #[serde(default = "default_class")]
    pub classification: Classification,
    #[serde(default)]
    pub domain: Option<String>,
    /// Markings (e.g. `finance`): only principals holding every marking may see the asset or
    /// anything derived from it.
    #[serde(default)]
    pub markings: BTreeSet<String>,
}

fn empty_object() -> Value {
    Value::Object(serde_json::Map::new())
}

impl NewAsset {
    pub fn validate(&self) -> Result<(), CatalogError> {
        validate_qualified_name(&self.qualified_name)?;
        if !is_text(&self.name, MAX_NAME) || self.name.contains('\n') {
            return Err(invalid("name must be 1..=256 bytes of single-line text"));
        }
        if let Some(d) = &self.description {
            validate_description(d)?;
        }
        if let Some(d) = &self.domain {
            validate_domain(d)?;
        }
        if self.asset_type.requires_parent() && self.parent_id.is_none() {
            return Err(invalid(format!("a {} needs a parent", self.asset_type.as_str())));
        }
        if self.parent_id.is_some() && self.asset_type.allowed_parents().is_empty() {
            return Err(invalid(format!("a {} cannot have a parent", self.asset_type.as_str())));
        }
        validate_markings(&self.markings)?;
        validate_attributes(self.asset_type, &self.attributes)
    }
}

pub fn validate_markings(m: &BTreeSet<String>) -> Result<(), CatalogError> {
    if m.len() > 32 || !m.iter().all(|x| crate::security::valid_marking(x)) {
        return Err(invalid("markings: at most 32, each lowercase [a-z0-9_-] 1..=64"));
    }
    Ok(())
}

/// Changes to an existing asset (each one creates a new version).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssetPatch {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub attributes: Option<Value>,
    #[serde(default)]
    pub classification: Option<Classification>,
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub status: Option<AssetStatus>,
    #[serde(default)]
    pub markings: Option<BTreeSet<String>>,
}

impl AssetPatch {
    pub fn validate(&self, asset_type: AssetType) -> Result<(), CatalogError> {
        if let Some(n) = &self.name
            && (!is_text(n, MAX_NAME) || n.contains('\n'))
        {
            return Err(invalid("name must be 1..=256 bytes of single-line text"));
        }
        if let Some(d) = &self.description {
            validate_description(d)?;
        }
        if let Some(d) = &self.domain {
            validate_domain(d)?;
        }
        if let Some(a) = &self.attributes {
            validate_attributes(asset_type, a)?;
        }
        if let Some(m) = &self.markings {
            validate_markings(m)?;
        }
        Ok(())
    }

    pub fn is_empty(&self) -> bool {
        self == &AssetPatch::default()
    }
}

pub fn validate_qualified_name(q: &str) -> Result<(), CatalogError> {
    if q.is_empty() || q.len() > MAX_QUALIFIED_NAME || q.trim() != q || q.chars().any(char::is_control) {
        return Err(invalid("qualified_name must be 1..=512 bytes, no surrounding whitespace or control characters"));
    }
    Ok(())
}

fn validate_description(d: &str) -> Result<(), CatalogError> {
    if !is_text(d, MAX_DESCRIPTION) {
        return Err(invalid("description is empty, longer than 8000 bytes or has control characters"));
    }
    Ok(())
}

fn validate_domain(d: &str) -> Result<(), CatalogError> {
    if !is_ident(d, 63) {
        return Err(invalid("domain must match ^[a-z][a-z0-9_]{0,62}$"));
    }
    Ok(())
}

fn secret_like(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    SECRET_KEY_MARKERS.iter().any(|m| k.contains(m))
}

fn check_value(v: &Value, depth: usize) -> Result<(), CatalogError> {
    if depth > MAX_ATTRIBUTES_DEPTH {
        return Err(invalid("attributes are nested too deeply"));
    }
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                if k.is_empty() || k.len() > 128 || k.chars().any(char::is_control) {
                    return Err(invalid("attribute keys must be 1..=128 bytes without control characters"));
                }
                if secret_like(k) {
                    return Err(invalid(format!("attribute key {k:?} looks like a credential; catalog metadata never stores secrets")));
                }
                check_value(x, depth + 1)?;
            }
            Ok(())
        }
        Value::Array(a) => a.iter().try_for_each(|x| check_value(x, depth + 1)),
        _ => Ok(()),
    }
}

/// Typed attributes: an object, bounded in size and depth, without credential-like keys, and
/// with per-type shape checks for AI assets.
pub fn validate_attributes(t: AssetType, attrs: &Value) -> Result<(), CatalogError> {
    let Some(m) = attrs.as_object() else { return Err(invalid("attributes must be a JSON object")) };
    let size = serde_json::to_vec(attrs).map(|v| v.len()).unwrap_or(usize::MAX);
    if size > MAX_ATTRIBUTES_BYTES {
        return Err(CatalogError::TooLarge(format!("attributes are {size} bytes; the limit is {MAX_ATTRIBUTES_BYTES}")));
    }
    check_value(attrs, 0)?;
    let want_str = |k: &str| -> Result<(), CatalogError> {
        match m.get(k) {
            None | Some(Value::String(_)) => Ok(()),
            Some(_) => Err(invalid(format!("attribute {k} must be a string"))),
        }
    };
    let want_str_list = |k: &str| -> Result<(), CatalogError> {
        match m.get(k) {
            None => Ok(()),
            Some(Value::Array(a)) if a.iter().all(Value::is_string) => Ok(()),
            Some(_) => Err(invalid(format!("attribute {k} must be a list of strings"))),
        }
    };
    let want_count = |k: &str| -> Result<(), CatalogError> {
        match m.get(k) {
            None => Ok(()),
            Some(Value::Number(n)) if n.as_u64().is_some() => Ok(()),
            Some(_) => Err(invalid(format!("attribute {k} must be a non-negative integer"))),
        }
    };
    match t {
        AssetType::Model => {
            want_str("model_version")?;
            want_str("provider")?;
            want_str("task")?;
        }
        AssetType::Agent => {
            want_str_list("tools")?;
            want_str("execution_mode")?;
        }
        AssetType::Prompt => {
            want_str("template_sha256")?;
            want_str_list("variables")?;
        }
        AssetType::Tool => {
            want_str("capability")?;
        }
        AssetType::Workflow => {
            want_str_list("steps")?;
        }
        AssetType::EvaluationDataset => {
            want_count("row_count")?;
            want_str("metric")?;
        }
        AssetType::Column => {
            want_str("data_type")?;
        }
        _ => {}
    }
    Ok(())
}

/// The versioned part of an asset (what a version snapshot records).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AssetSnapshot {
    pub asset_type: AssetType,
    pub qualified_name: String,
    pub name: String,
    pub description: Option<String>,
    pub parent_id: Option<Uuid>,
    pub source_id: Option<Uuid>,
    pub attributes: Value,
    pub classification: Classification,
    pub domain: Option<String>,
    pub status: AssetStatus,
    #[serde(default)]
    pub markings: BTreeSet<String>,
}

impl AssetSnapshot {
    pub fn from_new(a: &NewAsset) -> Self {
        Self {
            asset_type: a.asset_type,
            qualified_name: a.qualified_name.clone(),
            name: a.name.clone(),
            description: a.description.clone(),
            parent_id: a.parent_id,
            source_id: a.source_id,
            attributes: a.attributes.clone(),
            classification: a.classification,
            domain: a.domain.clone(),
            status: AssetStatus::Active,
            markings: a.markings.clone(),
        }
    }

    /// Apply a patch; returns the new snapshot.
    pub fn patched(&self, p: &AssetPatch) -> Self {
        let mut s = self.clone();
        if let Some(v) = &p.name {
            s.name = v.clone();
        }
        if let Some(v) = &p.description {
            s.description = Some(v.clone());
        }
        if let Some(v) = &p.attributes {
            s.attributes = v.clone();
        }
        if let Some(v) = p.classification {
            s.classification = v;
        }
        if let Some(v) = &p.domain {
            s.domain = Some(v.clone());
        }
        if let Some(v) = p.status {
            s.status = v;
        }
        if let Some(v) = &p.markings {
            s.markings = v.clone();
        }
        s
    }

    /// Canonical JSON (sorted keys) and its SHA-256, used to detect real changes and to make
    /// every version tamper-evident.
    pub fn canonical(&self) -> (Value, String) {
        let v = serde_json::to_value(self).unwrap_or(Value::Null);
        let canon = canonicalize(&v);
        let bytes = serde_json::to_vec(&canon).unwrap_or_default();
        (canon, hex::encode(Sha256::digest(&bytes)))
    }
}

/// Recursively sort object keys (independent of serde_json's map feature flags).
pub fn canonicalize(v: &Value) -> Value {
    match v {
        Value::Object(m) => {
            let sorted: BTreeMap<String, Value> = m.iter().map(|(k, x)| (k.clone(), canonicalize(x))).collect();
            Value::Object(sorted.into_iter().collect())
        }
        Value::Array(a) => Value::Array(a.iter().map(canonicalize).collect()),
        x => x.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn asset(t: AssetType, attrs: Value) -> NewAsset {
        NewAsset {
            asset_type: t,
            qualified_name: "warehouse.sales.orders".into(),
            name: "orders".into(),
            description: None,
            parent_id: None,
            source_id: None,
            attributes: attrs,
            classification: Classification::Internal,
            domain: Some("sales".into()),
            markings: BTreeSet::new(),
        }
    }

    #[test]
    fn asset_types_round_trip_and_ai_split() {
        for t in AssetType::ALL {
            assert_eq!(AssetType::parse(t.as_str()), Some(t));
            let wire = serde_json::to_value(t).unwrap();
            assert_eq!(wire, json!(t.as_str()));
        }
        let ai: Vec<_> = AssetType::ALL.iter().filter(|t| t.is_ai()).collect();
        assert_eq!(ai.len(), 6);
        assert!(!AssetType::Table.is_ai());
    }

    #[test]
    fn columns_need_parents_and_tops_refuse_them() {
        assert!(asset(AssetType::Column, json!({})).validate().is_err());
        let mut a = asset(AssetType::Database, json!({}));
        a.parent_id = Some(Uuid::nil());
        assert!(a.validate().is_err());
        assert!(asset(AssetType::Table, json!({})).validate().is_ok());
    }

    #[test]
    fn secrets_are_rejected_anywhere_in_attributes() {
        let bad = asset(AssetType::Model, json!({"config": {"nested": [{"API_Key": "x"}]}}));
        assert!(matches!(bad.validate(), Err(CatalogError::Invalid(m)) if m.contains("credential")));
        assert!(asset(AssetType::Model, json!({"model_version": "1.2"})).validate().is_ok());
    }

    #[test]
    fn ai_attributes_are_typed() {
        assert!(asset(AssetType::Model, json!({"model_version": 3})).validate().is_err());
        assert!(asset(AssetType::Agent, json!({"tools": ["search", 1]})).validate().is_err());
        assert!(asset(AssetType::Agent, json!({"tools": ["search"]})).validate().is_ok());
        assert!(asset(AssetType::EvaluationDataset, json!({"row_count": -1})).validate().is_err());
        assert!(asset(AssetType::EvaluationDataset, json!({"row_count": 500})).validate().is_ok());
    }

    #[test]
    fn attributes_are_bounded() {
        let big = asset(AssetType::Table, json!({"blob": "x".repeat(MAX_ATTRIBUTES_BYTES)}));
        assert!(matches!(big.validate(), Err(CatalogError::TooLarge(_))));
        let mut deep = json!(1);
        for _ in 0..10 {
            deep = json!({ "d": deep });
        }
        assert!(asset(AssetType::Table, deep).validate().is_err());
        assert!(asset(AssetType::Table, json!([1])).validate().is_err());
    }

    #[test]
    fn snapshot_hash_is_canonical_and_change_sensitive() {
        let a = AssetSnapshot::from_new(&asset(AssetType::Table, json!({"b": 1, "a": 2})));
        let b = AssetSnapshot::from_new(&asset(AssetType::Table, json!({"a": 2, "b": 1})));
        assert_eq!(a.canonical().1, b.canonical().1);
        let c = a.patched(&AssetPatch { description: Some("Orders".into()), ..Default::default() });
        assert_ne!(a.canonical().1, c.canonical().1);
        assert!(AssetPatch::default().is_empty());
    }

    #[test]
    fn qualified_names() {
        assert!(validate_qualified_name("a.b.c").is_ok());
        assert!(validate_qualified_name(" a").is_err());
        assert!(validate_qualified_name(&"x".repeat(513)).is_err());
        assert!(validate_qualified_name("a\nb").is_err());
    }
}
