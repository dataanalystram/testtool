//! Ontology definition contracts (M1). Semantics and storage are owned by workstream C
//! (`crates/ontology`, `crates/ontology-store-pg`); this module fixes the shared shapes.
//!
//! An ontology is versioned per tenant. A `draft` version is editable; a `published` version is
//! immutable and is the only kind data may be validated against.

use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::authz::{Classification, Verb};
use crate::ids::{PrincipalId, TenantId};

/// True when `s` is a valid api name: `^[a-z][a-z0-9_]{0,62}$`.
pub fn is_valid_api_name(s: &str) -> bool {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) if c.is_ascii_lowercase() => {}
        _ => return false,
    }
    s.len() <= 63 && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(transparent)]
pub struct OntologyVersionId(pub Uuid);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OntologyVersionState {
    Draft,
    Published,
}

/// Property value type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DataType {
    String,
    Integer,
    Decimal,
    Boolean,
    Date,
    Timestamp,
    Json,
    Enum { values: Vec<String> },
    EntityRef { object_type: String },
    Array { items: Box<DataType> },
}

/// A property defined once and reused by several object types and interfaces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SharedProperty {
    pub api_name: String,
    pub display_name: String,
    pub data_type: DataType,
    #[serde(default)]
    pub classification: Classification,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// A property of an object type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PropertyDef {
    pub api_name: String,
    pub display_name: String,
    pub data_type: DataType,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub classification: Classification,
    /// Api name of the shared property this property instantiates, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_property: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// An interface: a named set of shared properties that object types implement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct InterfaceDef {
    pub api_name: String,
    pub display_name: String,
    /// Shared property api names every implementing object type must have.
    #[serde(default)]
    pub properties: Vec<String>,
    /// Interfaces this interface extends.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extends: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// An object type (entity type).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ObjectTypeDef {
    pub api_name: String,
    pub display_name: String,
    /// Api name of the primary key property.
    pub primary_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title_property: Option<String>,
    pub properties: Vec<PropertyDef>,
    /// Interface api names this type implements.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub implements: Vec<String>,
    #[serde(default)]
    pub classification: Classification,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

impl ObjectTypeDef {
    pub fn property(&self, api_name: &str) -> Option<&PropertyDef> {
        self.properties.iter().find(|p| p.api_name == api_name)
    }
}

/// Link cardinality, read from source to target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Cardinality {
    OneToOne,
    OneToMany,
    ManyToOne,
    ManyToMany,
}

/// A relationship type between two object types.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LinkTypeDef {
    pub api_name: String,
    pub display_name: String,
    pub source_object_type: String,
    pub target_object_type: String,
    pub cardinality: Cardinality,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inverse_api_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// A typed parameter of an action or function.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ParameterDef {
    pub name: String,
    pub data_type: DataType,
    #[serde(default)]
    pub required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// An action type: a governed operation on objects of one type. Executing it always requires an
/// authorization decision for (`verb`, `object_type`) and, when `requires_approval`, a recorded
/// human approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ActionTypeDef {
    pub api_name: String,
    pub display_name: String,
    pub object_type: String,
    pub verb: Verb,
    #[serde(default)]
    pub parameters: Vec<ParameterDef>,
    #[serde(default)]
    pub requires_approval: bool,
    /// Api name of the function implementing the action, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// The signature of a function (computed property, derivation, action implementation).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FunctionContract {
    pub api_name: String,
    /// Semver of the function contract.
    pub version: String,
    #[serde(default)]
    pub inputs: Vec<ParameterDef>,
    pub output: DataType,
    /// True when the function has side effects (then it is only callable through an action).
    #[serde(default)]
    pub side_effects: bool,
    #[serde(default)]
    pub deterministic: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// One version of a tenant's ontology.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OntologyVersion {
    pub id: OntologyVersionId,
    pub tenant_id: TenantId,
    /// Monotonic per tenant, starting at 1.
    pub number: u32,
    pub state: OntologyVersionState,
    pub created_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_by: Option<PrincipalId>,
    #[serde(default)]
    pub shared_properties: Vec<SharedProperty>,
    #[serde(default)]
    pub interfaces: Vec<InterfaceDef>,
    #[serde(default)]
    pub object_types: Vec<ObjectTypeDef>,
    #[serde(default)]
    pub link_types: Vec<LinkTypeDef>,
    #[serde(default)]
    pub action_types: Vec<ActionTypeDef>,
    #[serde(default)]
    pub functions: Vec<FunctionContract>,
}

impl OntologyVersion {
    pub fn is_published(&self) -> bool {
        self.state == OntologyVersionState::Published
    }
    pub fn object_type(&self, api_name: &str) -> Option<&ObjectTypeDef> {
        self.object_types.iter().find(|o| o.api_name == api_name)
    }
}
