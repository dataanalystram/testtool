//! Technology-neutral ontology definitions (serialisable; no database types).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Property value types.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DataType {
    String,
    Integer,
    Decimal,
    Boolean,
    Date,
    Timestamp,
    /// Monetary amount in minor units with an ISO 4217 currency property alongside.
    Money,
    Enum {
        values: Vec<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PropertyDef {
    pub api_name: String,
    #[serde(default)]
    pub display_name: String,
    pub data_type: DataType,
    #[serde(default)]
    pub required: bool,
    /// Property-level classification; a reader below it gets the property redacted.
    #[serde(default)]
    pub classification: Option<String>,
    #[serde(default)]
    pub description: String,
}

/// Where a property comes from in a source system (Gainsight, Salesforce, HubSpot, ...).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceMapping {
    pub system: String,
    pub object: String,
    /// ontology property -> source field
    #[serde(default)]
    pub fields: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectType {
    pub api_name: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub properties: Vec<PropertyDef>,
    /// Shared property api names used by this type.
    #[serde(default)]
    pub shared_properties: Vec<String>,
    /// Interfaces this type implements.
    #[serde(default)]
    pub implements: Vec<String>,
    /// Default classification of instances ("public" | "internal" | "confidential" | "restricted").
    #[serde(default = "default_class")]
    pub classification: String,
    /// Markings every instance carries (e.g. "finance"); readers need each marking.
    #[serde(default)]
    pub markings: Vec<String>,
    #[serde(default)]
    pub title_property: Option<String>,
    #[serde(default)]
    pub source_mappings: Vec<SourceMapping>,
}

fn default_class() -> String {
    "internal".into()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Interface {
    pub api_name: String,
    #[serde(default)]
    pub display_name: String,
    /// Shared properties an implementing type must carry.
    pub properties: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Cardinality {
    OneToOne,
    OneToMany,
    ManyToOne,
    ManyToMany,
}

impl Cardinality {
    pub fn as_str(self) -> &'static str {
        match self {
            Cardinality::OneToOne => "one_to_one",
            Cardinality::OneToMany => "one_to_many",
            Cardinality::ManyToOne => "many_to_one",
            Cardinality::ManyToMany => "many_to_many",
        }
    }
    /// At most one link per SOURCE object.
    pub fn source_single(self) -> bool {
        matches!(self, Cardinality::OneToOne | Cardinality::ManyToOne)
    }
    /// At most one link per TARGET object.
    pub fn target_single(self) -> bool {
        matches!(self, Cardinality::OneToOne | Cardinality::OneToMany)
    }
}

/// How certain a relationship is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Assertion {
    /// Stated by a source system of record.
    Fact,
    /// Derived by a deterministic rule from facts.
    Inferred,
    /// Produced by a statistical / ML model.
    Predicted,
}

impl Assertion {
    pub fn as_str(self) -> &'static str {
        match self {
            Assertion::Fact => "fact",
            Assertion::Inferred => "inferred",
            Assertion::Predicted => "predicted",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "fact" => Some(Self::Fact),
            "inferred" => Some(Self::Inferred),
            "predicted" => Some(Self::Predicted),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkType {
    pub api_name: String,
    #[serde(default)]
    pub display_name: String,
    pub source: String,
    pub target: String,
    pub cardinality: Cardinality,
    #[serde(default = "default_assertions")]
    pub allowed_assertions: Vec<Assertion>,
}

fn default_assertions() -> Vec<Assertion> {
    vec![Assertion::Fact]
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionType {
    pub api_name: String,
    #[serde(default)]
    pub display_name: String,
    pub target: String,
    #[serde(default)]
    pub parameters: Vec<PropertyDef>,
    /// Target properties the action may modify.
    #[serde(default)]
    pub modifies: Vec<String>,
    #[serde(default)]
    pub requires_approval: bool,
    /// Declared external side effects (e.g. "email", "crm_write"); empty = none.
    #[serde(default)]
    pub side_effects: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionContract {
    pub api_name: String,
    #[serde(default)]
    pub description: String,
    pub inputs: Vec<PropertyDef>,
    pub output: DataType,
    /// Object types the function reads (dependency tracking).
    #[serde(default)]
    pub reads: Vec<String>,
    /// Link types the function traverses.
    #[serde(default)]
    pub traverses: Vec<String>,
    #[serde(default = "yes")]
    pub deterministic: bool,
}

fn yes() -> bool {
    true
}

/// A business event type: something that happened to one object at a point in time
/// (e.g. `invoice_overdue`). Event instances are append-only facts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventType {
    pub api_name: String,
    #[serde(default)]
    pub display_name: String,
    /// Object type the event is about.
    pub subject: String,
    #[serde(default)]
    pub payload: Vec<PropertyDef>,
}

/// A complete ontology definition (one version).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OntologyDefinition {
    #[serde(default)]
    pub shared_properties: Vec<PropertyDef>,
    #[serde(default)]
    pub interfaces: Vec<Interface>,
    #[serde(default)]
    pub object_types: Vec<ObjectType>,
    #[serde(default)]
    pub link_types: Vec<LinkType>,
    #[serde(default)]
    pub action_types: Vec<ActionType>,
    #[serde(default)]
    pub functions: Vec<FunctionContract>,
    /// Omitted from serialisation when empty so definitions stored before event types existed
    /// keep their integrity hash.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub event_types: Vec<EventType>,
}

impl OntologyDefinition {
    pub fn object_type(&self, name: &str) -> Option<&ObjectType> {
        self.object_types.iter().find(|t| t.api_name == name)
    }
    pub fn link_type(&self, name: &str) -> Option<&LinkType> {
        self.link_types.iter().find(|l| l.api_name == name)
    }
    pub fn event_type(&self, name: &str) -> Option<&EventType> {
        self.event_types.iter().find(|e| e.api_name == name)
    }
    pub fn shared_property(&self, name: &str) -> Option<&PropertyDef> {
        self.shared_properties.iter().find(|p| p.api_name == name)
    }
    /// All properties of a type: own + shared.
    pub fn effective_properties(&self, t: &ObjectType) -> Vec<PropertyDef> {
        let mut v = t.properties.clone();
        v.extend(t.shared_properties.iter().filter_map(|s| self.shared_property(s).cloned()));
        v
    }
    /// Canonical JSON (stable key order) and its SHA-256, used for version integrity.
    pub fn canonical_sha256(&self) -> (serde_json::Value, String) {
        use sha2::{Digest, Sha256};
        let v = serde_json::to_value(self).unwrap_or_default();
        let s = serde_json::to_string(&v).unwrap_or_default();
        (v, hex::encode(Sha256::digest(s.as_bytes())))
    }
}
