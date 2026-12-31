//! Technology-neutral ontology definitions (serialisable; no database types).

use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

fn is_false(b: &bool) -> bool {
    !*b
}

/// Property value types.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DataType {
    #[default]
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
    /// Reference to an object of `object_type` (its stable Axiom id, a UUID string).
    ObjectRef {
        object_type: String,
    },
    /// A flat record of typed fields. Fields cannot themselves be structs (depth 1).
    /// `main_field`, when set, is the field filters and compact views treat the struct as.
    Struct {
        fields: Vec<StructField>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        main_field: Option<String>,
    },
}

/// One field of a [`DataType::Struct`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct StructField {
    pub api_name: String,
    pub data_type: DataType,
}

/// How a multi-valued property is collapsed to one current value. Reducers only ever pick among
/// FACT values when there are any, then INFERRED; PREDICTED values are never selected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Reducer {
    /// Latest `recorded_at` wins.
    MostRecent,
    /// An approved value wins; among approved (or if none), the latest.
    ApprovedFirst,
    /// Highest `authority` wins; ties go to the latest.
    HighestAuthority,
    /// No single value: all values are kept side by side.
    None,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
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
    /// Values from several sources are kept side by side, each with its own provenance
    /// (stored as a list of `values::SourcedValue`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub multi_valued: bool,
    /// Requires `multi_valued`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reducer: Option<Reducer>,
    /// Property-level markings: a reader must hold ALL of them (and the object's) to see it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub markings: Vec<String>,
}

/// Where a property comes from in a source system (a CRM, customer-success, billing or support tool, ...).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SourceMapping {
    pub system: String,
    pub object: String,
    /// ontology property -> source field
    #[serde(default)]
    pub fields: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Interface {
    pub api_name: String,
    #[serde(default)]
    pub display_name: String,
    /// Shared properties an implementing type must carry.
    pub properties: Vec<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Cardinality {
    OneToOne,
    #[default]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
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

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LinkType {
    pub api_name: String,
    #[serde(default)]
    pub display_name: String,
    pub source: String,
    pub target: String,
    pub cardinality: Cardinality,
    #[serde(default = "default_assertions")]
    pub allowed_assertions: Vec<Assertion>,
    /// Navigation name from the source (`account.owner`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forward_name: Option<String>,
    /// Navigation name from the target (`person.owned_accounts`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inverse_name: Option<String>,
    /// What stores the link. Required for many-to-many link types.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backing: Option<LinkBacking>,
}

/// The storage that backs a link type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LinkBacking {
    /// A property on the "many" side holds the other object's id.
    ForeignKey { property: String },
    /// A helper object type with one link to each end (one helper object per link instance).
    Object { object_type: String, source_link: String, target_link: String },
    /// Axiom's relationship store: one row per link instance with assertion, confidence,
    /// evidence and validity.
    Relationships,
}

fn default_assertions() -> Vec<Assertion> {
    vec![Assertion::Fact]
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ActionType {
    pub api_name: String,
    #[serde(default)]
    pub display_name: String,
    pub target: String,
    #[serde(default)]
    pub parameters: Vec<PropertyDef>,
    /// Target properties the action may modify. When `rules` are present this is DERIVED from
    /// them ([`ActionType::effective_modifies`]); a declared value must then match.
    #[serde(default)]
    pub modifies: Vec<String>,
    #[serde(default)]
    pub requires_approval: bool,
    /// Declared external side effects (v1 compatibility). Superseded by `notify` / `webhook`
    /// rules; must be empty when `rules` are present.
    #[serde(default)]
    pub side_effects: Vec<String>,
    /// Ordered, typed edit rules, applied in one transaction.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<ActionRule>,
    /// All criteria must hold before the action can be submitted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub submission_criteria: Vec<SubmissionCriterion>,
}

/// Where a value written by an action rule comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ValueSource {
    /// The value of an action parameter.
    FromParameter(String),
    /// A property of the object an object-reference parameter points at.
    FromObjectParameter { parameter: String, property: String },
    /// A literal.
    Static(Value),
    /// The submitting user's id.
    CurrentUser,
    /// The submission time.
    CurrentTime,
}

/// When a webhook rule fires relative to the edits.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WebhookPhase {
    BeforeEdits,
    #[default]
    AfterEdits,
}

/// One typed rule of an action. `object`, `source` and `target` name either an object-reference
/// parameter or the `alias` of an object created by an EARLIER rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ActionRule {
    CreateObject {
        alias: String,
        object_type: String,
        #[serde(default)]
        set: BTreeMap<String, ValueSource>,
    },
    ModifyObject {
        object: String,
        #[serde(default)]
        set: BTreeMap<String, ValueSource>,
    },
    CreateOrModifyObject {
        object: String,
        object_type: String,
        #[serde(default)]
        set: BTreeMap<String, ValueSource>,
    },
    DeleteObject {
        object: String,
    },
    CreateLink {
        link_type: String,
        source: String,
        target: String,
    },
    DeleteLink {
        link_type: String,
        source: String,
        target: String,
    },
    /// Delegate all edits to a function contract; must be the ONLY rule.
    Function {
        function: String,
    },
    /// Notification rendered from the pre-edit state.
    Notify {
        recipients: ValueSource,
        template: String,
    },
    /// Outbound call, only through a registered connector.
    Webhook {
        connector: String,
        #[serde(default)]
        phase: WebhookPhase,
    },
}

/// A condition that must hold before an action can be submitted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Condition {
    CurrentUserInGroup(String),
    CurrentUserHasMarking(String),
    ParameterPresent(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SubmissionCriterion {
    pub all: Vec<Condition>,
    /// Shown to the user when the criterion fails.
    pub message: String,
}

impl ActionType {
    /// Object-reference parameters and created aliases of the target type.
    fn target_refs(&self) -> BTreeSet<&str> {
        let mut refs: BTreeSet<&str> = self
            .parameters
            .iter()
            .filter(|p| matches!(&p.data_type, DataType::ObjectRef { object_type } if *object_type == self.target))
            .map(|p| p.api_name.as_str())
            .collect();
        for r in &self.rules {
            if let ActionRule::CreateObject { alias, object_type, .. } = r
                && *object_type == self.target
            {
                refs.insert(alias.as_str());
            }
        }
        refs
    }

    /// Target properties the action modifies: derived from `rules` when present, else declared.
    pub fn effective_modifies(&self) -> Vec<String> {
        if self.rules.is_empty() {
            return self.modifies.clone();
        }
        let refs = self.target_refs();
        let mut out = BTreeSet::new();
        for r in &self.rules {
            match r {
                ActionRule::ModifyObject { object, set } | ActionRule::CreateOrModifyObject { object, set, .. }
                    if refs.contains(object.as_str()) =>
                {
                    out.extend(set.keys().cloned());
                }
                ActionRule::CreateObject { alias, set, .. } if refs.contains(alias.as_str()) => out.extend(set.keys().cloned()),
                _ => {}
            }
        }
        out.into_iter().collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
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
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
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
    /// RESERVED for metric definitions (M3). Must be empty in this version.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub metrics: Vec<Value>,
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
    /// The definition with derived fields filled in (action `modifies` from rules). Identity for
    /// definitions without rules, so existing hashes are unchanged.
    pub fn normalized(&self) -> OntologyDefinition {
        let mut d = self.clone();
        for a in &mut d.action_types {
            if !a.rules.is_empty() {
                a.modifies = a.effective_modifies();
            }
        }
        d
    }

    pub fn canonical_sha256(&self) -> (serde_json::Value, String) {
        use sha2::{Digest, Sha256};
        let v = serde_json::to_value(self.normalized()).unwrap_or_default();
        let s = serde_json::to_string(&v).unwrap_or_default();
        (v, hex::encode(Sha256::digest(s.as_bytes())))
    }
}
