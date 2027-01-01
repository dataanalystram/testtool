//! Enterprise data-intelligence contracts (Phase 2, M10; contracts 0.3.0): connector records,
//! connector-to-ontology mappings with an approval lifecycle, source provenance, schema drift,
//! data-quality metrics and cross-system identity links.
//!
//! Pure wire types. Enforcement (who may approve a mapping, RLS, audit) stays with its owners;
//! the helpers here only check the shape of a value.

use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::decimal::Decimal;
use crate::ids::{EntityId, PrincipalId, SourceSystemRef, TenantId};

/// One source record as delivered by a connector: vendor field names, unmodified payload.
/// Wire mirror of `axiom_connector_sdk::Record` plus its source identity.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ConnectorRecord {
    pub tenant_id: TenantId,
    pub source: SourceSystemRef,
    /// Vendor payload with vendor field names.
    pub fields: serde_json::Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified_at: Option<DateTime<Utc>>,
    /// Vendor-reported deletion (tombstone); propagated, never silently dropped.
    #[serde(default)]
    pub deleted: bool,
    /// `sha256:<hex>` of the canonical JSON of `fields`.
    pub record_hash: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(transparent)]
pub struct MappingId(pub Uuid);

/// Lifecycle of a connector-to-ontology mapping (aligned with the M10 approval workflow). Only an
/// `approved` mapping may materialise objects. A breaking schema drift moves an approved mapping to
/// `blocked` until it is re-submitted and re-approved; a new version supersedes the old one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MappingApprovalState {
    Draft,
    InReview,
    Approved,
    Rejected,
    Blocked,
    Superseded,
}

impl MappingApprovalState {
    /// Allowed transitions: draft -> in_review; in_review -> approved | rejected | draft;
    /// approved -> blocked | superseded; blocked -> in_review; rejected -> draft.
    pub fn can_transition_to(self, next: MappingApprovalState) -> bool {
        use MappingApprovalState::*;
        matches!(
            (self, next),
            (Draft, InReview)
                | (InReview, Approved)
                | (InReview, Rejected)
                | (InReview, Draft)
                | (Approved, Blocked)
                | (Approved, Superseded)
                | (Blocked, InReview)
                | (Rejected, Draft)
        )
    }

    pub fn materialises(self) -> bool {
        self == MappingApprovalState::Approved
    }
}

/// How one source field becomes one ontology property.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FieldMapping {
    /// Vendor field name (dot path for nested fields).
    pub source_field: String,
    /// Ontology property api name on the target object type.
    pub target_property: String,
    /// Named, registered transform (`trim`, `lowercase`, `to_decimal`, `to_timestamp`, ...).
    /// Never executable code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transform: Option<String>,
    #[serde(default)]
    pub required: bool,
}

/// How a source reference field becomes an ontology link.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RelationshipMapping {
    pub source_field: String,
    /// Ontology link type api name.
    pub link_type: String,
    pub target_object_type: String,
    /// Source field on the target side the reference resolves against.
    pub target_key: String,
}

/// Versioned mapping of one connector object onto one ontology object type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OntologyMapping {
    pub id: MappingId,
    pub tenant_id: TenantId,
    /// Monotonic per (`connector_id`, `source_object`, `target_object_type`).
    pub version: u32,
    pub connector_id: String,
    pub source_object: String,
    pub target_object_type: String,
    /// Source fields that identify a record (identity resolution keys).
    pub identity_keys: Vec<String>,
    pub fields: Vec<FieldMapping>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relationships: Vec<RelationshipMapping>,
    pub state: MappingApprovalState,
    pub proposed_by: PrincipalId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_by: Option<PrincipalId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_at: Option<DateTime<Utc>>,
    /// Fingerprint of the discovered source schema the mapping was written against; drift
    /// against it is a [`SchemaDriftEvent`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_schema_fingerprint: Option<String>,
    pub created_at: DateTime<Utc>,
}

impl OntologyMapping {
    /// Shape check: identity keys present, no duplicate target property, and an approved or
    /// rejected mapping records a decider who is not the proposer (four-eyes).
    pub fn validate(&self) -> Result<(), String> {
        if self.identity_keys.is_empty() {
            return Err("identity_keys must not be empty".into());
        }
        let mut seen = std::collections::BTreeSet::new();
        for f in &self.fields {
            if !seen.insert(f.target_property.as_str()) {
                return Err(format!("target property {} mapped twice", f.target_property));
            }
        }
        if matches!(self.state, MappingApprovalState::Approved | MappingApprovalState::Rejected) {
            match &self.decided_by {
                None => return Err("a decided mapping needs decided_by".into()),
                Some(d) if d == &self.proposed_by => return Err("the proposer cannot decide their own mapping".into()),
                Some(_) => {}
            }
            if self.decided_at.is_none() {
                return Err("a decided mapping needs decided_at".into());
            }
        }
        Ok(())
    }
}

/// Where an ontology value came from. Attached to every materialised object and property.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SourceProvenance {
    pub source: SourceSystemRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mapping_id: Option<MappingId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mapping_version: Option<u32>,
    /// Connector sync run that read the record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_run_id: Option<Uuid>,
    /// `sha256:<hex>` of the source record as read.
    pub record_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_modified_at: Option<DateTime<Utc>>,
    pub extracted_at: DateTime<Utc>,
    /// Field-level provenance (optional): vendor field read, ontology property written, the named
    /// transform applied and `sha256:<hex>` of the written value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub property: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transform: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_hash: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SchemaDriftKind {
    ObjectAdded,
    ObjectRemoved,
    FieldAdded,
    FieldRemoved,
    TypeChanged,
    NullabilityChanged,
    EnumValuesChanged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DriftSeverity {
    Info,
    Warning,
    /// An approved mapping can no longer be applied as written.
    Breaking,
}

/// A detected difference between the discovered source schema and the last recorded one.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct SchemaDriftEvent {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub connector_id: String,
    pub source_object: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    pub kind: SchemaDriftKind,
    pub severity: DriftSeverity,
    /// Field/object description before and after (discovered metadata only, never record data).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current: Option<serde_json::Value>,
    pub previous_fingerprint: String,
    pub current_fingerprint: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub affected_mappings: Vec<MappingId>,
    pub detected_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DqDimension {
    Completeness,
    Validity,
    Uniqueness,
    Freshness,
    Consistency,
    Accuracy,
}

/// Result of a data-quality rule. `not_evaluated` is never counted as a pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DqStatus {
    Pass,
    Warn,
    Fail,
    NotEvaluated,
}

/// One evaluation of one data-quality rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DqMetric {
    pub id: Uuid,
    pub tenant_id: TenantId,
    /// Stable rule id, e.g. `completeness.account.name`.
    pub rule: String,
    pub dimension: DqDimension,
    pub object_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub property: Option<String>,
    /// Measured value: a ratio in [0, 1] for completeness/validity/uniqueness/consistency/
    /// accuracy, seconds of age for freshness.
    pub value: Decimal,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threshold: Option<Decimal>,
    pub status: DqStatus,
    pub sample_size: u64,
    pub evaluated_at: DateTime<Utc>,
}

impl DqMetric {
    pub fn validate(&self) -> Result<(), String> {
        if self.dimension != DqDimension::Freshness && !self.value.is_unit_interval() {
            return Err(format!("{:?} value must be a ratio in [0, 1]", self.dimension));
        }
        if self.dimension == DqDimension::Freshness && self.value.is_negative() {
            return Err("freshness must not be negative".into());
        }
        if self.sample_size == 0 && self.status != DqStatus::NotEvaluated {
            return Err("an empty sample can only be not_evaluated".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum IdentityLinkMethod {
    /// Same stable key (e.g. a shared external id).
    ExactKey,
    /// Deterministic rule over normalised fields (domain, tax id).
    Deterministic,
    /// Scored match; needs confirmation below the tenant's auto-confirm threshold.
    Probabilistic,
    Manual,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum IdentityLinkState {
    Proposed,
    Confirmed,
    Rejected,
}

/// Score of one attribute in an identity match. Values are not carried (they may be personal data).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MatchEvidence {
    pub attribute: String,
    /// In [0, 1].
    pub score: Decimal,
}

/// Links a source-system record to the Axiom entity it resolves to (cross-system identity).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct IdentityLink {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub entity_id: EntityId,
    pub source: SourceSystemRef,
    pub method: IdentityLinkMethod,
    /// In [0, 1]; `1.000000` for exact-key and manual links.
    pub confidence: Decimal,
    pub state: IdentityLinkState,
    /// Source fields the match used (names only, never values).
    #[serde(default)]
    pub matched_on: Vec<String>,
    /// Per-attribute match scores (attribute names and scores only, never the compared values).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<MatchEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_by: Option<PrincipalId>,
    pub created_at: DateTime<Utc>,
}

impl IdentityLink {
    pub fn validate(&self) -> Result<(), String> {
        if !self.confidence.is_unit_interval() {
            return Err("confidence must be in [0, 1]".into());
        }
        if self.evidence.iter().any(|e| !e.score.is_unit_interval()) {
            return Err("evidence scores must be in [0, 1]".into());
        }
        if self.method == IdentityLinkMethod::Manual && self.decided_by.is_none() {
            return Err("a manual link records who made it".into());
        }
        if self.state != IdentityLinkState::Proposed && self.method != IdentityLinkMethod::ExactKey && self.decided_by.is_none() {
            return Err("a confirmed or rejected non-exact link records who decided".into());
        }
        Ok(())
    }
}
