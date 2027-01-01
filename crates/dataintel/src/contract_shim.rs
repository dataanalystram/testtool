//! LOCAL MIRROR of the contracts v0.2 types that the integration owner (INT2) is adding to
//! `axiom-contracts` (`ConnectorRecord -> OntologyMapping`, `SourceProvenance`,
//! `SchemaDriftEvent`, data-quality metric, `IdentityLink`). When `int2/housekeeping` merges,
//! replace this module's body with `pub use axiom_contracts::v0_2::*;` (or the final path) and
//! fix any field-name differences here only: the rest of M10 imports these names from this
//! module and nowhere else. Shape status: defined locally on 1 Jan 2027 because the INT2 branch
//! did not exist yet when M10 started.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub use axiom_connector_sdk::schema::TypeChange;

/// Version tag of this local mirror.
pub const SHIM_VERSION: &str = "0.2-local-shim";

/// The mapping contract (`ConnectorRecord -> OntologyMapping`).
pub type OntologyMapping = crate::mapping::MappingSpec;

/// Where one ontology property value came from, field by field.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SourceProvenance {
    pub connector: String,
    pub connection: String,
    /// Vendor object API name.
    pub object: String,
    /// Vendor record id.
    pub record_id: String,
    /// Vendor field the value was read from.
    pub field: String,
    /// Ontology property it was written to.
    pub property: String,
    /// Transform applied (`copy`, `trim`, `decimal`, ...).
    pub transform: String,
    pub fetched_at: DateTime<Utc>,
    pub sync_run_id: Uuid,
    pub mapping_key: String,
    pub mapping_version: i32,
    /// SHA-256 of the written JSON value (lets lineage prove which value a run wrote).
    pub value_sha256: String,
}

/// Kind of schema change between two snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriftChange {
    ObjectAdded,
    ObjectRemoved,
    ObjectChanged,
}

impl DriftChange {
    pub fn as_str(self) -> &'static str {
        match self {
            DriftChange::ObjectAdded => "object_added",
            DriftChange::ObjectRemoved => "object_removed",
            DriftChange::ObjectChanged => "object_changed",
        }
    }
}

/// One object's schema drift between consecutive snapshots of a connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaDriftEvent {
    pub connector: String,
    pub connection: String,
    pub object: String,
    pub change: DriftChange,
    #[serde(default)]
    pub added: Vec<String>,
    #[serde(default)]
    pub removed: Vec<String>,
    #[serde(default)]
    pub type_changed: Vec<TypeChange>,
    #[serde(default)]
    pub nullability_changed: Vec<String>,
    #[serde(default)]
    pub primary_key_changed: bool,
    /// Removed object/fields, changed types or keys break mappings; additions do not.
    pub breaking: bool,
}

/// Data-quality dimensions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DqKind {
    Completeness,
    Uniqueness,
    Validity,
    Freshness,
}

impl DqKind {
    pub fn as_str(self) -> &'static str {
        match self {
            DqKind::Completeness => "completeness",
            DqKind::Uniqueness => "uniqueness",
            DqKind::Validity => "validity",
            DqKind::Freshness => "freshness",
        }
    }
}

/// One data-quality measurement for an object (and field, when field-level).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DqMetric {
    pub object: String,
    pub field: Option<String>,
    pub kind: DqKind,
    /// Ratio 0..=1 (completeness, uniqueness, validity) or age in seconds (freshness).
    /// `None` = could not be measured (e.g. no modification timestamps).
    pub value: Option<f64>,
    pub threshold: f64,
    pub breached: bool,
    pub sample_size: u64,
    pub note: Option<String>,
}

/// A record of one system, as an identity-link endpoint.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RecordRef {
    pub entity_id: Uuid,
    pub system: String,
    pub record_id: String,
}

/// How two records were linked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchMethod {
    Deterministic,
    Fuzzy,
}

/// Link state. `Review` is the low-confidence queue a data steward decides.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkStatus {
    Accepted,
    Review,
    Rejected,
}

impl LinkStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            LinkStatus::Accepted => "accepted",
            LinkStatus::Review => "review",
            LinkStatus::Rejected => "rejected",
        }
    }
}

/// Why two records were matched on one attribute: the attribute and its score only (contracts
/// 0.3.0 `MatchEvidence`); the compared values are never carried.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatchEvidence {
    pub attribute: String,
    pub score: f64,
}

/// A cross-system identity link with its evidence.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IdentityLink {
    pub left: RecordRef,
    pub right: RecordRef,
    pub method: MatchMethod,
    pub score: f64,
    pub status: LinkStatus,
    pub evidence: Vec<MatchEvidence>,
    pub note: Option<String>,
}
