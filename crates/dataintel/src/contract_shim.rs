//! M10's boundary with `axiom-contracts` 0.3.0 (`data_intel`). The rest of M10 imports these
//! names from this module and nowhere else.
//!
//! * Taken from the contracts as-is: [`Decimal`] (exact, scale 6, no floats on the wire or in the
//!   database) and [`MatchEvidence`] (attribute + score only; compared values are never carried).
//! * M10's working types below (per-object drift with field lists, a DQ measurement with its
//!   threshold and breach flag, a two-sided identity link) keep the M10 store's shape, use
//!   [`Decimal`] for every ratio, score and threshold, and convert to the contract wire types with
//!   `to_contract` (validated by the contract's own `validate`).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub use axiom_connector_sdk::schema::TypeChange;

pub use axiom_contracts::data_intel::MatchEvidence;
pub use axiom_contracts::decimal::Decimal;
use axiom_contracts::ids::{EntityId, PrincipalId, SourceSystemRef, TenantId};

/// Contracts version this boundary is written against.
pub const SHIM_VERSION: &str = "contracts-0.3.0";

/// Micro-units in one ([`Decimal`] has scale 6).
const MICRO: i128 = 1_000_000;

/// `num / den` as an exact [`Decimal`] rounded half-up to 6 places (integer arithmetic only).
/// `den == 0` yields zero.
pub fn ratio(num: u64, den: u64) -> Decimal {
    if den == 0 {
        return Decimal::ZERO;
    }
    let (n, d) = (i128::from(num), i128::from(den));
    Decimal::from_raw((n * MICRO * 2 + d) / (2 * d))
}

/// Quantise a similarity score in `[0, 1]` (string-similarity algorithms are inherently
/// floating point) once, deterministically, to a [`Decimal`] with 6 places; non-finite -> 0.
pub fn unit_score(x: f64) -> Decimal {
    if !x.is_finite() {
        return Decimal::ZERO;
    }
    #[allow(clippy::cast_possible_truncation)]
    let raw = (x.clamp(0.0, 1.0) * 1_000_000.0).round() as i128;
    Decimal::from_raw(raw)
}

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
    /// Ratio 0..=1 (completeness, uniqueness, validity) or age in seconds (freshness), exact.
    /// `None` = could not be measured (e.g. no modification timestamps).
    pub value: Option<Decimal>,
    pub threshold: Decimal,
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

/// A cross-system identity link with its evidence.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IdentityLink {
    pub left: RecordRef,
    pub right: RecordRef,
    pub method: MatchMethod,
    /// Confidence in `[0, 1]`, exact.
    pub score: Decimal,
    pub status: LinkStatus,
    pub evidence: Vec<MatchEvidence>,
    pub note: Option<String>,
}

impl DqKind {
    /// The contract dimension.
    pub fn to_contract(self) -> axiom_contracts::DqDimension {
        use axiom_contracts::DqDimension as D;
        match self {
            DqKind::Completeness => D::Completeness,
            DqKind::Uniqueness => D::Uniqueness,
            DqKind::Validity => D::Validity,
            DqKind::Freshness => D::Freshness,
        }
    }
}

impl DqMetric {
    /// The contract wire form. An unmeasured value is `not_evaluated` with value 0 (never a pass).
    pub fn to_contract(&self, id: Uuid, tenant_id: TenantId, evaluated_at: DateTime<Utc>) -> axiom_contracts::DqMetric {
        use axiom_contracts::DqStatus;
        let status = match (self.value, self.breached) {
            (None, _) => DqStatus::NotEvaluated,
            (Some(_), true) => DqStatus::Fail,
            (Some(_), false) => DqStatus::Pass,
        };
        let status = if self.sample_size == 0 { DqStatus::NotEvaluated } else { status };
        let field = self.field.as_deref().unwrap_or("*");
        axiom_contracts::DqMetric {
            id,
            tenant_id,
            rule: format!("{}.{}.{}", self.kind.as_str(), self.object, field),
            dimension: self.kind.to_contract(),
            object_type: self.object.clone(),
            property: self.field.clone(),
            value: self.value.unwrap_or(Decimal::ZERO),
            threshold: Some(self.threshold),
            status,
            sample_size: self.sample_size,
            evaluated_at,
        }
    }
}

impl IdentityLink {
    /// The contract wire form: the right-hand source record resolves to the left record's entity.
    /// `decided_by` is the principal that accepted or rejected the link (the matching run's
    /// principal for an automatic decision, the steward for a review decision).
    pub fn to_contract(
        &self,
        id: Uuid,
        tenant_id: TenantId,
        object_type: &str,
        decided_by: Option<PrincipalId>,
        created_at: DateTime<Utc>,
    ) -> axiom_contracts::IdentityLink {
        use axiom_contracts::{IdentityLinkMethod as M, IdentityLinkState as S};
        axiom_contracts::IdentityLink {
            id,
            tenant_id,
            entity_id: EntityId::from_uuid(self.left.entity_id),
            source: SourceSystemRef {
                system: self.right.system.clone(),
                object_type: object_type.to_string(),
                external_id: self.right.record_id.clone(),
                api_version: None,
            },
            method: match self.method {
                MatchMethod::Deterministic => M::Deterministic,
                MatchMethod::Fuzzy => M::Probabilistic,
            },
            confidence: self.score,
            state: match self.status {
                LinkStatus::Accepted => S::Confirmed,
                LinkStatus::Review => S::Proposed,
                LinkStatus::Rejected => S::Rejected,
            },
            matched_on: self.evidence.iter().map(|e| e.attribute.clone()).collect(),
            evidence: self.evidence.clone(),
            decided_by: if self.status == LinkStatus::Review { None } else { decided_by },
            created_at,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_ratios_and_scores() {
        assert_eq!(ratio(2, 3).to_string(), "0.666667");
        assert_eq!(ratio(1, 2).to_string(), "0.500000");
        assert_eq!(ratio(3, 3), Decimal::ONE);
        assert_eq!(ratio(0, 0), Decimal::ZERO);
        assert_eq!(unit_score(0.912_345_67).to_string(), "0.912346");
        assert_eq!(unit_score(f64::NAN), Decimal::ZERO);
        assert_eq!(unit_score(2.0), Decimal::ONE);
    }

    #[test]
    fn contract_forms_validate() {
        let t = TenantId::from_uuid(Uuid::from_bytes([7; 16]));
        let now = Utc::now();
        let m = DqMetric {
            object: "Account".into(),
            field: Some("Name".into()),
            kind: DqKind::Completeness,
            value: Some(ratio(2, 3)),
            threshold: Decimal::from_raw(950_000),
            breached: true,
            sample_size: 3,
            note: None,
        };
        let c = m.to_contract(Uuid::from_bytes([1; 16]), t, now);
        assert!(c.validate().is_ok() && c.status == axiom_contracts::DqStatus::Fail && c.value.to_string() == "0.666667");
        let unmeasured = DqMetric { value: None, sample_size: 0, ..m };
        assert_eq!(unmeasured.to_contract(Uuid::from_bytes([2; 16]), t, now).status, axiom_contracts::DqStatus::NotEvaluated);
        let rr = |s: &str, id: &str| RecordRef { entity_id: Uuid::from_bytes([3; 16]), system: s.into(), record_id: id.into() };
        let link = IdentityLink {
            left: rr("salesforce", "001A"),
            right: rr("hubspot", "1P01"),
            method: MatchMethod::Fuzzy,
            score: unit_score(0.93),
            status: LinkStatus::Accepted,
            evidence: vec![MatchEvidence { attribute: "account_name".into(), score: unit_score(0.93) }],
            note: None,
        };
        let c = link.to_contract(Uuid::from_bytes([4; 16]), t, "companies", Some(PrincipalId::new("steward-1")), now);
        assert!(c.validate().is_ok(), "{c:?}");
        let wire = serde_json::to_value(&c).unwrap();
        assert_eq!(wire["confidence"], "0.930000");
        assert!(!wire.to_string().contains("_value"));
        let review = IdentityLink { status: LinkStatus::Review, ..link };
        let c = review.to_contract(Uuid::from_bytes([5; 16]), t, "companies", Some(PrincipalId::new("svc")), now);
        assert!(c.validate().is_ok() && c.decided_by.is_none());
    }
}
