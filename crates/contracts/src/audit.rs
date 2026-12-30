//! Audit record contract. Mirrors the columns of `axiom.audit_events` written by
//! `axiom_audit::append` (owner: King). Records hold references and SHA-256 state hashes, never
//! payloads. Writes go only through `axiom-audit`; this type is for reading, export and sinks.

use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::ids::{PrincipalKind, TenantId};

/// Same strings as `axiom_audit::Decision`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuditDecision {
    Allow,
    Deny,
    NotApplicable,
}

/// Same strings as `axiom_audit::Outcome`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    Success,
    Failure,
    Error,
    Denied,
}

/// One hash-chained audit record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AuditRecord {
    pub tenant_id: TenantId,
    /// Per-tenant chain position, assigned by the database.
    pub seq: i64,
    pub event_id: Uuid,
    pub occurred_at: DateTime<Utc>,
    pub actor_id: String,
    pub actor_type: PrincipalKind,
    pub resource_type: String,
    pub resource_id: Option<String>,
    pub action: String,
    pub decision: AuditDecision,
    pub decision_policy: Option<String>,
    pub correlation_id: String,
    pub prev_state_hash: Option<String>,
    pub result_state_hash: Option<String>,
    pub approval_ref: Option<String>,
    pub outcome: AuditOutcome,
    pub evidence_ref: Option<String>,
    /// Hex SHA-256 chain hash of this record (`sha256(prev_hash || canonical)`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash: Option<String>,
}
