//! Audit events (directive §6.7).
//!
//! * Writes go through `axiom.append_audit()`; tenant, actor and correlation id come from the
//!   bound [`TenantTx`] context, never from caller-supplied fields.
//! * Records hold references and SHA-256 state hashes, not payloads.
//! * [`verify_chain`] recomputes the per-tenant hash chain **in Rust**, independently of the
//!   SQL implementation, so a compromised database function cannot vouch for itself.

use chrono::{DateTime, Utc};
use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use axiom_tenancy::{TenancyError, TenantContext, TenantTx};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Allow,
    Deny,
    NotApplicable,
}

impl Decision {
    pub fn as_str(self) -> &'static str {
        match self {
            Decision::Allow => "allow",
            Decision::Deny => "deny",
            Decision::NotApplicable => "not_applicable",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Success,
    Failure,
    Error,
    Denied,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Outcome::Success => "success",
            Outcome::Failure => "failure",
            Outcome::Error => "error",
            Outcome::Denied => "denied",
        }
    }
}

/// An audit event. Use [`state_hash`] for before/after state; never put raw data here.
#[derive(Debug, Clone)]
pub struct AuditEvent {
    pub event_id: Uuid,
    pub resource_type: String,
    pub resource_id: Option<String>,
    pub action: String,
    pub decision: Decision,
    pub decision_policy: Option<String>,
    pub prev_state_hash: Option<String>,
    pub result_state_hash: Option<String>,
    pub approval_ref: Option<String>,
    pub outcome: Outcome,
    pub evidence_ref: Option<String>,
}

impl AuditEvent {
    pub fn new(resource_type: &str, resource_id: Option<String>, action: &str, decision: Decision, outcome: Outcome) -> Self {
        Self {
            event_id: Uuid::now_v7(),
            resource_type: resource_type.to_string(),
            resource_id,
            action: action.to_string(),
            decision,
            decision_policy: None,
            prev_state_hash: None,
            result_state_hash: None,
            approval_ref: None,
            outcome,
            evidence_ref: None,
        }
    }
    pub fn policy(mut self, p: impl Into<String>) -> Self {
        self.decision_policy = Some(p.into());
        self
    }
    pub fn result_state(mut self, bytes: &[u8]) -> Self {
        self.result_state_hash = Some(state_hash(bytes));
        self
    }
    pub fn prev_state(mut self, bytes: &[u8]) -> Self {
        self.prev_state_hash = Some(state_hash(bytes));
        self
    }
    pub fn approval(mut self, r: impl Into<String>) -> Self {
        self.approval_ref = Some(r.into());
        self
    }
}

/// Hex SHA-256 of a state snapshot (the snapshot itself is never stored in the audit log).
pub fn state_hash(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    #[error(transparent)]
    Tenancy(#[from] TenancyError),
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),
}

/// Append inside an existing tenant transaction (commits or rolls back with the business change).
pub async fn append(tx: &mut TenantTx, ev: &AuditEvent) -> Result<i64, AuditError> {
    let ctx = tx.context().clone();
    let seq: i64 = sqlx::query_scalar("SELECT axiom.append_audit($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)")
        .bind(ev.event_id)
        .bind(ctx.actor_id())
        .bind(ctx.actor_type().as_str())
        .bind(&ev.resource_type)
        .bind(&ev.resource_id)
        .bind(&ev.action)
        .bind(ev.decision.as_str())
        .bind(&ev.decision_policy)
        .bind(ctx.correlation_id())
        .bind(&ev.prev_state_hash)
        .bind(&ev.result_state_hash)
        .bind(&ev.approval_ref)
        .bind(ev.outcome.as_str())
        .bind(&ev.evidence_ref)
        .fetch_one(tx.conn())
        .await?;
    Ok(seq)
}

/// Append in its own transaction. Used for denials and failures, which must be recorded even
/// though the business transaction is rolled back.
pub async fn append_standalone(pool: &PgPool, ctx: &TenantContext, ev: &AuditEvent) -> Result<i64, AuditError> {
    let mut tx = TenantTx::begin(pool, ctx).await?;
    let seq = append(&mut tx, ev).await?;
    tx.commit().await?;
    Ok(seq)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainStatus {
    pub ok: bool,
    pub checked: i64,
    pub first_bad_seq: Option<i64>,
}

/// The database's own verification (`axiom.verify_audit_chain()`).
pub async fn verify_in_db(tx: &mut TenantTx) -> Result<ChainStatus, AuditError> {
    let row = sqlx::query("SELECT ok, checked, first_bad_seq FROM axiom.verify_audit_chain()").fetch_one(tx.conn()).await?;
    Ok(ChainStatus { ok: row.try_get("ok")?, checked: row.try_get("checked")?, first_bad_seq: row.try_get("first_bad_seq")? })
}

fn field(v: Option<&str>) -> String {
    match v {
        None => "-".to_string(),
        Some(s) => format!("{}:{}", s.len(), s),
    }
}

/// Rust implementation of `axiom.audit_canonical` (must stay byte-identical).
#[allow(clippy::too_many_arguments)]
pub fn canonical(
    tenant_id: Uuid,
    seq: i64,
    event_id: Uuid,
    occurred_at: DateTime<Utc>,
    actor_id: &str,
    actor_type: &str,
    resource_type: &str,
    resource_id: Option<&str>,
    action: &str,
    decision: &str,
    decision_policy: Option<&str>,
    correlation_id: &str,
    prev_state_hash: Option<&str>,
    result_state_hash: Option<&str>,
    approval_ref: Option<&str>,
    outcome: &str,
    evidence_ref: Option<&str>,
) -> String {
    let ts = occurred_at.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string();
    [
        field(Some(&tenant_id.to_string())),
        field(Some(&seq.to_string())),
        field(Some(&event_id.to_string())),
        field(Some(&ts)),
        field(Some(actor_id)),
        field(Some(actor_type)),
        field(Some(resource_type)),
        field(resource_id),
        field(Some(action)),
        field(Some(decision)),
        field(decision_policy),
        field(Some(correlation_id)),
        field(prev_state_hash),
        field(result_state_hash),
        field(approval_ref),
        field(Some(outcome)),
        field(evidence_ref),
    ]
    .join("|")
}

pub fn genesis(tenant_id: Uuid) -> Vec<u8> {
    Sha256::digest(format!("axiom-audit-genesis:{tenant_id}").as_bytes()).to_vec()
}

/// Independent verification of the bound tenant's chain, computed in Rust.
pub async fn verify_chain(tx: &mut TenantTx) -> Result<ChainStatus, AuditError> {
    let tenant = tx.context().tenant_id().as_uuid();
    let rows = sqlx::query("SELECT * FROM axiom.audit_events WHERE tenant_id = $1 ORDER BY seq").bind(tenant).fetch_all(tx.conn()).await?;
    let mut prev = genesis(tenant);
    let mut expected_seq = 1i64;
    for r in &rows {
        let seq: i64 = r.try_get("seq")?;
        let stored_prev: Vec<u8> = r.try_get("prev_hash")?;
        let stored_hash: Vec<u8> = r.try_get("hash")?;
        let canon = canonical(
            r.try_get("tenant_id")?,
            seq,
            r.try_get("event_id")?,
            r.try_get("occurred_at")?,
            r.try_get::<&str, _>("actor_id")?,
            r.try_get::<&str, _>("actor_type")?,
            r.try_get::<&str, _>("resource_type")?,
            r.try_get::<Option<&str>, _>("resource_id")?,
            r.try_get::<&str, _>("action")?,
            r.try_get::<&str, _>("decision")?,
            r.try_get::<Option<&str>, _>("decision_policy")?,
            r.try_get::<&str, _>("correlation_id")?,
            r.try_get::<Option<&str>, _>("prev_state_hash")?,
            r.try_get::<Option<&str>, _>("result_state_hash")?,
            r.try_get::<Option<&str>, _>("approval_ref")?,
            r.try_get::<&str, _>("outcome")?,
            r.try_get::<Option<&str>, _>("evidence_ref")?,
        );
        let mut h = Sha256::new();
        h.update(&prev);
        h.update(canon.as_bytes());
        let computed = h.finalize().to_vec();
        if seq != expected_seq || stored_prev != prev || stored_hash != computed {
            return Ok(ChainStatus { ok: false, checked: expected_seq - 1, first_bad_seq: Some(seq) });
        }
        prev = computed;
        expected_seq += 1;
    }
    Ok(ChainStatus { ok: true, checked: expected_seq - 1, first_bad_seq: None })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_form_is_length_prefixed_and_unambiguous() {
        let t = Uuid::nil();
        let ts = DateTime::parse_from_rfc3339("2026-12-30T10:00:00.123456Z").unwrap().with_timezone(&Utc);
        let a = canonical(t, 1, t, ts, "a|b", "human", "r", None, "x", "allow", None, "c", None, None, None, "success", None);
        let b = canonical(t, 1, t, ts, "a", "human", "r", Some("b"), "x", "allow", None, "c", None, None, None, "success", None);
        assert_ne!(a, b, "field boundaries must not be ambiguous");
        assert!(a.contains("|27:2026-12-30T10:00:00.123456Z|"));
        assert!(a.contains("|3:a|b|"));
    }

    #[test]
    fn state_hash_is_hex_sha256() {
        assert_eq!(state_hash(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }
}
