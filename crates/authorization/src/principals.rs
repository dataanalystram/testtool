//! Durable principal status and subject-scoped revocation (M0.4, migration 20261231000012;
//! feature `pg`).
//!
//! * A principal (a person's IdP subject) can be **disabled** (temporarily) or **offboarded**
//!   (permanently) per tenant. The status is an append-only history in
//!   `axiom.principal_status_events`; the newest row wins and no row means active.
//! * **Writes** go only through `axiom.set_principal_status()` (SECURITY DEFINER): the writer is the
//!   transaction's bound principal, an MFA human holding [`PRINCIPAL_ADMIN_CAPABILITY`] (the API
//!   adds it only after an `Administer` permit on the [`crate::resource_types::PRINCIPAL`] resource
//!   was redeemed), never the subject itself.
//! * **Consumers**: [`is_inactive`] inside a tenant-bound transaction (M7: runs of an inactive owner
//!   fail; M5: agent sessions acting for an inactive human refuse), and
//!   [`status_changes_since`] (API instances refuse the subject's tokens).
//! * [`subject_revoked_since`]: whether any IdP logout for a subject was issued at or after a
//!   moment. Backed by durable per-subject marks that never expire (M7 owner attestations stay
//!   invalid after a revocation until re-attested, even after the revocation row's TTL).
//!
//! Every read fails closed: a store error is returned to the caller, which must refuse.

use axiom_tenancy::TenantTx;
use chrono::{DateTime, Utc};
use uuid::Uuid;

/// Capability for changing a principal's status (MFA human only; enforced by the database).
pub const PRINCIPAL_ADMIN_CAPABILITY: &str = "principals.administer";

/// A principal's status in one tenant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalStatus {
    Active,
    Disabled,
    Offboarded,
}

impl PrincipalStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            PrincipalStatus::Active => "active",
            PrincipalStatus::Disabled => "disabled",
            PrincipalStatus::Offboarded => "offboarded",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "active" => PrincipalStatus::Active,
            "disabled" => PrincipalStatus::Disabled,
            "offboarded" => PrincipalStatus::Offboarded,
            _ => return None,
        })
    }
    /// Disabled or offboarded: the principal's authority may not be used.
    pub fn is_inactive(self) -> bool {
        self != PrincipalStatus::Active
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PrincipalStoreError {
    #[error("refused by the database: the bound principal may not make this change")]
    Forbidden,
    #[error("invalid principal status change: {0}")]
    Invalid(String),
    #[error("principal status store unavailable")]
    Unavailable,
}

fn store_err(e: sqlx::Error) -> PrincipalStoreError {
    match e {
        sqlx::Error::Database(d) => match d.code().as_deref() {
            Some("42501") => PrincipalStoreError::Forbidden,
            Some("22023") | Some("23514") => PrincipalStoreError::Invalid(d.message().to_string()),
            _ => PrincipalStoreError::Unavailable,
        },
        _ => PrincipalStoreError::Unavailable,
    }
}

/// Record `status` for `subject` in the transaction's tenant. Returns the event sequence number.
/// The transaction must be bound to an MFA human holding [`PRINCIPAL_ADMIN_CAPABILITY`].
pub async fn set_status(tx: &mut TenantTx, subject: &str, status: PrincipalStatus, reason: &str) -> Result<i64, PrincipalStoreError> {
    sqlx::query_scalar("SELECT axiom.set_principal_status($1, $2, $3)")
        .bind(subject)
        .bind(status.as_str())
        .bind(reason)
        .fetch_one(tx.conn())
        .await
        .map_err(store_err)
}

/// The current status of `subject` in the transaction's tenant, with when and by whom it was set
/// (`None` when it was never set: active).
pub async fn status(tx: &mut TenantTx, subject: &str) -> Result<Option<(PrincipalStatus, DateTime<Utc>, String)>, PrincipalStoreError> {
    let r: Option<(String, DateTime<Utc>, String)> = sqlx::query_as(
        "SELECT status, recorded_at, recorded_by FROM axiom.principal_status_events WHERE subject = $1 ORDER BY seq DESC LIMIT 1",
    )
    .bind(subject)
    .fetch_optional(tx.conn())
    .await
    .map_err(store_err)?;
    match r {
        None => Ok(None),
        Some((s, at, by)) => Ok(Some((PrincipalStatus::parse(&s).ok_or(PrincipalStoreError::Unavailable)?, at, by))),
    }
}

/// Whether `subject` is disabled or offboarded in the transaction's tenant (fails closed: a
/// transaction without a bound tenant answers `true`).
pub async fn is_inactive(tx: &mut TenantTx, subject: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT axiom.principal_inactive($1)").bind(subject).fetch_one(tx.conn()).await
}

/// Whether any IdP logout for `subject` (any issuer) was issued at or after `since`; not bounded
/// by the revocation rows' TTL.
pub async fn subject_revoked_since(tx: &mut TenantTx, subject: &str, since: DateTime<Utc>) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT axiom.subject_revoked_since($1, $2)").bind(subject).bind(since).fetch_one(tx.conn()).await
}

/// One status change as the API instances see it (no reason, no actor).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusChange {
    pub seq: i64,
    pub tenant_id: Uuid,
    pub subject: String,
    pub status: PrincipalStatus,
}

/// Status changes after `after` across tenants (runtime role, no binding needed), oldest first.
pub async fn status_changes_since<'e, E>(exec: E, after: i64) -> Result<Vec<StatusChange>, sqlx::Error>
where
    E: sqlx::PgExecutor<'e>,
{
    let rows: Vec<(i64, Uuid, String, String)> =
        sqlx::query_as("SELECT seq, tenant_id, subject, status FROM axiom.principal_status_changes_since($1)")
            .bind(after)
            .fetch_all(exec)
            .await?;
    Ok(rows
        .into_iter()
        .map(|(seq, tenant_id, subject, s)| StatusChange {
            seq,
            tenant_id,
            subject,
            // An unknown status (schema newer than this binary) counts as inactive (fail closed).
            status: PrincipalStatus::parse(&s).unwrap_or(PrincipalStatus::Disabled),
        })
        .collect())
}
