//! Durable agent job queue on PostgreSQL (`axiom.agent_jobs`).
//!
//! * **Claim**: one statement, `FOR UPDATE SKIP LOCKED`, so concurrent workers never block on or
//!   double-claim a job; the claim sets a lease (owner + expiry) and counts the attempt.
//! * **Crash recovery**: a job whose lease expired (its worker died) is claimable again.
//! * **Completion is lease-checked**: [`complete`] only succeeds for the current lease owner, so
//!   a worker that lost its lease cannot also commit the job's effects (call it in the same
//!   transaction as the effects; on `false`, roll back).
//! * **Retries / poison**: [`fail`] re-queues with capped exponential backoff, or dead-letters
//!   the job when it has used `max_attempts`. A job whose lease expired with no attempts left is
//!   dead-lettered by the next claim.
//! * **Idempotent enqueue**: one job per `(tenant, idempotency_key)`.
//!
//! Delivery is at-least-once; effects are exactly-once only because each handler commits its
//! effects and [`complete`] in one transaction and checks the referenced record's state first.

use std::time::Duration;

use axiom_tenancy::TenantTx;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use uuid::Uuid;

use crate::StoreError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobKind {
    Plan,
    Execute,
    Compensate,
    /// Synthetic no-op jobs for the queue benchmark.
    Bench,
}

impl JobKind {
    pub fn as_str(self) -> &'static str {
        match self {
            JobKind::Plan => "plan",
            JobKind::Execute => "execute",
            JobKind::Compensate => "compensate",
            JobKind::Bench => "bench",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        [JobKind::Plan, JobKind::Execute, JobKind::Compensate, JobKind::Bench].into_iter().find(|k| k.as_str() == s)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Job {
    pub id: Uuid,
    pub kind: JobKind,
    pub ref_id: Uuid,
    pub attempts: i32,
    pub max_attempts: i32,
    pub lease_owner: String,
    pub lease_expires_at: DateTime<Utc>,
}

/// Enqueue (idempotent on `key`). Returns the job id (existing one for a repeated key).
pub async fn enqueue(tx: &mut TenantTx, kind: JobKind, ref_id: Uuid, key: &str, max_attempts: i32) -> Result<Uuid, StoreError> {
    let id: Option<Uuid> = sqlx::query_scalar(
        "INSERT INTO axiom.agent_jobs (kind, ref_id, idempotency_key, max_attempts) VALUES ($1, $2, $3, $4)
         ON CONFLICT (tenant_id, idempotency_key) DO NOTHING RETURNING id",
    )
    .bind(kind.as_str())
    .bind(ref_id)
    .bind(key)
    .bind(max_attempts)
    .fetch_optional(tx.conn())
    .await?;
    match id {
        Some(id) => Ok(id),
        None => Ok(sqlx::query_scalar("SELECT id FROM axiom.agent_jobs WHERE idempotency_key = $1").bind(key).fetch_one(tx.conn()).await?),
    }
}

/// Dead-letter jobs whose lease expired after their last allowed attempt. Returns how many.
pub async fn reap(tx: &mut TenantTx) -> Result<u64, StoreError> {
    let r = sqlx::query(
        "UPDATE axiom.agent_jobs SET status = 'dead', finished_at = clock_timestamp(),
                last_error = coalesce(last_error, 'lease expired on the last attempt')
         WHERE status = 'leased' AND lease_expires_at < clock_timestamp() AND attempts >= max_attempts",
    )
    .execute(tx.conn())
    .await?;
    Ok(r.rows_affected())
}

/// Claim the next due job (queued and available, or leased with an expired lease and attempts
/// left). `kinds` restricts the job kinds this worker handles.
pub async fn claim(tx: &mut TenantTx, worker: &str, lease: Duration, kinds: &[JobKind]) -> Result<Option<Job>, StoreError> {
    reap(tx).await?;
    let kinds: Vec<&str> = kinds.iter().map(|k| k.as_str()).collect();
    let lease_ms = i64::try_from(lease.as_millis()).unwrap_or(i64::MAX);
    let row = sqlx::query(
        "UPDATE axiom.agent_jobs j
            SET status = 'leased', lease_owner = $1, lease_expires_at = clock_timestamp() + make_interval(secs => $2::double precision / 1000.0),
                attempts = j.attempts + 1
          WHERE (j.tenant_id, j.id) = (
                SELECT c.tenant_id, c.id FROM axiom.agent_jobs c
                 WHERE c.kind = ANY($3)
                   AND ((c.status = 'queued' AND c.available_at <= clock_timestamp())
                        OR (c.status = 'leased' AND c.lease_expires_at < clock_timestamp() AND c.attempts < c.max_attempts))
                 ORDER BY c.available_at, c.created_at
                 LIMIT 1
                 FOR UPDATE SKIP LOCKED)
         RETURNING j.id, j.kind, j.ref_id, j.attempts, j.max_attempts, j.lease_owner, j.lease_expires_at",
    )
    .bind(worker)
    .bind(lease_ms)
    .bind(&kinds)
    .fetch_optional(tx.conn())
    .await?;
    let Some(r) = row else { return Ok(None) };
    let kind: String = r.try_get("kind")?;
    Ok(Some(Job {
        id: r.try_get("id")?,
        kind: JobKind::parse(&kind).ok_or_else(|| StoreError::Corrupt("job kind".into()))?,
        ref_id: r.try_get("ref_id")?,
        attempts: r.try_get("attempts")?,
        max_attempts: r.try_get("max_attempts")?,
        lease_owner: r.try_get("lease_owner")?,
        lease_expires_at: r.try_get("lease_expires_at")?,
    }))
}

/// Mark done, only if `worker` still holds an unexpired lease. Call in the effects' transaction.
pub async fn complete(tx: &mut TenantTx, job: Uuid, worker: &str) -> Result<bool, StoreError> {
    let r = sqlx::query(
        "UPDATE axiom.agent_jobs SET status = 'done', finished_at = clock_timestamp(), lease_expires_at = clock_timestamp()
         WHERE id = $1 AND status = 'leased' AND lease_owner = $2 AND lease_expires_at > clock_timestamp()",
    )
    .bind(job)
    .bind(worker)
    .execute(tx.conn())
    .await?;
    Ok(r.rows_affected() == 1)
}

/// Outcome of [`fail`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailOutcome {
    Retrying,
    DeadLettered,
    /// The lease was no longer ours (another worker owns the job now).
    LeaseLost,
}

/// Record a failed attempt: re-queue with backoff (`base * 2^(attempts-1)`, capped at 5 min) or
/// dead-letter when attempts are exhausted.
pub async fn fail(tx: &mut TenantTx, job: Uuid, worker: &str, error: &str, base: Duration) -> Result<FailOutcome, StoreError> {
    let err: String = error.chars().take(1000).collect();
    let base_ms = i64::try_from(base.as_millis()).unwrap_or(1000);
    let row: Option<(String,)> = sqlx::query_as(
        "UPDATE axiom.agent_jobs
            SET status = CASE WHEN attempts >= max_attempts THEN 'dead' ELSE 'queued' END,
                finished_at = CASE WHEN attempts >= max_attempts THEN clock_timestamp() END,
                available_at = clock_timestamp() + make_interval(secs => least(300.0, ($4::double precision / 1000.0) * power(2, greatest(attempts - 1, 0)))),
                lease_owner = NULL, lease_expires_at = NULL, last_error = $3
          WHERE id = $1 AND status = 'leased' AND lease_owner = $2
          RETURNING status",
    )
    .bind(job)
    .bind(worker)
    .bind(&err)
    .bind(base_ms)
    .fetch_optional(tx.conn())
    .await?;
    Ok(match row {
        None => FailOutcome::LeaseLost,
        Some((s,)) if s == "dead" => FailOutcome::DeadLettered,
        Some(_) => FailOutcome::Retrying,
    })
}

/// Job status by id (tests, API).
pub async fn status(tx: &mut TenantTx, job: Uuid) -> Result<Option<(String, i32)>, StoreError> {
    Ok(sqlx::query_as("SELECT status, attempts FROM axiom.agent_jobs WHERE id = $1").bind(job).fetch_optional(tx.conn()).await?)
}
