//! Durable automation job queue on PostgreSQL (`axiom.automation_jobs`); the same design as the
//! M5 agent queue (`axiom_agents_store_pg::queue`): claim with `FOR UPDATE SKIP LOCKED` under a
//! lease, crash recovery by lease expiry, lease-checked completion in the effects' transaction,
//! capped exponential backoff, dead letter after `max_attempts`, idempotent enqueue. Added here:
//! [`defer`] re-queues a job that is waiting (approval, timer, concurrency limit, kill switch)
//! without consuming an attempt.

use std::time::Duration;

use axiom_tenancy::TenantTx;
use chrono::{DateTime, Utc};
use sqlx::Row;
use uuid::Uuid;

use crate::StoreError;

/// Job kind (only one: advance a run).
pub const ADVANCE: &str = "advance";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Job {
    pub id: Uuid,
    pub ref_id: Uuid,
    pub attempts: i32,
    pub max_attempts: i32,
    pub lease_owner: String,
    pub lease_expires_at: DateTime<Utc>,
}

/// Enqueue (idempotent on `key`): returns the job id. A finished job with the same key is
/// re-armed (queued again) so a run can be woken up after it went idle.
pub async fn enqueue(tx: &mut TenantTx, ref_id: Uuid, key: &str, max_attempts: i32) -> Result<Uuid, StoreError> {
    let id: Option<Uuid> = sqlx::query_scalar(
        "INSERT INTO axiom.automation_jobs (kind, ref_id, idempotency_key, max_attempts) VALUES ($1, $2, $3, $4)
         ON CONFLICT (tenant_id, idempotency_key) DO NOTHING RETURNING id",
    )
    .bind(ADVANCE)
    .bind(ref_id)
    .bind(key)
    .bind(max_attempts)
    .fetch_optional(tx.conn())
    .await?;
    match id {
        Some(id) => Ok(id),
        None => {
            Ok(sqlx::query_scalar("SELECT id FROM axiom.automation_jobs WHERE idempotency_key = $1").bind(key).fetch_one(tx.conn()).await?)
        }
    }
}

/// Wake a run's job now (re-queue a `done` job; a queued one becomes available immediately).
pub async fn wake(tx: &mut TenantTx, ref_id: Uuid) -> Result<(), StoreError> {
    sqlx::query(
        "UPDATE axiom.automation_jobs SET status = 'queued', available_at = clock_timestamp(), finished_at = NULL
         WHERE ref_id = $1 AND status IN ('queued', 'done')",
    )
    .bind(ref_id)
    .execute(tx.conn())
    .await?;
    Ok(())
}

/// Dead-letter jobs whose lease expired after their last attempt. Returns their run ids.
pub async fn reap(tx: &mut TenantTx) -> Result<Vec<Uuid>, StoreError> {
    Ok(sqlx::query_scalar(
        "UPDATE axiom.automation_jobs SET status = 'dead', finished_at = clock_timestamp(),
                last_error = coalesce(last_error, 'lease expired on the last attempt')
         WHERE status = 'leased' AND lease_expires_at < clock_timestamp() AND attempts >= max_attempts RETURNING ref_id",
    )
    .fetch_all(tx.conn())
    .await?)
}

/// Claim the next due job.
pub async fn claim(tx: &mut TenantTx, worker: &str, lease: Duration) -> Result<Option<Job>, StoreError> {
    let lease_ms = i64::try_from(lease.as_millis()).unwrap_or(i64::MAX);
    let r = sqlx::query(
        "UPDATE axiom.automation_jobs j
            SET status = 'leased', lease_owner = $1, lease_expires_at = clock_timestamp() + make_interval(secs => $2::double precision / 1000.0),
                attempts = j.attempts + 1
          WHERE (j.tenant_id, j.id) = (
                SELECT c.tenant_id, c.id FROM axiom.automation_jobs c
                 WHERE (c.status = 'queued' AND c.available_at <= clock_timestamp())
                    OR (c.status = 'leased' AND c.lease_expires_at < clock_timestamp() AND c.attempts < c.max_attempts)
                 ORDER BY c.available_at, c.created_at
                 LIMIT 1
                 FOR UPDATE SKIP LOCKED)
         RETURNING j.id, j.ref_id, j.attempts, j.max_attempts, j.lease_owner, j.lease_expires_at",
    )
    .bind(worker)
    .bind(lease_ms)
    .fetch_optional(tx.conn())
    .await?;
    let Some(r) = r else { return Ok(None) };
    Ok(Some(Job {
        id: r.try_get("id")?,
        ref_id: r.try_get("ref_id")?,
        attempts: r.try_get("attempts")?,
        max_attempts: r.try_get("max_attempts")?,
        lease_owner: r.try_get("lease_owner")?,
        lease_expires_at: r.try_get("lease_expires_at")?,
    }))
}

/// Mark done, only while `worker` holds an unexpired lease. Call in the effects' transaction.
pub async fn complete(tx: &mut TenantTx, job: Uuid, worker: &str) -> Result<bool, StoreError> {
    let r = sqlx::query(
        "UPDATE axiom.automation_jobs SET status = 'done', finished_at = clock_timestamp(), lease_expires_at = clock_timestamp()
         WHERE id = $1 AND status = 'leased' AND lease_owner = $2 AND lease_expires_at > clock_timestamp()",
    )
    .bind(job)
    .bind(worker)
    .execute(tx.conn())
    .await?;
    Ok(r.rows_affected() == 1)
}

/// Re-queue a waiting job after `delay` WITHOUT consuming an attempt (lease-checked).
pub async fn defer(tx: &mut TenantTx, job: Uuid, worker: &str, delay: Duration) -> Result<bool, StoreError> {
    let ms = i64::try_from(delay.as_millis()).unwrap_or(i64::MAX);
    let r = sqlx::query(
        "UPDATE axiom.automation_jobs
            SET status = 'queued', attempts = greatest(attempts - 1, 0), lease_owner = NULL, lease_expires_at = NULL,
                available_at = clock_timestamp() + make_interval(secs => $3::double precision / 1000.0)
          WHERE id = $1 AND status = 'leased' AND lease_owner = $2 AND lease_expires_at > clock_timestamp()",
    )
    .bind(job)
    .bind(worker)
    .bind(ms)
    .execute(tx.conn())
    .await?;
    Ok(r.rows_affected() == 1)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailOutcome {
    Retrying,
    DeadLettered,
    LeaseLost,
}

/// Record a failed attempt: re-queue with backoff (`base * 2^(attempts-1)`, capped at 5 min) or
/// dead-letter when attempts are exhausted.
pub async fn fail(tx: &mut TenantTx, job: Uuid, worker: &str, error: &str, base: Duration) -> Result<FailOutcome, StoreError> {
    let err: String = error.chars().take(1000).collect();
    let base_ms = i64::try_from(base.as_millis()).unwrap_or(1000);
    let row: Option<(String,)> = sqlx::query_as(
        "UPDATE axiom.automation_jobs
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

/// (status, attempts) of a run's job.
pub async fn status_of_run(tx: &mut TenantTx, run: Uuid) -> Result<Option<(String, i32)>, StoreError> {
    Ok(sqlx::query_as("SELECT status, attempts FROM axiom.automation_jobs WHERE ref_id = $1 ORDER BY created_at DESC LIMIT 1")
        .bind(run)
        .fetch_optional(tx.conn())
        .await?)
}
