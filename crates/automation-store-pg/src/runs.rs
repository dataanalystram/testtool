//! Runs, their steps, human approval steps and the in-app notification feed.

use axiom_automation::runtime::{RunStatus, StepStatus};
use axiom_tenancy::TenantTx;
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use sqlx::Row;
use uuid::Uuid;

use crate::StoreError;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RunRow {
    pub id: Uuid,
    pub workflow_id: String,
    pub version: i32,
    pub trigger_kind: String,
    pub trigger_key: String,
    pub trigger_ref: Value,
    pub started_by: String,
    pub status: RunStatus,
    pub current_step: Option<String>,
    pub outcome: Option<String>,
    pub error: Option<String>,
    pub classification: String,
    pub markings: Vec<String>,
    pub correlation_id: String,
    pub created_at: DateTime<Utc>,
    pub started_at: Option<DateTime<Utc>>,
    pub finished_at: Option<DateTime<Utc>>,
    /// Gating + condition evaluated by the worker (manual starts).
    pub condition_deferred: bool,
    /// The starter's view covered the workflow principal's view at start.
    pub starter_view_covers: bool,
}

const RUN_COLS: &str = "id, workflow_id, version, trigger_kind, trigger_key, trigger_ref, started_by, status, current_step, outcome, error,
    classification, markings, correlation_id, created_at, started_at, finished_at, condition_deferred, starter_view_covers";

fn run_from(r: &sqlx::postgres::PgRow) -> Result<RunRow, StoreError> {
    let status: String = r.try_get("status")?;
    Ok(RunRow {
        id: r.try_get("id")?,
        workflow_id: r.try_get("workflow_id")?,
        version: r.try_get("version")?,
        trigger_kind: r.try_get("trigger_kind")?,
        trigger_key: r.try_get("trigger_key")?,
        trigger_ref: r.try_get("trigger_ref")?,
        started_by: r.try_get("started_by")?,
        status: RunStatus::parse(&status).ok_or_else(|| StoreError::Corrupt("run status".into()))?,
        current_step: r.try_get("current_step")?,
        outcome: r.try_get("outcome")?,
        error: r.try_get("error")?,
        classification: r.try_get("classification")?,
        markings: r.try_get("markings")?,
        correlation_id: r.try_get("correlation_id")?,
        created_at: r.try_get("created_at")?,
        started_at: r.try_get("started_at")?,
        finished_at: r.try_get("finished_at")?,
        condition_deferred: r.try_get("condition_deferred")?,
        starter_view_covers: r.try_get("starter_view_covers")?,
    })
}

/// A new run.
#[derive(Debug, Clone)]
pub struct NewRun<'a> {
    pub workflow_id: &'a str,
    pub version: i32,
    pub trigger_kind: &'a str,
    pub trigger_key: &'a str,
    pub trigger_ref: &'a Value,
    pub started_by: &'a str,
    pub classification: &'a str,
    pub markings: &'a [String],
    pub correlation_id: &'a str,
    pub condition_deferred: bool,
    pub starter_view_covers: bool,
}

/// Insert, idempotent on (workflow, trigger_key): `Ok((id, true))` when created, `(existing, false)`
/// for a re-delivered trigger.
pub async fn insert(tx: &mut TenantTx, n: &NewRun<'_>) -> Result<(Uuid, bool), StoreError> {
    let id: Option<Uuid> = sqlx::query_scalar(
        "INSERT INTO axiom.automation_runs (workflow_id, version, trigger_kind, trigger_key, trigger_ref, started_by, classification, markings,
             correlation_id, condition_deferred, starter_view_covers)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         ON CONFLICT (tenant_id, workflow_id, trigger_key) DO NOTHING RETURNING id",
    )
    .bind(n.workflow_id)
    .bind(n.version)
    .bind(n.trigger_kind)
    .bind(n.trigger_key)
    .bind(n.trigger_ref)
    .bind(n.started_by)
    .bind(n.classification)
    .bind(n.markings)
    .bind(n.correlation_id)
    .bind(n.condition_deferred)
    .bind(n.starter_view_covers)
    .fetch_optional(tx.conn())
    .await?;
    match id {
        Some(id) => Ok((id, true)),
        None => {
            let id: Uuid = sqlx::query_scalar("SELECT id FROM axiom.automation_runs WHERE workflow_id = $1 AND trigger_key = $2")
                .bind(n.workflow_id)
                .bind(n.trigger_key)
                .fetch_one(tx.conn())
                .await?;
            Ok((id, false))
        }
    }
}

pub async fn get(tx: &mut TenantTx, id: Uuid, lock: bool) -> Result<Option<RunRow>, StoreError> {
    let sql = format!("SELECT {RUN_COLS} FROM axiom.automation_runs WHERE id = $1{}", if lock { " FOR UPDATE" } else { "" });
    let r = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(id).fetch_optional(tx.conn()).await?;
    r.as_ref().map(run_from).transpose()
}

/// Runs, newest first (callers filter by visibility).
pub async fn list(tx: &mut TenantTx, workflow: Option<&str>, status: Option<RunStatus>, limit: i64) -> Result<Vec<RunRow>, StoreError> {
    let sql = format!(
        "SELECT {RUN_COLS} FROM axiom.automation_runs WHERE ($1::text IS NULL OR workflow_id = $1) AND ($2::text IS NULL OR status = $2)
         ORDER BY created_at DESC, id LIMIT $3"
    );
    let rows =
        sqlx::query(sqlx::AssertSqlSafe(sql)).bind(workflow).bind(status.map(RunStatus::as_str)).bind(limit).fetch_all(tx.conn()).await?;
    rows.iter().map(run_from).collect()
}

/// Active (pending excluded) runs of a workflow - the concurrency count.
pub async fn active_count(tx: &mut TenantTx, workflow: &str) -> Result<i64, StoreError> {
    Ok(sqlx::query_scalar(
        "SELECT count(*) FROM axiom.automation_runs WHERE workflow_id = $1 AND status IN ('running', 'waiting_for_approval')",
    )
    .bind(workflow)
    .fetch_one(tx.conn())
    .await?)
}

/// Runs created in the last hour (the rate-limit count).
pub async fn created_last_hour(tx: &mut TenantTx, workflow: &str) -> Result<i64, StoreError> {
    Ok(sqlx::query_scalar(
        "SELECT count(*) FROM axiom.automation_runs WHERE workflow_id = $1 AND created_at > clock_timestamp() - interval '1 hour'",
    )
    .bind(workflow)
    .fetch_one(tx.conn())
    .await?)
}

/// Mark a non-terminal run as paused (`paused:<reason>` in `outcome`) or clear the mark.
pub async fn set_paused(tx: &mut TenantTx, id: Uuid, reason: Option<&str>) -> Result<(), StoreError> {
    match reason {
        Some(r) => {
            sqlx::query(
                "UPDATE axiom.automation_runs SET outcome = $2 WHERE id = $1 AND status IN ('pending', 'running', 'waiting_for_approval')
                   AND outcome IS DISTINCT FROM $2",
            )
            .bind(id)
            .bind(format!("paused:{r}"))
            .execute(tx.conn())
            .await?;
        }
        None => {
            sqlx::query("UPDATE axiom.automation_runs SET outcome = NULL WHERE id = $1 AND outcome LIKE 'paused:%'")
                .bind(id)
                .execute(tx.conn())
                .await?;
        }
    }
    Ok(())
}

/// Serialise run admission per tenant (rate limit, concurrency and tenant caps are
/// count-then-act): a transaction-scoped advisory lock.
pub async fn admission_lock(tx: &mut TenantTx, scope: &str) -> Result<(), StoreError> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('axiom.automation.' || axiom.current_tenant()::text || ':' || $1, 0))")
        .bind(scope)
        .execute(tx.conn())
        .await?;
    Ok(())
}

/// Set status (and, when given, current step / outcome / error).
pub async fn set_status(
    tx: &mut TenantTx,
    id: Uuid,
    status: RunStatus,
    current_step: Option<&str>,
    outcome: Option<&str>,
    error: Option<&str>,
) -> Result<(), StoreError> {
    sqlx::query(
        "UPDATE axiom.automation_runs SET status = $2, current_step = coalesce($3, current_step), outcome = coalesce($4, outcome),
                error = coalesce($5, error), started_at = CASE WHEN $2 <> 'pending' THEN coalesce(started_at, clock_timestamp()) END,
                finished_at = CASE WHEN $6 THEN coalesce(finished_at, clock_timestamp()) ELSE finished_at END
         WHERE id = $1",
    )
    .bind(id)
    .bind(status.as_str())
    .bind(current_step)
    .bind(outcome)
    .bind(error.map(|e| e.chars().take(1000).collect::<String>()))
    .bind(status.is_terminal())
    .execute(tx.conn())
    .await?;
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct StepRow {
    pub run_id: Uuid,
    pub name: String,
    pub seq: i32,
    pub kind: String,
    pub status: StepStatus,
    pub agent_run_id: Option<Uuid>,
    pub draft_id: Option<Uuid>,
    pub approval_id: Option<Uuid>,
    pub wake_at: Option<DateTime<Utc>>,
    pub deadline_at: Option<DateTime<Utc>>,
    pub detail: Value,
    pub error: Option<String>,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
}

const STEP_COLS: &str =
    "run_id, name, seq, kind, status, agent_run_id, draft_id, approval_id, wake_at, deadline_at, detail, error, started_at, finished_at";

fn step_from(r: &sqlx::postgres::PgRow) -> Result<StepRow, StoreError> {
    let status: String = r.try_get("status")?;
    Ok(StepRow {
        run_id: r.try_get("run_id")?,
        name: r.try_get("name")?,
        seq: r.try_get("seq")?,
        kind: r.try_get("kind")?,
        status: StepStatus::parse(&status).ok_or_else(|| StoreError::Corrupt("step status".into()))?,
        agent_run_id: r.try_get("agent_run_id")?,
        draft_id: r.try_get("draft_id")?,
        approval_id: r.try_get("approval_id")?,
        wake_at: r.try_get("wake_at")?,
        deadline_at: r.try_get("deadline_at")?,
        detail: r.try_get("detail")?,
        error: r.try_get("error")?,
        started_at: r.try_get("started_at")?,
        finished_at: r.try_get("finished_at")?,
    })
}

pub async fn steps(tx: &mut TenantTx, run: Uuid) -> Result<Vec<StepRow>, StoreError> {
    let sql = format!("SELECT {STEP_COLS} FROM axiom.automation_run_steps WHERE run_id = $1 ORDER BY seq");
    let rows = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(run).fetch_all(tx.conn()).await?;
    rows.iter().map(step_from).collect()
}

pub async fn step(tx: &mut TenantTx, run: Uuid, name: &str) -> Result<Option<StepRow>, StoreError> {
    let sql = format!("SELECT {STEP_COLS} FROM axiom.automation_run_steps WHERE run_id = $1 AND name = $2");
    let r = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(run).bind(name).fetch_optional(tx.conn()).await?;
    r.as_ref().map(step_from).transpose()
}

/// Start a step (status running; idempotent: returns the existing row).
pub async fn start_step(tx: &mut TenantTx, run: Uuid, name: &str, kind: &str) -> Result<StepRow, StoreError> {
    sqlx::query(
        "INSERT INTO axiom.automation_run_steps (run_id, name, seq, kind, status)
         VALUES ($1, $2, (SELECT count(*) FROM axiom.automation_run_steps WHERE run_id = $1), $3, 'running')
         ON CONFLICT (tenant_id, run_id, name) DO NOTHING",
    )
    .bind(run)
    .bind(name)
    .bind(kind)
    .execute(tx.conn())
    .await?;
    step(tx, run, name).await?.ok_or(StoreError::NotFound)
}

/// Update a step. `None` fields keep their value.
#[derive(Debug, Clone, Default)]
pub struct StepUpdate<'a> {
    pub status: Option<StepStatus>,
    pub agent_run_id: Option<Uuid>,
    pub draft_id: Option<Uuid>,
    pub approval_id: Option<Uuid>,
    pub wake_at: Option<DateTime<Utc>>,
    pub deadline_at: Option<DateTime<Utc>>,
    pub detail: Option<&'a Value>,
    pub error: Option<&'a str>,
}

pub async fn update_step(tx: &mut TenantTx, run: Uuid, name: &str, u: &StepUpdate<'_>) -> Result<(), StoreError> {
    let terminal = u.status.is_some_and(StepStatus::is_terminal);
    sqlx::query(
        "UPDATE axiom.automation_run_steps SET status = coalesce($3, status), agent_run_id = coalesce($4, agent_run_id),
                draft_id = coalesce($5, draft_id), approval_id = coalesce($6, approval_id), wake_at = coalesce($7, wake_at),
                deadline_at = coalesce($8, deadline_at), detail = coalesce($9, detail), error = coalesce($10, error),
                finished_at = CASE WHEN $11 THEN clock_timestamp() ELSE finished_at END
         WHERE run_id = $1 AND name = $2",
    )
    .bind(run)
    .bind(name)
    .bind(u.status.map(StepStatus::as_str))
    .bind(u.agent_run_id)
    .bind(u.draft_id)
    .bind(u.approval_id)
    .bind(u.wake_at)
    .bind(u.deadline_at)
    .bind(u.detail)
    .bind(u.error.map(|e| e.chars().take(1000).collect::<String>()))
    .bind(terminal)
    .execute(tx.conn())
    .await?;
    Ok(())
}

/// The run (and step) an M5 draft belongs to, if a workflow proposed it.
pub async fn step_of_draft(tx: &mut TenantTx, draft: Uuid) -> Result<Option<(Uuid, String)>, StoreError> {
    Ok(sqlx::query_as("SELECT run_id, name FROM axiom.automation_run_steps WHERE draft_id = $1")
        .bind(draft)
        .fetch_optional(tx.conn())
        .await?)
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ApprovalRow {
    pub id: Uuid,
    pub run_id: Uuid,
    pub step_name: String,
    pub workflow_id: String,
    pub excluded: Vec<String>,
    pub classification: String,
    pub markings: Vec<String>,
    pub summary: String,
    pub status: String,
    pub decided_by: Option<String>,
    pub decided_at: Option<DateTime<Utc>>,
    pub comment: Option<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

const APPROVAL_COLS: &str = "id, run_id, step_name, workflow_id, excluded, classification, markings, summary, status, decided_by, decided_at, comment, created_at, expires_at";

fn approval_from(r: &sqlx::postgres::PgRow) -> Result<ApprovalRow, StoreError> {
    Ok(ApprovalRow {
        id: r.try_get("id")?,
        run_id: r.try_get("run_id")?,
        step_name: r.try_get("step_name")?,
        workflow_id: r.try_get("workflow_id")?,
        excluded: r.try_get("excluded")?,
        classification: r.try_get("classification")?,
        markings: r.try_get("markings")?,
        summary: r.try_get("summary")?,
        status: r.try_get("status")?,
        decided_by: r.try_get("decided_by")?,
        decided_at: r.try_get("decided_at")?,
        comment: r.try_get("comment")?,
        created_at: r.try_get("created_at")?,
        expires_at: r.try_get("expires_at")?,
    })
}

/// Create the approval of a step (idempotent per run + step).
#[allow(clippy::too_many_arguments)]
pub async fn create_approval(
    tx: &mut TenantTx,
    run: Uuid,
    step: &str,
    workflow: &str,
    excluded: &[String],
    classification: &str,
    markings: &[String],
    summary: &str,
    expires_at: DateTime<Utc>,
) -> Result<Uuid, StoreError> {
    let id: Option<Uuid> = sqlx::query_scalar(
        "INSERT INTO axiom.automation_approvals (run_id, step_name, workflow_id, excluded, classification, markings, summary, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT (tenant_id, run_id, step_name) DO NOTHING RETURNING id",
    )
    .bind(run)
    .bind(step)
    .bind(workflow)
    .bind(excluded)
    .bind(classification)
    .bind(markings)
    .bind(summary)
    .bind(expires_at)
    .fetch_optional(tx.conn())
    .await?;
    match id {
        Some(id) => Ok(id),
        None => Ok(sqlx::query_scalar("SELECT id FROM axiom.automation_approvals WHERE run_id = $1 AND step_name = $2")
            .bind(run)
            .bind(step)
            .fetch_one(tx.conn())
            .await?),
    }
}

pub async fn approval(tx: &mut TenantTx, id: Uuid, lock: bool) -> Result<Option<ApprovalRow>, StoreError> {
    let sql = format!("SELECT {APPROVAL_COLS} FROM axiom.automation_approvals WHERE id = $1{}", if lock { " FOR UPDATE" } else { "" });
    let r = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(id).fetch_optional(tx.conn()).await?;
    r.as_ref().map(approval_from).transpose()
}

pub async fn approvals(tx: &mut TenantTx, status: Option<&str>, limit: i64) -> Result<Vec<ApprovalRow>, StoreError> {
    let sql = format!(
        "SELECT {APPROVAL_COLS} FROM axiom.automation_approvals WHERE ($1::text IS NULL OR status = $1) ORDER BY created_at DESC, id LIMIT $2"
    );
    let rows = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(status).bind(limit).fetch_all(tx.conn()).await?;
    rows.iter().map(approval_from).collect()
}

/// Human decision (the guard requires an MFA human outside `excluded` with `automation.approve`).
pub async fn decide_approval(tx: &mut TenantTx, id: Uuid, approve: bool, by: &str, comment: Option<&str>) -> Result<(), StoreError> {
    let n = sqlx::query(
        "UPDATE axiom.automation_approvals SET status = $2, decided_by = $3, decided_at = clock_timestamp(), comment = $4
         WHERE id = $1 AND status = 'pending' AND expires_at > clock_timestamp()",
    )
    .bind(id)
    .bind(if approve { "approved" } else { "rejected" })
    .bind(by)
    .bind(comment)
    .execute(tx.conn())
    .await?
    .rows_affected();
    if n == 1 { Ok(()) } else { Err(StoreError::Conflict("the approval is no longer pending".into())) }
}

/// Close a pending approval without a decision (`cancelled` | `expired`).
pub async fn close_approval(tx: &mut TenantTx, id: Uuid, status: &str) -> Result<(), StoreError> {
    sqlx::query("UPDATE axiom.automation_approvals SET status = $2 WHERE id = $1 AND status = 'pending'")
        .bind(id)
        .bind(status)
        .execute(tx.conn())
        .await?;
    Ok(())
}

/// Close every pending approval of a run.
pub async fn close_run_approvals(tx: &mut TenantTx, run: Uuid, status: &str) -> Result<(), StoreError> {
    sqlx::query("UPDATE axiom.automation_approvals SET status = $2 WHERE run_id = $1 AND status = 'pending'")
        .bind(run)
        .bind(status)
        .execute(tx.conn())
        .await?;
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct NotificationRow {
    pub id: Uuid,
    pub run_id: Uuid,
    pub step_name: String,
    pub workflow_id: String,
    pub recipient: String,
    pub message: String,
    pub classification: String,
    pub markings: Vec<String>,
    pub created_at: DateTime<Utc>,
}

#[allow(clippy::too_many_arguments)]
pub async fn notify(
    tx: &mut TenantTx,
    run: Uuid,
    step: &str,
    workflow: &str,
    recipient: &str,
    message: &str,
    classification: &str,
    markings: &[String],
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO axiom.automation_notifications (run_id, step_name, workflow_id, recipient, message, classification, markings)
         VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (tenant_id, run_id, step_name, recipient) DO NOTHING",
    )
    .bind(run)
    .bind(step)
    .bind(workflow)
    .bind(recipient)
    .bind(message)
    .bind(classification)
    .bind(markings)
    .execute(tx.conn())
    .await?;
    Ok(())
}

pub async fn notifications_for(tx: &mut TenantTx, recipient: &str, limit: i64) -> Result<Vec<NotificationRow>, StoreError> {
    let rows = sqlx::query(
        "SELECT id, run_id, step_name, workflow_id, recipient, message, classification, markings, created_at
         FROM axiom.automation_notifications WHERE recipient = $1 ORDER BY created_at DESC, id LIMIT $2",
    )
    .bind(recipient)
    .bind(limit)
    .fetch_all(tx.conn())
    .await?;
    rows.iter()
        .map(|r| -> Result<NotificationRow, StoreError> {
            Ok(NotificationRow {
                id: r.try_get("id")?,
                run_id: r.try_get("run_id")?,
                step_name: r.try_get("step_name")?,
                workflow_id: r.try_get("workflow_id")?,
                recipient: r.try_get("recipient")?,
                message: r.try_get("message")?,
                classification: r.try_get("classification")?,
                markings: r.try_get("markings")?,
                created_at: r.try_get("created_at")?,
            })
        })
        .collect()
}
