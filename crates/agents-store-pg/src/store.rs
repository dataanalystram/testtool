//! Runs, their audited steps, model-call audit rows, and drafts with review decisions.
//! The draft state machine is enforced twice: by `axiom_agents::drafts::transition` here, and
//! by the `axiom.agent_draft_guard` trigger bound to the transaction's principal.

use std::collections::{BTreeMap, BTreeSet};

use axiom_agents::definition::HumanSnapshot;
use axiom_agents::drafts::DraftStatus;
use axiom_agents::planner::StepRecord;
use axiom_model_gateway::GatewayAuditRecord;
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
    pub agent_id: String,
    pub agent_version: i32,
    pub requested_by: String,
    #[serde(skip)]
    pub human: HumanSnapshot,
    pub task: String,
    pub status: String,
    pub outcome: Option<String>,
    pub summary: Option<String>,
    pub tokens: i64,
    pub created_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
}

pub async fn create_run(
    tx: &mut TenantTx,
    agent_id: &str,
    agent_version: i32,
    human: &HumanSnapshot,
    task: &str,
) -> Result<Uuid, StoreError> {
    Ok(sqlx::query_scalar(
        "INSERT INTO axiom.agent_runs (agent_id, agent_version, requested_by, human, task) VALUES ($1, $2, $3, $4, $5) RETURNING id",
    )
    .bind(agent_id)
    .bind(agent_version)
    .bind(&human.id)
    .bind(serde_json::to_value(human)?)
    .bind(task)
    .fetch_one(tx.conn())
    .await?)
}

fn run_from(r: &sqlx::postgres::PgRow) -> Result<RunRow, StoreError> {
    Ok(RunRow {
        id: r.try_get("id")?,
        agent_id: r.try_get("agent_id")?,
        agent_version: r.try_get("agent_version")?,
        requested_by: r.try_get("requested_by")?,
        human: serde_json::from_value(r.try_get("human")?)?,
        task: r.try_get("task")?,
        status: r.try_get("status")?,
        outcome: r.try_get("outcome")?,
        summary: r.try_get("summary")?,
        tokens: r.try_get("tokens")?,
        created_at: r.try_get("created_at")?,
        finished_at: r.try_get("finished_at")?,
    })
}

pub async fn run(tx: &mut TenantTx, id: Uuid) -> Result<Option<RunRow>, StoreError> {
    let r = sqlx::query(
        "SELECT id, agent_id, agent_version, requested_by, human, task, status, outcome, summary, tokens, created_at, finished_at
         FROM axiom.agent_runs WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(tx.conn())
    .await?;
    r.as_ref().map(run_from).transpose()
}

pub async fn set_run_status(
    tx: &mut TenantTx,
    id: Uuid,
    status: &str,
    outcome: Option<&str>,
    summary: Option<&str>,
    tokens: i64,
) -> Result<(), StoreError> {
    let terminal = !matches!(status, "queued" | "planning");
    sqlx::query(
        "UPDATE axiom.agent_runs SET status = $2, outcome = coalesce($3, outcome), summary = coalesce($4, summary), tokens = $5,
                started_at = coalesce(started_at, now()), finished_at = CASE WHEN $6 THEN now() ELSE finished_at END
         WHERE id = $1",
    )
    .bind(id)
    .bind(status)
    .bind(outcome)
    .bind(summary)
    .bind(tokens)
    .bind(terminal)
    .execute(tx.conn())
    .await?;
    Ok(())
}

pub async fn insert_steps(tx: &mut TenantTx, run_id: Uuid, steps: &[StepRecord]) -> Result<(), StoreError> {
    for s in steps {
        sqlx::query(
            "INSERT INTO axiom.agent_run_steps (run_id, idx, kind, name, outcome, injection_flags, output_sha256, tokens)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT DO NOTHING",
        )
        .bind(run_id)
        .bind(i32::try_from(s.index).unwrap_or(i32::MAX))
        .bind(match s.kind {
            axiom_agents::planner::StepKind::Model => "model",
            axiom_agents::planner::StepKind::Tool => "tool",
        })
        .bind(if s.name.is_empty() { "unnamed".to_string() } else { s.name.chars().take(128).collect::<String>() })
        .bind(s.outcome.chars().take(256).collect::<String>())
        .bind(&s.injection_flags)
        .bind(&s.output_sha256)
        .bind(i64::try_from(s.tokens).unwrap_or(i64::MAX))
        .execute(tx.conn())
        .await?;
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct StepRow {
    pub idx: i32,
    pub kind: String,
    pub name: String,
    pub outcome: String,
    pub injection_flags: Vec<String>,
    pub tokens: i64,
}

pub async fn steps(tx: &mut TenantTx, run_id: Uuid) -> Result<Vec<StepRow>, StoreError> {
    let rows =
        sqlx::query("SELECT idx, kind, name, outcome, injection_flags, tokens FROM axiom.agent_run_steps WHERE run_id = $1 ORDER BY idx")
            .bind(run_id)
            .fetch_all(tx.conn())
            .await?;
    rows.iter()
        .map(|r| -> Result<StepRow, StoreError> {
            Ok(StepRow {
                idx: r.try_get("idx")?,
                kind: r.try_get("kind")?,
                name: r.try_get("name")?,
                outcome: r.try_get("outcome")?,
                injection_flags: r.try_get("injection_flags")?,
                tokens: r.try_get("tokens")?,
            })
        })
        .collect()
}

/// Persist gateway audit records (hashes and counts only).
pub async fn insert_model_calls(tx: &mut TenantTx, recs: &[GatewayAuditRecord]) -> Result<(), StoreError> {
    for a in recs {
        sqlx::query(
            "INSERT INTO axiom.agent_model_calls (call_id, run_id, principal, agent_id, operation, model_id, provider_id, region, request_sha256,
                 response_sha256, segments_redacted, response_redactions, input_tokens, output_tokens, cost_micros, latency_ms, outcome, called_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18) ON CONFLICT DO NOTHING",
        )
        .bind(a.call_id)
        .bind(a.run_id)
        .bind(&a.principal)
        .bind(&a.agent_id)
        .bind(&a.operation)
        .bind(&a.model_id)
        .bind(&a.provider_id)
        .bind(&a.region)
        .bind(&a.request_sha256)
        .bind(&a.response_sha256)
        .bind(i32::try_from(a.segments_redacted).unwrap_or(i32::MAX))
        .bind(i32::try_from(a.response_redactions).unwrap_or(i32::MAX))
        .bind(i32::try_from(a.input_tokens).unwrap_or(i32::MAX))
        .bind(i32::try_from(a.output_tokens).unwrap_or(i32::MAX))
        .bind(i64::try_from(a.cost_micros).unwrap_or(i64::MAX))
        .bind(i64::try_from(a.latency_ms).unwrap_or(i64::MAX))
        .bind(&a.outcome)
        .bind(a.at)
        .execute(tx.conn())
        .await?;
    }
    Ok(())
}

/// A draft as stored.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DraftRow {
    pub id: Uuid,
    pub run_id: Uuid,
    pub agent_id: String,
    pub requested_by: String,
    pub proposal_index: i32,
    pub action_type: String,
    pub parameters: Value,
    pub rationale: String,
    pub diff: Value,
    pub touched: Value,
    pub classification: String,
    pub markings: Vec<String>,
    pub risk_class: String,
    pub status: DraftStatus,
    pub version: i32,
    #[serde(skip)]
    pub approval_ref: Option<String>,
    pub approved_version: Option<i32>,
    pub decided_by: Option<String>,
    pub decided_at: Option<DateTime<Utc>>,
    pub decision_comment: Option<String>,
    pub execution: Option<Value>,
    pub compensation: Option<Value>,
    pub error: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// A new draft (the dry-run diff already computed by the executor).
#[derive(Debug, Clone)]
pub struct NewDraft {
    pub run_id: Uuid,
    pub agent_id: String,
    pub requested_by: String,
    pub proposal_index: i32,
    pub action_type: String,
    pub parameters: Value,
    pub rationale: String,
    pub diff: Value,
    pub touched: BTreeMap<Uuid, i32>,
    pub classification: String,
    pub markings: BTreeSet<String>,
    pub risk_class: String,
}

fn touched_json(t: &BTreeMap<Uuid, i32>) -> Value {
    Value::Object(t.iter().map(|(k, v)| (k.to_string(), Value::from(*v))).collect())
}

/// Versions recorded in a draft's `touched` column.
pub fn touched_from(v: &Value) -> BTreeMap<Uuid, i32> {
    v.as_object()
        .map(|m| m.iter().filter_map(|(k, v)| Some((Uuid::parse_str(k).ok()?, i32::try_from(v.as_i64()?).ok()?))).collect())
        .unwrap_or_default()
}

/// Insert (idempotent on `(run_id, proposal_index)`): returns the draft id.
pub async fn insert_draft(tx: &mut TenantTx, d: &NewDraft) -> Result<Uuid, StoreError> {
    let id: Option<Uuid> = sqlx::query_scalar(
        "INSERT INTO axiom.agent_drafts (run_id, agent_id, requested_by, proposal_index, action_type, parameters, rationale, diff, touched,
             classification, markings, risk_class)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
         ON CONFLICT (tenant_id, run_id, proposal_index) DO NOTHING RETURNING id",
    )
    .bind(d.run_id)
    .bind(&d.agent_id)
    .bind(&d.requested_by)
    .bind(d.proposal_index)
    .bind(&d.action_type)
    .bind(&d.parameters)
    .bind(&d.rationale)
    .bind(&d.diff)
    .bind(touched_json(&d.touched))
    .bind(&d.classification)
    .bind(d.markings.iter().cloned().collect::<Vec<String>>())
    .bind(&d.risk_class)
    .fetch_optional(tx.conn())
    .await?;
    match id {
        Some(id) => Ok(id),
        None => Ok(sqlx::query_scalar("SELECT id FROM axiom.agent_drafts WHERE run_id = $1 AND proposal_index = $2")
            .bind(d.run_id)
            .bind(d.proposal_index)
            .fetch_one(tx.conn())
            .await?),
    }
}

const DRAFT_COLS: &str = "id, run_id, agent_id, requested_by, proposal_index, action_type, parameters, rationale, diff, touched, classification,
    markings, risk_class, status, version, approval_ref, approved_version, decided_by, decided_at, decision_comment, execution, compensation,
    error, created_at, updated_at";

fn draft_from(r: &sqlx::postgres::PgRow) -> Result<DraftRow, StoreError> {
    let status: String = r.try_get("status")?;
    Ok(DraftRow {
        id: r.try_get("id")?,
        run_id: r.try_get("run_id")?,
        agent_id: r.try_get("agent_id")?,
        requested_by: r.try_get("requested_by")?,
        proposal_index: r.try_get("proposal_index")?,
        action_type: r.try_get("action_type")?,
        parameters: r.try_get("parameters")?,
        rationale: r.try_get("rationale")?,
        diff: r.try_get("diff")?,
        touched: r.try_get("touched")?,
        classification: r.try_get("classification")?,
        markings: r.try_get("markings")?,
        risk_class: r.try_get("risk_class")?,
        status: DraftStatus::parse(&status).ok_or_else(|| StoreError::Corrupt("draft status".into()))?,
        version: r.try_get("version")?,
        approval_ref: r.try_get("approval_ref")?,
        approved_version: r.try_get("approved_version")?,
        decided_by: r.try_get("decided_by")?,
        decided_at: r.try_get("decided_at")?,
        decision_comment: r.try_get("decision_comment")?,
        execution: r.try_get("execution")?,
        compensation: r.try_get("compensation")?,
        error: r.try_get("error")?,
        created_at: r.try_get("created_at")?,
        updated_at: r.try_get("updated_at")?,
    })
}

/// One draft; `for_update` locks the row for the rest of the transaction.
pub async fn draft(tx: &mut TenantTx, id: Uuid, for_update: bool) -> Result<Option<DraftRow>, StoreError> {
    let sql = format!("SELECT {DRAFT_COLS} FROM axiom.agent_drafts WHERE id = $1{}", if for_update { " FOR UPDATE" } else { "" });
    let r = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(id).fetch_optional(tx.conn()).await?;
    r.as_ref().map(draft_from).transpose()
}

/// Drafts, newest first (callers filter by visibility).
pub async fn drafts(tx: &mut TenantTx, status: Option<DraftStatus>, run: Option<Uuid>, limit: i64) -> Result<Vec<DraftRow>, StoreError> {
    let sql = format!(
        "SELECT {DRAFT_COLS} FROM axiom.agent_drafts WHERE ($1::text IS NULL OR status = $1) AND ($2::uuid IS NULL OR run_id = $2)
         ORDER BY created_at DESC, id LIMIT $3"
    );
    let rows =
        sqlx::query(sqlx::AssertSqlSafe(sql)).bind(status.map(DraftStatus::as_str)).bind(run).bind(limit).fetch_all(tx.conn()).await?;
    rows.iter().map(draft_from).collect()
}

/// The labels a draft carries (recomputed from its parameters on every edit).
#[derive(Debug, Clone)]
pub struct DraftLabels<'a> {
    pub classification: &'a str,
    pub markings: &'a BTreeSet<String>,
    pub risk_class: &'a str,
}

/// Requester edit: new parameters / rationale / diff / touched objects and the labels
/// recomputed from them; version + 1; back to pending approval with any approval state reset.
/// The `agent_draft_guard` trigger refuses labels lower than the stored ones.
#[allow(clippy::too_many_arguments)]
pub async fn edit_draft(
    tx: &mut TenantTx,
    id: Uuid,
    expected_version: i32,
    parameters: &Value,
    rationale: &str,
    diff: &Value,
    touched: &BTreeMap<Uuid, i32>,
    labels: &DraftLabels<'_>,
) -> Result<i32, StoreError> {
    let v: Option<i32> = sqlx::query_scalar(
        "UPDATE axiom.agent_drafts SET parameters = $3, rationale = $4, diff = $5, touched = $6, classification = $7, markings = $8,
                risk_class = $9, status = 'pending_approval', version = version + 1, decided_by = NULL, decided_at = NULL,
                decision_comment = NULL, approval_ref = NULL, approved_version = NULL
         WHERE id = $1 AND version = $2 AND status IN ('pending_approval', 'changes_requested') RETURNING version",
    )
    .bind(id)
    .bind(expected_version)
    .bind(parameters)
    .bind(rationale)
    .bind(diff)
    .bind(touched_json(touched))
    .bind(labels.classification)
    .bind(labels.markings.iter().cloned().collect::<Vec<String>>())
    .bind(labels.risk_class)
    .fetch_optional(tx.conn())
    .await?;
    v.ok_or_else(|| StoreError::Conflict("the draft changed or is no longer editable".into()))
}

/// Reviewer decision. `approval_ref` is required for (and only for) approval.
pub async fn decide(
    tx: &mut TenantTx,
    id: Uuid,
    expected_version: i32,
    to: DraftStatus,
    reviewer: &str,
    comment: Option<&str>,
    approval_ref: Option<&str>,
) -> Result<(), StoreError> {
    let n = sqlx::query(
        "UPDATE axiom.agent_drafts SET status = $3, decided_by = $4, decided_at = now(), decision_comment = $5,
                approval_ref = $6, approved_version = CASE WHEN $3 = 'approved' THEN version END
         WHERE id = $1 AND version = $2",
    )
    .bind(id)
    .bind(expected_version)
    .bind(to.as_str())
    .bind(reviewer)
    .bind(comment)
    .bind(approval_ref)
    .execute(tx.conn())
    .await?
    .rows_affected();
    if n == 1 { Ok(()) } else { Err(StoreError::Conflict("the draft changed since it was reviewed".into())) }
}

/// Requester cancels.
pub async fn cancel(tx: &mut TenantTx, id: Uuid) -> Result<(), StoreError> {
    let n = sqlx::query(
        "UPDATE axiom.agent_drafts SET status = 'cancelled' WHERE id = $1 AND status IN ('pending_approval', 'changes_requested')",
    )
    .bind(id)
    .execute(tx.conn())
    .await?
    .rows_affected();
    if n == 1 { Ok(()) } else { Err(StoreError::Conflict("the draft is not open".into())) }
}

/// Execution outcome (worker; bound as the agent principal).
pub async fn finish(
    tx: &mut TenantTx,
    id: Uuid,
    status: DraftStatus,
    execution: Option<&Value>,
    compensation: Option<&Value>,
    error: Option<&str>,
) -> Result<(), StoreError> {
    sqlx::query("UPDATE axiom.agent_drafts SET status = $2, execution = $3, compensation = $4, error = $5 WHERE id = $1")
        .bind(id)
        .bind(status.as_str())
        .bind(execution)
        .bind(compensation)
        .bind(error.map(|e| e.chars().take(1000).collect::<String>()))
        .execute(tx.conn())
        .await?;
    Ok(())
}

/// Draft history (append-only events).
pub async fn draft_events(tx: &mut TenantTx, id: Uuid) -> Result<Vec<Value>, StoreError> {
    let rows = sqlx::query("SELECT event, actor, actor_kind, from_status, to_status, version, at FROM axiom.agent_draft_events WHERE draft_id = $1 ORDER BY seq")
        .bind(id)
        .fetch_all(tx.conn())
        .await?;
    rows.iter()
        .map(|r| -> Result<Value, StoreError> {
            let at: DateTime<Utc> = r.try_get("at")?;
            Ok(serde_json::json!({
                "event": r.try_get::<String, _>("event")?,
                "actor": r.try_get::<String, _>("actor")?,
                "actor_kind": r.try_get::<String, _>("actor_kind")?,
                "from": r.try_get::<Option<String>, _>("from_status")?,
                "to": r.try_get::<String, _>("to_status")?,
                "version": r.try_get::<i32, _>("version")?,
                "at": at,
            }))
        })
        .collect()
}
