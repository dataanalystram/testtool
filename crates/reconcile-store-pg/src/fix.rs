//! Fix proposals: a finding's fix template becomes an M5 DRAFT, never a write.
//!
//! The draft is proposed for the rule's executor agent (an M5 registry entry whose profile is the
//! narrow grant) acting FOR the requesting person, dry-run by the M5 governed executor
//! (`exec::dry_run`: the plan, its labels and whether the session could execute it once a human
//! approves), and stored pending approval with `requested_by` = the person. The M5 review route
//! then requires a DIFFERENT MFA-authenticated human to approve it, and the M5 worker executes it
//! under a single-use permit. Writes to external (target) systems do not exist.

use axiom_agents::definition::{HumanSnapshot, session};
use axiom_agents_store_pg::exec::dry_run;
use axiom_agents_store_pg::registry;
use axiom_agents_store_pg::store::{self as astore, NewDraft};
use axiom_authorization::PolicySet;
use axiom_authorization::resource_types::AGENT_DRAFT;
use axiom_events::{NewEvent, enqueue};
use axiom_reconcile::engine::Finding;
use axiom_reconcile::rule::ReconcileRule;
use axiom_tenancy::TenantTx;
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use std::sync::Arc;
use uuid::Uuid;

use crate::{StoreError, class_str};

/// The draft created by (or already recorded for) one person's proposal for one finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proposed {
    pub draft_id: Uuid,
    pub created: bool,
    pub risk_class: Option<String>,
}

/// An existing proposal of `requester` for `finding`.
pub async fn existing(tx: &mut TenantTx, finding: Uuid, requester: &str) -> Result<Option<Uuid>, StoreError> {
    Ok(sqlx::query_scalar("SELECT draft_id FROM axiom.reconcile_fix_proposals WHERE finding_id = $1 AND requested_by = $2")
        .bind(finding)
        .bind(requester)
        .fetch_optional(tx.conn())
        .await?)
}

/// Propose the rule's fix for `finding` (stored id `finding_id`) as an M5 draft for `human`.
#[allow(clippy::too_many_arguments)]
pub async fn propose(
    tx: &mut TenantTx,
    policy: &Arc<PolicySet>,
    tenant: Uuid,
    rule: &ReconcileRule,
    finding_id: Uuid,
    finding: &Finding,
    human: &HumanSnapshot,
    now: DateTime<Utc>,
) -> Result<Proposed, StoreError> {
    if let Some(d) = existing(tx, finding_id, &human.id).await? {
        return Ok(Proposed { draft_id: d, created: false, risk_class: None });
    }
    let fix = rule.fix.as_ref().ok_or_else(|| StoreError::Conflict("the rule has no fix template".into()))?;
    let params = axiom_reconcile::engine::fix_parameters(&fix.parameters, finding).map_err(StoreError::Invalid)?;
    let agent = registry::current(tx, &fix.executor_agent)
        .await?
        .ok_or_else(|| StoreError::Conflict("the rule's executor agent is not registered".into()))?;
    if !agent.def.allowed_actions.iter().any(|a| a == &fix.action_type) {
        return Err(StoreError::Forbidden("the action is not on the executor agent's allowlist".into()));
    }
    let task = format!("reconcile {} finding {}", rule.id, finding.finding_key);
    let agent_run = astore::create_run(tx, &agent.def.agent_id, agent.version, human, &task).await?;
    let started: DateTime<Utc> =
        sqlx::query_scalar("SELECT created_at FROM axiom.agent_runs WHERE id = $1").bind(agent_run).fetch_one(tx.conn()).await?;
    let subject = session(&agent.def, &agent.action_needs, tenant, agent_run, human, started)
        .subject(now)
        .map_err(|e| StoreError::Forbidden(format!("agent session refused: {e}")))?;
    let dr = dry_run(tx, policy, &subject, human, &fix.action_type, &params, now).await?;
    let nd = NewDraft {
        run_id: agent_run,
        agent_id: agent.def.agent_id.clone(),
        requested_by: human.id.clone(),
        proposal_index: 0,
        action_type: fix.action_type.clone(),
        parameters: Value::Object(params),
        rationale: format!(
            "Reconciliation rule '{}' finding {} ({}): FACT comparison of stored values.",
            rule.name,
            finding.finding_key,
            finding.kind.as_str()
        ),
        diff: dr.plan.diff(),
        touched: dr.touched.clone(),
        classification: class_str(dr.classification).to_string(),
        markings: dr.markings.clone(),
        risk_class: dr.risk_class.to_string(),
    };
    let draft = astore::insert_draft(tx, &nd).await?;
    astore::set_run_status(tx, agent_run, "completed", Some("reconcile_fix"), Some(&task), 0).await?;
    enqueue(
        tx,
        &NewEvent {
            aggregate_type: AGENT_DRAFT.into(),
            aggregate_id: draft,
            event_type: "agent.draft.proposed".into(),
            payload: json!({"draft_id": draft, "run_id": agent_run, "agent_id": agent.def.agent_id, "action_type": fix.action_type,
                "risk_class": dr.risk_class, "reconcile_finding_id": finding_id, "reconcile_rule_id": rule.id}),
            idempotency_key: format!("agent-draft-{draft}"),
        },
    )
    .await
    .map_err(|e| StoreError::Database(e.to_string()))?;
    sqlx::query("INSERT INTO axiom.reconcile_fix_proposals (finding_id, requested_by, draft_id) VALUES ($1, $2, $3)")
        .bind(finding_id)
        .bind(&human.id)
        .bind(draft)
        .execute(tx.conn())
        .await?;
    Ok(Proposed { draft_id: draft, created: true, risk_class: Some(dr.risk_class.to_string()) })
}
