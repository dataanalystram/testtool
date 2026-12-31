//! Simulation (dry run): what a workflow WOULD do for a given trigger against current data,
//! without writing anything. Gating and conditions run exactly as for a real run; each action
//! step is dry-run by the M5 executor (`exec::dry_run`, read-only) and reports its diff;
//! approvals are assumed granted, waits elapsed. The caller must roll the transaction back.
//!
//! Information flow. Every result is computed over the WORKFLOW PRINCIPAL's view, so it is shown
//! only where the caller's own view covers it (`axiom_automation::gate::covers`):
//! * the trigger must be visible to the caller (otherwise `NotFound`: hidden == missing for them);
//! * unless the caller's gated scope covers the principal's gated scope (every object, field and
//!   payload value the condition and branches can read), NOTHING computed over it is returned:
//!   no condition or branch outcome, no step list, no refusal reason, no labels - only
//!   `result = "withheld"`. The same answer is given when the principal cannot see the trigger;
//! * an action step is reported only when every object its parameters reference and every object
//!   its dry run touches is fully visible to the caller (no redacted field); otherwise the step is
//!   `withheld` and the simulation stops there (no diff, risk class, classification or reason).
//!
//! Every call is logged in `axiom.automation_simulations` and audited, and the API rate-limits
//! simulations per principal from that log.

use std::collections::BTreeMap;
use std::sync::Arc;

use axiom_agents_store_pg::exec::{dry_run, load_objects};
use axiom_authorization::PolicySet;
use axiom_automation::definition::StepKind;
use axiom_automation::gate::covers;
use axiom_ontology::model::OntologyDefinition;
use axiom_ontology::security::SecurityContext;
use axiom_tenancy::TenantTx;
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::context::{OwnerState, RunContext};
use crate::worker::resolve_params;
use crate::{StoreError, class_str, triggers};

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SimStep {
    pub name: String,
    pub kind: String,
    /// `would_propose` | `would_be_refused` | `would_wait_for_approval` | `would_wait` |
    /// `would_notify` | `branch_then` | `branch_else`.
    pub outcome: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Simulation {
    pub workflow_id: String,
    pub version: i32,
    /// `None` when withheld.
    pub condition_holds: Option<bool>,
    pub steps: Vec<SimStep>,
    /// `would_succeed` | `would_fail` | `condition_false` | `withheld`.
    pub result: String,
    /// Drafts a real run would propose (each still needs a human approval).
    pub proposed_drafts: u32,
    /// Always 0: a simulation writes nothing.
    pub writes_performed: u32,
    /// Why results were withheld (they depend on data the caller cannot see).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub withheld: Option<String>,
}

const WITHHELD: &str = "the outcome depends on data you cannot see";

fn withheld(ctx: &RunContext) -> Simulation {
    Simulation {
        workflow_id: ctx.compiled.def.id.clone(),
        version: ctx.version.version,
        condition_holds: None,
        steps: vec![],
        result: "withheld".into(),
        proposed_drafts: 0,
        writes_performed: 0,
        withheld: Some(WITHHELD.into()),
    }
}

fn uuids(v: &Value, out: &mut Vec<Uuid>) {
    match v {
        Value::String(s) => {
            if let Ok(id) = Uuid::parse_str(s) {
                out.push(id);
            }
        }
        Value::Array(a) => a.iter().for_each(|x| uuids(x, out)),
        Value::Object(o) => o.values().for_each(|x| uuids(x, out)),
        _ => {}
    }
}

/// Every id is an object the caller sees with no redacted field.
async fn fully_visible(
    tx: &mut TenantTx,
    caller: &SecurityContext,
    def: Option<&OntologyDefinition>,
    ids: &[Uuid],
) -> Result<bool, StoreError> {
    if ids.is_empty() {
        return Ok(true);
    }
    let (_, seen) = load_objects(tx, caller, ids, false).await?;
    Ok(ids.iter().all(|id| seen.get(id).and_then(|o| caller.present(o, def)).is_some_and(|v| v.redacted_fields.is_empty())))
}

/// Simulate `ctx` for a trigger (`kind`, references as a run would store them).
pub async fn simulate(
    tx: &mut TenantTx,
    policy: Arc<PolicySet>,
    ctx: &RunContext,
    caller: &SecurityContext,
    kind: &str,
    trigger_ref: &Value,
    now: DateTime<Utc>,
) -> Result<Simulation, StoreError> {
    let tenant = tx.context().tenant_id().as_uuid();
    // The caller must see the trigger too (hidden == missing for them): gate it for the caller.
    let Some(mine) = triggers::scope_of(tx, ctx, caller, kind, trigger_ref).await? else { return Err(StoreError::NotFound) };
    // A real run would not start while the owner's authority is not fresh.
    let owner = ctx.owner_state(tx, now).await?;
    if owner != OwnerState::Fresh {
        return Err(StoreError::Conflict(format!("the workflow cannot run until its owner re-attests ({})", owner.reason())));
    }
    let sec = ctx.security(tenant, policy.clone(), now)?;
    let Some(mut scope) = triggers::scope_of(tx, ctx, &sec, kind, trigger_ref).await? else { return Ok(withheld(ctx)) };
    if !covers(&mine, &scope) {
        return Ok(withheld(ctx));
    }
    let def = &ctx.compiled.def;
    let holds = ctx.compiled.condition.as_ref().is_none_or(|c| c.holds(&scope));
    let mut sim = Simulation {
        workflow_id: def.id.clone(),
        version: ctx.version.version,
        condition_holds: Some(holds),
        steps: vec![],
        result: "would_succeed".into(),
        proposed_drafts: 0,
        writes_performed: 0,
        withheld: None,
    };
    if !holds {
        sim.result = "condition_false".into();
        return Ok(sim);
    }
    let mut done: BTreeMap<String, Value> = BTreeMap::new();
    let mut cur = def.steps.first().map(|s| s.name.clone());
    let mut guard = 0;
    while let Some(name) = cur.take() {
        guard += 1;
        if guard > def.steps.len() + 1 {
            break;
        }
        let Some(&idx) = ctx.compiled.index.get(&name) else { break };
        let spec = &def.steps[idx];
        scope["steps"] = json!(done);
        let mut next = def.successor(idx);
        let step = match &spec.kind {
            StepKind::Action { action_type, parameters, .. } => {
                let params = resolve_params(ctx, &name, parameters, &scope);
                let mut refs = vec![];
                uuids(&Value::Object(params.clone()), &mut refs);
                if !fully_visible(tx, caller, ctx.ontology.as_ref(), &refs).await? {
                    sim.steps.push(SimStep { name: name.clone(), kind: "action".into(), outcome: "withheld".into(), detail: None });
                    sim.result = "withheld".into();
                    sim.withheld = Some(WITHHELD.into());
                    break;
                }
                let subject = ctx.subject(tenant, Uuid::nil(), now, now)?;
                match dry_run(tx, &policy, &subject, &ctx.human, action_type, &params, now).await {
                    Ok(dr) => {
                        let ids: Vec<Uuid> = dr.touched.keys().copied().collect();
                        if !fully_visible(tx, caller, ctx.ontology.as_ref(), &ids).await? {
                            sim.steps.push(SimStep { name: name.clone(), kind: "action".into(), outcome: "withheld".into(), detail: None });
                            sim.result = "withheld".into();
                            sim.withheld = Some(WITHHELD.into());
                            break;
                        }
                        sim.proposed_drafts += 1;
                        SimStep {
                            name: name.clone(),
                            kind: "action".into(),
                            outcome: "would_propose".into(),
                            detail: Some(json!({"action_type": action_type, "diff": dr.plan.diff(), "risk_class": dr.risk_class,
                                "classification": class_str(dr.classification), "requires_approval": true})),
                        }
                    }
                    Err(StoreError::Database(m)) => return Err(StoreError::Database(m)),
                    Err(e) => {
                        sim.result = "would_fail".into();
                        next = None;
                        SimStep {
                            name: name.clone(),
                            kind: "action".into(),
                            outcome: "would_be_refused".into(),
                            detail: Some(json!({"reason": e.to_string()})),
                        }
                    }
                }
            }
            StepKind::Approval { summary, .. } => SimStep {
                name: name.clone(),
                kind: "approval".into(),
                outcome: "would_wait_for_approval".into(),
                detail: Some(json!({"summary": summary, "assumed": "approved"})),
            },
            StepKind::Wait { seconds } => {
                SimStep { name: name.clone(), kind: "wait".into(), outcome: "would_wait".into(), detail: Some(json!({"seconds": seconds})) }
            }
            StepKind::Notify { recipients, .. } => SimStep {
                name: name.clone(),
                kind: "notify".into(),
                outcome: "would_notify".into(),
                detail: Some(json!({"recipients": recipients, "channel": "in_app"})),
            },
            StepKind::Branch { then, otherwise, .. } => {
                let h = ctx.compiled.branches.get(&name).is_some_and(|e| e.holds(&scope));
                let t = if h { then } else { otherwise };
                next = if t == "end" { None } else { Some(t.clone()) };
                SimStep {
                    name: name.clone(),
                    kind: "branch".into(),
                    outcome: if h { "branch_then".into() } else { "branch_else".into() },
                    detail: Some(json!({"next": t})),
                }
            }
        };
        done.insert(name.clone(), json!({"status": "succeeded"}));
        sim.steps.push(step);
        cur = next;
    }
    Ok(sim)
}

/// Most simulations one principal may run per hour (all workflows of the tenant).
pub const SIMULATIONS_PER_HOUR: i64 = 30;

/// Simulations `principal` ran in the last hour (from the simulation log).
pub async fn recent(tx: &mut TenantTx, principal: &str) -> Result<i64, StoreError> {
    Ok(sqlx::query_scalar(
        "SELECT count(*) FROM axiom.automation_simulations WHERE principal_id = $1 AND at > clock_timestamp() - interval '1 hour'",
    )
    .bind(principal)
    .fetch_one(tx.conn())
    .await?)
}

/// Log one simulation for the bound principal (the database guard binds `principal`).
pub async fn record(tx: &mut TenantTx, workflow_id: &str, principal: &str) -> Result<(), StoreError> {
    sqlx::query("INSERT INTO axiom.automation_simulations (workflow_id, principal_id) VALUES ($1, $2)")
        .bind(workflow_id)
        .bind(principal)
        .execute(tx.conn())
        .await?;
    Ok(())
}
