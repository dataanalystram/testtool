//! Simulation (dry run): what a workflow WOULD do for a given trigger against current data,
//! without writing anything. Gating and conditions run exactly as for a real run; each action
//! step is dry-run by the M5 executor (`exec::dry_run`, read-only) and reports its diff;
//! approvals are assumed granted, waits elapsed. The caller must roll the transaction back.
//!
//! Information flow: the trigger must be visible to BOTH the workflow's principal and the
//! caller (otherwise `NotFound`: hidden == missing), and a step's diff is shown only when every
//! object it touches is visible to the caller with all the fields the diff names; otherwise the
//! diff is withheld.

use std::collections::BTreeMap;
use std::sync::Arc;

use axiom_agents_store_pg::exec::{dry_run, load_objects};
use axiom_authorization::PolicySet;
use axiom_automation::definition::StepKind;
use axiom_ontology::security::SecurityContext;
use axiom_tenancy::TenantTx;
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::context::RunContext;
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
    pub condition_holds: bool,
    pub steps: Vec<SimStep>,
    /// `would_succeed` | `would_fail` | `condition_false`.
    pub result: String,
    /// Drafts a real run would propose (each still needs a human approval).
    pub proposed_drafts: u32,
    /// Always 0: a simulation writes nothing.
    pub writes_performed: u32,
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
    if triggers::scope_of(tx, ctx, caller, kind, trigger_ref).await?.is_none() {
        return Err(StoreError::NotFound);
    }
    let sec = ctx.security(tenant, policy.clone(), now)?;
    let Some(mut scope) = triggers::scope_of(tx, ctx, &sec, kind, trigger_ref).await? else { return Err(StoreError::NotFound) };
    let def = &ctx.compiled.def;
    let holds = ctx.compiled.condition.as_ref().is_none_or(|c| c.holds(&scope));
    let mut sim = Simulation {
        workflow_id: def.id.clone(),
        version: ctx.version.version,
        condition_holds: holds,
        steps: vec![],
        result: "would_succeed".into(),
        proposed_drafts: 0,
        writes_performed: 0,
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
                let subject = ctx.subject(tenant, Uuid::nil(), now, now)?;
                match dry_run(tx, &policy, &subject, &ctx.human, action_type, &params, now).await {
                    Ok(dr) => {
                        sim.proposed_drafts += 1;
                        let ids: Vec<Uuid> = dr.touched.keys().copied().collect();
                        let (_, seen) = load_objects(tx, caller, &ids, false).await?;
                        let fully_visible = ids.iter().all(|id| {
                            seen.get(id)
                                .and_then(|o| caller.present(o, ctx.ontology.as_ref()))
                                .is_some_and(|v| v.redacted_fields.is_empty())
                        });
                        let diff = if fully_visible { dr.plan.diff() } else { json!("withheld: touches data you cannot see") };
                        SimStep {
                            name: name.clone(),
                            kind: "action".into(),
                            outcome: "would_propose".into(),
                            detail: Some(json!({"action_type": action_type, "diff": diff, "risk_class": dr.risk_class,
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
