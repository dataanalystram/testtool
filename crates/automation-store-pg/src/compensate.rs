//! Compensation chaining: roll back a failed or cancelled run's EXECUTED action steps in reverse
//! order, each through the M5 compensation path (`exec::apply_compensation`: every inverse edit
//! is loaded through the compensating human's security context, authorised for that human
//! against the objects' current labels, version-checked and validated against the current
//! ontology). All steps or none: any refusal rolls the whole chain back. `tx` must be bound to
//! an MFA-authenticated human who is not the workflow owner (the M5 draft trigger refuses the
//! requester; the run trigger refuses a non-MFA principal).

use std::sync::Arc;

use axiom_agents::drafts::DraftStatus;
use axiom_agents::executor::Compensation;
use axiom_agents::policy::ONTOLOGY_ACTION;
use axiom_agents_store_pg::exec::apply_compensation;
use axiom_agents_store_pg::store as astore;
use axiom_audit::{AuditEvent, Decision as AuditDecision, Outcome, append};
use axiom_authorization::{PolicySet, Subject};
use axiom_automation::runtime::{RunStatus, StepStatus};
use axiom_tenancy::TenantTx;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::StoreError;
use crate::runs::{self, StepUpdate};
use crate::worker::RUN_RESOURCE;

/// Compensate every executed action step of `run` (newest first). Returns the compensated
/// draft ids.
pub async fn compensate_run(
    tx: &mut TenantTx,
    policy: &Arc<PolicySet>,
    human: &Subject,
    run_id: Uuid,
    now: DateTime<Utc>,
) -> Result<Vec<Uuid>, StoreError> {
    let run = runs::get(tx, run_id, true).await?.ok_or(StoreError::NotFound)?;
    if !matches!(run.status, RunStatus::Failed | RunStatus::Cancelled | RunStatus::Compensating) {
        return Err(StoreError::Conflict(format!("a {} run cannot be compensated", run.status.as_str())));
    }
    let mut steps: Vec<_> = runs::steps(tx, run_id)
        .await?
        .into_iter()
        .filter(|s| s.kind == "action" && s.status == StepStatus::Succeeded && s.draft_id.is_some())
        .collect();
    if steps.is_empty() {
        return Err(StoreError::Conflict("the run has no executed step to compensate".into()));
    }
    steps.sort_by_key(|s| std::cmp::Reverse(s.seq));
    let mut done = vec![];
    for s in steps {
        let Some(draft_id) = s.draft_id else { continue };
        let d = astore::draft(tx, draft_id, true).await?.ok_or(StoreError::NotFound)?;
        if d.status == DraftStatus::Executed {
            let comps: Vec<Compensation> = d.compensation.clone().map(serde_json::from_value).transpose()?.unwrap_or_default();
            apply_compensation(tx, policy, human, draft_id, &comps, now).await?;
            astore::finish(tx, draft_id, DraftStatus::Compensated, d.execution.as_ref(), d.compensation.as_ref(), None).await?;
            let ev = AuditEvent::new(ONTOLOGY_ACTION, Some(draft_id.to_string()), "compensate", AuditDecision::Allow, Outcome::Success)
                .policy(format!("workflow_run:{run_id}"))
                .result_state(serde_json::to_string(&comps).unwrap_or_default().as_bytes());
            append(tx, &ev).await?;
        } else if d.status != DraftStatus::Compensated {
            return Err(StoreError::Conflict(format!("draft of step {} is {}", s.name, d.status.as_str())));
        }
        runs::update_step(tx, run_id, &s.name, &StepUpdate { status: Some(StepStatus::Compensated), ..StepUpdate::default() }).await?;
        done.push(draft_id);
    }
    runs::set_status(tx, run_id, RunStatus::Compensated, None, Some("compensated"), None).await?;
    let ev = AuditEvent::new(RUN_RESOURCE, Some(run_id.to_string()), "compensate", AuditDecision::Allow, Outcome::Success)
        .policy(format!("drafts:{}", done.len()));
    append(tx, &ev).await?;
    Ok(done)
}
