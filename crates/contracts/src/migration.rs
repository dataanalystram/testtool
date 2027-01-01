//! Implementation and migration plan contracts (Phase 2, M12; contracts 0.3.0). A plan is an
//! ordered, dependency-checked list of steps. External writes are disabled by default: a plan
//! with an external-write step is invalid unless the plan explicitly enables them, and even then
//! each step is separately authorised and approved at execution time.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::ids::{PrincipalId, TenantId};
use crate::workflow::StepStatus;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(transparent)]
pub struct MigrationPlanId(pub Uuid);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MigrationPlanState {
    Draft,
    DryRunPassed,
    Approved,
    Executing,
    Completed,
    Failed,
    RolledBack,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MigrationStepKind {
    Discover,
    Compare,
    Map,
    Transform,
    Load,
    Reconcile,
    Validate,
    Verify,
    Rollback,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MigrationStep {
    pub id: Uuid,
    pub kind: MigrationStepKind,
    pub name: String,
    #[serde(default)]
    pub depends_on: Vec<Uuid>,
    /// True when the step writes to a system outside Axiom.
    #[serde(default)]
    pub external_write: bool,
    /// Step id that undoes this one, when it changes data.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollback_step: Option<Uuid>,
    pub status: StepStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MigrationPlan {
    pub id: MigrationPlanId,
    pub tenant_id: TenantId,
    pub name: String,
    pub source_system: String,
    pub target_system: String,
    pub state: MigrationPlanState,
    pub steps: Vec<MigrationStep>,
    /// Off by default (directive: external writes remain disabled by default).
    #[serde(default)]
    pub external_writes_enabled: bool,
    pub created_by: PrincipalId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_by: Option<PrincipalId>,
    pub created_at: DateTime<Utc>,
}

impl MigrationPlan {
    /// Step ids in a dependency-respecting order (Kahn's algorithm, ties by declaration order).
    /// Errors on unknown dependencies, duplicate ids or cycles.
    pub fn execution_order(&self) -> Result<Vec<Uuid>, String> {
        let mut pos = BTreeMap::new();
        for (i, s) in self.steps.iter().enumerate() {
            if pos.insert(s.id, i).is_some() {
                return Err(format!("duplicate step id {}", s.id));
            }
        }
        let mut indegree = vec![0usize; self.steps.len()];
        for (i, s) in self.steps.iter().enumerate() {
            for d in &s.depends_on {
                if !pos.contains_key(d) {
                    return Err(format!("step {} depends on unknown step {d}", s.id));
                }
                indegree[i] += 1;
            }
        }
        let mut done = BTreeSet::new();
        let mut order = Vec::with_capacity(self.steps.len());
        while order.len() < self.steps.len() {
            let next = (0..self.steps.len()).find(|&i| !done.contains(&i) && indegree[i] == 0);
            let Some(i) = next else {
                return Err("dependency cycle between steps".into());
            };
            done.insert(i);
            order.push(self.steps[i].id);
            for (j, s) in self.steps.iter().enumerate() {
                if !done.contains(&j) && s.depends_on.contains(&self.steps[i].id) {
                    indegree[j] -= 1;
                }
            }
        }
        Ok(order)
    }

    /// Shape check: valid order, external writes only when enabled, an approved plan names an
    /// approver who is not its creator, and rollback steps exist.
    pub fn validate(&self) -> Result<(), String> {
        self.execution_order()?;
        if !self.external_writes_enabled && self.steps.iter().any(|s| s.external_write) {
            return Err("plan has an external-write step but external writes are disabled".into());
        }
        let ids: BTreeSet<Uuid> = self.steps.iter().map(|s| s.id).collect();
        for s in &self.steps {
            if let Some(r) = s.rollback_step
                && !ids.contains(&r)
            {
                return Err(format!("step {} names unknown rollback step {r}", s.id));
            }
        }
        let needs_approver = matches!(
            self.state,
            MigrationPlanState::Approved | MigrationPlanState::Executing | MigrationPlanState::Completed
        );
        if needs_approver {
            match &self.approved_by {
                None => return Err("an approved plan needs approved_by".into()),
                Some(a) if a == &self.created_by => return Err("the creator cannot approve their own plan".into()),
                Some(_) => {}
            }
        }
        Ok(())
    }
}
