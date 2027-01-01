//! Workflow-to-outcome binding (Phase 2, M11/M12; contracts 0.3.0). A workflow declares which
//! outcome metric it is expected to move and how the effect is verified, so the value ledger can
//! attribute verified results to executed work. A binding never changes an outcome's status.

use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::decimal::Decimal;
use crate::ids::{PrincipalId, TenantId};
use crate::outcomes::{MetricDirection, MetricId, OutcomeId};

/// How an attributed effect is verified before it counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum VerificationMethod {
    /// A passing evidence record produced by the execution.
    EvidenceRecord,
    /// A metric observation inside the attribution window.
    MetricObservation,
    /// A named human attests the result (recorded, audited).
    HumanAttestation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WorkflowOutcomeBinding {
    pub tenant_id: TenantId,
    /// Workflow definition key (as in `WorkflowExecution::workflow`) or agent id.
    pub workflow: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_version: Option<String>,
    pub outcome_id: OutcomeId,
    pub metric_id: MetricId,
    pub expected_direction: MetricDirection,
    /// Expected effect per execution in the metric's unit, if estimated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_effect: Option<Decimal>,
    /// Days after execution an observation may be attributed (1..=365).
    pub attribution_window_days: u16,
    pub verification: VerificationMethod,
    pub declared_by: PrincipalId,
    pub declared_at: DateTime<Utc>,
}

impl WorkflowOutcomeBinding {
    pub fn validate(&self) -> Result<(), String> {
        if !(1..=365).contains(&self.attribution_window_days) {
            return Err("attribution_window_days must be 1..=365".into());
        }
        if self.workflow.trim().is_empty() {
            return Err("workflow must not be empty".into());
        }
        Ok(())
    }
}
