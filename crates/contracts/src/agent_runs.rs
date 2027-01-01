//! Agent run history and refusal reason codes (Phase 2, M11; contracts 0.3.0).
//!
//! [`RefusalReasonCode`] strings are STABLE: once released a code is never renamed or reused.
//! New codes are additive (MINOR bump). Gateway error codes (`axiom_model_gateway::GatewayError::code`)
//! and agent run-status codes map onto these one-to-one where they overlap.

use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::decimal::Decimal;
use crate::ids::{PrincipalId, TenantId};
use crate::outcomes::OutcomeId;
use crate::workflow::WorkflowExecutionId;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(transparent)]
pub struct AgentRunId(pub Uuid);

/// Why an agent run, step or model call did not proceed. Stable wire codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RefusalReasonCode {
    /// Deterministic authorization denied the action.
    PolicyDenied,
    /// A recorded human approval is required and absent.
    ApprovalRequired,
    ApprovalRejected,
    KillSwitchEngaged,
    StepBudgetExceeded,
    TokenBudgetExceeded,
    TimeBudgetExceeded,
    CostBudgetExceeded,
    RateLimited,
    TenantDisabled,
    TenantNotConfigured,
    ProviderDisabled,
    ProviderUnavailable,
    ProviderError,
    NoEligibleModel,
    ConfigInvalid,
    ContentFiltered,
    PromptInjectionDetected,
    DataExfiltrationBlocked,
    ClassificationExceeded,
    ToolNotAllowed,
    InvalidToolArguments,
    ModelOutputInvalid,
    EvidenceInsufficient,
    ExternalWritesDisabled,
    CancelledByUser,
}

impl RefusalReasonCode {
    /// Every code, in declaration order.
    pub const ALL: [RefusalReasonCode; 26] = [
        RefusalReasonCode::PolicyDenied,
        RefusalReasonCode::ApprovalRequired,
        RefusalReasonCode::ApprovalRejected,
        RefusalReasonCode::KillSwitchEngaged,
        RefusalReasonCode::StepBudgetExceeded,
        RefusalReasonCode::TokenBudgetExceeded,
        RefusalReasonCode::TimeBudgetExceeded,
        RefusalReasonCode::CostBudgetExceeded,
        RefusalReasonCode::RateLimited,
        RefusalReasonCode::TenantDisabled,
        RefusalReasonCode::TenantNotConfigured,
        RefusalReasonCode::ProviderDisabled,
        RefusalReasonCode::ProviderUnavailable,
        RefusalReasonCode::ProviderError,
        RefusalReasonCode::NoEligibleModel,
        RefusalReasonCode::ConfigInvalid,
        RefusalReasonCode::ContentFiltered,
        RefusalReasonCode::PromptInjectionDetected,
        RefusalReasonCode::DataExfiltrationBlocked,
        RefusalReasonCode::ClassificationExceeded,
        RefusalReasonCode::ToolNotAllowed,
        RefusalReasonCode::InvalidToolArguments,
        RefusalReasonCode::ModelOutputInvalid,
        RefusalReasonCode::EvidenceInsufficient,
        RefusalReasonCode::ExternalWritesDisabled,
        RefusalReasonCode::CancelledByUser,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            RefusalReasonCode::PolicyDenied => "policy_denied",
            RefusalReasonCode::ApprovalRequired => "approval_required",
            RefusalReasonCode::ApprovalRejected => "approval_rejected",
            RefusalReasonCode::KillSwitchEngaged => "kill_switch_engaged",
            RefusalReasonCode::StepBudgetExceeded => "step_budget_exceeded",
            RefusalReasonCode::TokenBudgetExceeded => "token_budget_exceeded",
            RefusalReasonCode::TimeBudgetExceeded => "time_budget_exceeded",
            RefusalReasonCode::CostBudgetExceeded => "cost_budget_exceeded",
            RefusalReasonCode::RateLimited => "rate_limited",
            RefusalReasonCode::TenantDisabled => "tenant_disabled",
            RefusalReasonCode::TenantNotConfigured => "tenant_not_configured",
            RefusalReasonCode::ProviderDisabled => "provider_disabled",
            RefusalReasonCode::ProviderUnavailable => "provider_unavailable",
            RefusalReasonCode::ProviderError => "provider_error",
            RefusalReasonCode::NoEligibleModel => "no_eligible_model",
            RefusalReasonCode::ConfigInvalid => "config_invalid",
            RefusalReasonCode::ContentFiltered => "content_filtered",
            RefusalReasonCode::PromptInjectionDetected => "prompt_injection_detected",
            RefusalReasonCode::DataExfiltrationBlocked => "data_exfiltration_blocked",
            RefusalReasonCode::ClassificationExceeded => "classification_exceeded",
            RefusalReasonCode::ToolNotAllowed => "tool_not_allowed",
            RefusalReasonCode::InvalidToolArguments => "invalid_tool_arguments",
            RefusalReasonCode::ModelOutputInvalid => "model_output_invalid",
            RefusalReasonCode::EvidenceInsufficient => "evidence_insufficient",
            RefusalReasonCode::ExternalWritesDisabled => "external_writes_disabled",
            RefusalReasonCode::CancelledByUser => "cancelled_by_user",
        }
    }

    /// Maps a model-gateway error code (`GatewayError::code`) or an agent run-status code
    /// (`RunStatus::code`, prefix before `:`) onto a refusal code. `None` for non-refusals
    /// such as `completed`.
    pub fn from_runtime_code(code: &str) -> Option<RefusalReasonCode> {
        let head = code.split(':').next().unwrap_or(code);
        Some(match head {
            "config" => RefusalReasonCode::ConfigInvalid,
            "provider_disabled" => RefusalReasonCode::ProviderDisabled,
            "provider_unavailable" | "model_unavailable" => RefusalReasonCode::ProviderUnavailable,
            "provider_error" => RefusalReasonCode::ProviderError,
            "tenant_disabled" => RefusalReasonCode::TenantDisabled,
            "tenant_not_configured" => RefusalReasonCode::TenantNotConfigured,
            "no_eligible_model" => RefusalReasonCode::NoEligibleModel,
            "budget_exceeded" => RefusalReasonCode::CostBudgetExceeded,
            "rate_limited" => RefusalReasonCode::RateLimited,
            "step_budget_exceeded" => RefusalReasonCode::StepBudgetExceeded,
            "token_budget_exceeded" => RefusalReasonCode::TokenBudgetExceeded,
            "time_budget_exceeded" => RefusalReasonCode::TimeBudgetExceeded,
            "killed" => RefusalReasonCode::KillSwitchEngaged,
            other => return RefusalReasonCode::ALL.iter().copied().find(|c| c.as_str() == other),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AgentRunStatus {
    Queued,
    Running,
    AwaitingApproval,
    Completed,
    Refused,
    Failed,
    Cancelled,
}

impl AgentRunStatus {
    pub fn is_terminal(self) -> bool {
        matches!(self, AgentRunStatus::Completed | AgentRunStatus::Refused | AgentRunStatus::Failed | AgentRunStatus::Cancelled)
    }
}

/// One agent run, as listed by the runs API. Totals are exact; text is not carried.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AgentRun {
    pub id: AgentRunId,
    pub tenant_id: TenantId,
    pub agent_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_version: Option<String>,
    pub initiated_by: PrincipalId,
    /// The human the agent acts for (agents never act for themselves).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acting_for: Option<PrincipalId>,
    pub status: AgentRunStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refusal: Option<RefusalReasonCode>,
    /// Short, non-sensitive explanation shown to the user.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refusal_detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_execution_id: Option<WorkflowExecutionId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome_id: Option<OutcomeId>,
    pub steps: u32,
    pub model_calls: u32,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cost: Decimal,
    pub currency: String,
    /// Approval records the run executed under.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub approval_refs: Vec<String>,
    /// Evidence records verifying the run's effect.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_refs: Vec<String>,
    pub started_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cancel_requested_at: Option<DateTime<Utc>>,
}

impl AgentRun {
    pub fn validate(&self) -> Result<(), String> {
        if (self.status == AgentRunStatus::Refused) != self.refusal.is_some() {
            return Err("refusal is set exactly when status is refused".into());
        }
        if self.status.is_terminal() != self.finished_at.is_some() {
            return Err("finished_at is set exactly when the run is terminal".into());
        }
        if self.cost.is_negative() {
            return Err("cost must not be negative".into());
        }
        Ok(())
    }
}
