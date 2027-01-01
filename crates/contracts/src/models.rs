//! Model provider and model call contracts (Phase 2, M11; contracts 0.3.0). A model provider is
//! configuration; a model call is the metered record of one request through the model gateway.
//! Model output never authorises anything: authorization stays deterministic (ADR-004).

use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::agent_runs::{AgentRunId, RefusalReasonCode};
use crate::decimal::Decimal;
use crate::ids::TenantId;

/// Where inference runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ModelHosting {
    /// Inside the deployment boundary (e.g. Ollama, llama.cpp server).
    Local,
    /// A hosted commercial API reached over the network.
    Hosted,
    /// Deterministic test double; refused by configuration in staging and production.
    Fake,
}

/// API dialect the adapter speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ModelApiKind {
    Ollama,
    LlamaCpp,
    OpenaiCompatible,
    Anthropic,
    Fake,
}

/// A configured model provider. Credentials are referenced by secret name, never carried.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ModelProvider {
    /// `^[a-z][a-z0-9_-]*$`, unique per deployment.
    pub id: String,
    pub display_name: String,
    pub hosting: ModelHosting,
    pub api: ModelApiKind,
    /// Disabled by default; enabling a hosted provider is a configuration change, audited.
    #[serde(default)]
    pub enabled: bool,
    /// Models this provider may serve (registry names).
    #[serde(default)]
    pub models: Vec<String>,
    /// Name of the secret holding the credential (secret manager reference), if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_ref: Option<String>,
    /// Region / residency label the provider processes data in, if declared.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_residency: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ModelCallStatus {
    Succeeded,
    Failed,
    Refused,
    Cancelled,
}

/// Metered record of one model call. No prompt or completion text: references only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ModelCall {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub provider_id: String,
    pub model: String,
    /// What the call was for (`agent_step`, `embedding`, `classification`, ...).
    pub purpose: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_run_id: Option<AgentRunId>,
    pub input_tokens: u32,
    pub output_tokens: u32,
    /// Exact cost of this call; `0.000000` for local and fake providers.
    pub cost: Decimal,
    /// ISO 4217 alphabetic code of `cost`.
    pub currency: String,
    pub latency_ms: u32,
    pub status: ModelCallStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refusal: Option<RefusalReasonCode>,
    pub started_at: DateTime<Utc>,
}

impl ModelCall {
    pub fn total_tokens(&self) -> u64 {
        u64::from(self.input_tokens) + u64::from(self.output_tokens)
    }

    /// A refused call carries a reason code; only a refused call does.
    pub fn validate(&self) -> Result<(), String> {
        if (self.status == ModelCallStatus::Refused) != self.refusal.is_some() {
            return Err("refusal is set exactly when status is refused".into());
        }
        if self.cost.is_negative() {
            return Err("cost must not be negative".into());
        }
        if self.currency.len() != 3 || !self.currency.bytes().all(|b| b.is_ascii_uppercase()) {
            return Err("currency must be an ISO 4217 alphabetic code".into());
        }
        Ok(())
    }
}
