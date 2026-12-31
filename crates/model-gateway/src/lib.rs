//! Axiom model gateway (M5): one provider-independent entry point for every model call.
//!
//! * [`types`] - provider-neutral chat / completion / embedding / tool-call types. Message content
//!   is a list of [`types::Segment`]s, each labelled server-side with the classification and
//!   markings of the data it came from.
//! * [`provider`] - the [`provider::ModelProvider`] trait. Hosted-vendor adapters are
//!   compile-time stubs in this milestone (configuration + capability discovery, every call
//!   refused); CI never calls a real provider and no credential is ever held in memory here.
//! * [`routing`] - policy-based routing: capability, model approval, data classification the
//!   model is approved for, data residency, tenant preference order = approved failover.
//! * [`budget`] - per-tenant daily token / cost budgets and per-minute rate limits.
//! * [`redact`] - segments above the session clearance or carrying a marking the session does
//!   not hold are withheld BEFORE routing; echoes of withheld text are scrubbed from responses.
//! * [`gateway`] - [`gateway::Gateway`] ties it together and returns hash-only
//!   [`gateway::GatewayAuditRecord`]s for every attempt and every refusal.
//! * `fake` (feature `test-impls`) - a deterministic provider for tests.
//!
//! The gateway never authorises anything: whether an agent may call a model at all is decided
//! by the agent runtime with `axiom-authorization`; the gateway only enforces data handling.

pub mod budget;
pub mod gateway;
pub mod provider;
pub mod redact;
pub mod routing;
pub mod types;

#[cfg(any(test, feature = "test-impls"))]
pub mod fake;

pub use gateway::{CallContext, Gateway, GatewayAuditRecord, GatewayResult, TenantGatewayConfig};
pub use provider::{AdapterConfig, ModelProvider, ProviderKind, StubAdapter};
pub use routing::{ModelEntry, RoutingPolicy};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GatewayError {
    #[error("gateway configuration invalid: {0}")]
    Config(String),
    #[error("provider adapter {0} is a stub in this build (no live provider calls)")]
    ProviderDisabled(&'static str),
    #[error("provider unavailable: {0}")]
    Unavailable(String),
    #[error("provider error: {0}")]
    Provider(String),
    #[error("model calls are disabled for this tenant")]
    TenantDisabled,
    #[error("no model gateway configuration for this tenant")]
    TenantNotConfigured,
    #[error("no approved model satisfies capability, classification and residency")]
    NoEligibleModel,
    #[error("model budget exhausted ({0})")]
    BudgetExceeded(&'static str),
    #[error("model rate limit exceeded")]
    RateLimited,
}

impl GatewayError {
    /// Stable code for audit records and API errors.
    pub fn code(&self) -> &'static str {
        match self {
            GatewayError::Config(_) => "config",
            GatewayError::ProviderDisabled(_) => "provider_disabled",
            GatewayError::Unavailable(_) => "provider_unavailable",
            GatewayError::Provider(_) => "provider_error",
            GatewayError::TenantDisabled => "tenant_disabled",
            GatewayError::TenantNotConfigured => "tenant_not_configured",
            GatewayError::NoEligibleModel => "no_eligible_model",
            GatewayError::BudgetExceeded(_) => "budget_exceeded",
            GatewayError::RateLimited => "rate_limited",
        }
    }
    /// Whether the next approved model may be tried. Only availability failures fail over;
    /// a provider that answered with an error is not retried elsewhere (no silent re-send of
    /// data to a second provider for a request the first one rejected).
    pub fn failover_allowed(&self) -> bool {
        matches!(self, GatewayError::ProviderDisabled(_) | GatewayError::Unavailable(_))
    }
}

#[cfg(test)]
mod tests;
