//! Error responses: RFC 9457 problem details (`application/problem+json`).
//! <https://www.rfc-editor.org/rfc/rfc9457>
//!
//! Security: `title`, `detail` and `errors` are shown to clients. They must never contain stack
//! traces, SQL, policy rule ids, other tenants' identifiers or secrets. Correlate with logs via
//! `correlation_id` (the `x-request-id` value).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::authz::{AuthzDecision, AuthzReason};

/// Media type of a problem details body.
pub const PROBLEM_JSON_CONTENT_TYPE: &str = "application/problem+json";

/// Stable machine-readable error codes (extension member `code`).
pub mod codes {
    pub const UNAUTHENTICATED: &str = "unauthenticated";
    pub const FORBIDDEN: &str = "forbidden";
    pub const APPROVAL_REQUIRED: &str = "approval_required";
    pub const TENANT_MISMATCH: &str = "tenant_mismatch";
    pub const NOT_FOUND: &str = "not_found";
    pub const CONFLICT: &str = "conflict";
    pub const VALIDATION_FAILED: &str = "validation_failed";
    pub const RATE_LIMITED: &str = "rate_limited";
    pub const UNSUPPORTED_API_VERSION: &str = "unsupported_api_version";
    pub const IDEMPOTENCY_KEY_REUSED: &str = "idempotency_key_reused";
    pub const DEPENDENCY_UNAVAILABLE: &str = "dependency_unavailable";
    pub const INTERNAL: &str = "internal";
}

fn about_blank() -> String {
    "about:blank".to_string()
}

/// One invalid input field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FieldError {
    /// JSON Pointer (RFC 6901) to the offending member, e.g. `/properties/0/api_name`.
    pub pointer: String,
    pub code: String,
    pub message: String,
}

/// RFC 9457 problem details with Axiom extension members `code`, `correlation_id`, `errors`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ErrorResponse {
    /// Problem type URI; `about:blank` when the HTTP status says it all.
    #[serde(rename = "type", default = "about_blank")]
    pub problem_type: String,
    pub title: String,
    pub status: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance: Option<String>,
    /// Stable machine-readable code (see [`codes`]).
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<FieldError>,
}

impl ErrorResponse {
    pub fn new(status: u16, code: impl Into<String>, title: impl Into<String>) -> Self {
        Self {
            problem_type: about_blank(),
            title: title.into(),
            status,
            detail: None,
            instance: None,
            code: code.into(),
            correlation_id: None,
            errors: Vec::new(),
        }
    }

    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    pub fn with_instance(mut self, instance: impl Into<String>) -> Self {
        self.instance = Some(instance.into());
        self
    }

    pub fn with_correlation_id(mut self, correlation_id: impl Into<String>) -> Self {
        self.correlation_id = Some(correlation_id.into());
        self
    }

    pub fn with_field_error(mut self, error: FieldError) -> Self {
        self.errors.push(error);
        self
    }

    /// 403 for a denied decision. Never includes matched rule ids or the precise deny reason,
    /// except that a missing approval is reported so the client can request one.
    pub fn forbidden(decision: &AuthzDecision) -> Self {
        if decision.reason == AuthzReason::ApprovalRequired {
            Self::new(403, codes::APPROVAL_REQUIRED, "Approval required")
        } else {
            Self::new(403, codes::FORBIDDEN, "Forbidden")
        }
    }
}
