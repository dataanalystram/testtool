//! API contract conventions shared by every HTTP surface.
//!
//! * Version negotiation: clients send `x-axiom-api-version: 1`; a missing header means the
//!   current version; an unsupported value is a 400 with code `unsupported_api_version`.
//! * Paths are prefixed `/api/v1`. Bodies are snake_case JSON; errors are RFC 9457
//!   ([`crate::ErrorResponse`]).
//! * `x-request-id` and `x-axiom-tenant` are defined by the API crate owned by King
//!   (`hardening/m0.1`); they are restated here so non-API crates share one spelling. A stated
//!   tenant must equal the token's tenant, otherwise the request is rejected.
//! * Mutating requests accept `idempotency-key`.
//! * Lists are cursor-paginated with [`Page`].

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub const API_VERSION_HEADER: &str = "x-axiom-api-version";
pub const REQUEST_ID_HEADER: &str = "x-request-id";
pub const TENANT_HEADER: &str = "x-axiom-tenant";
pub const IDEMPOTENCY_KEY_HEADER: &str = "idempotency-key";
pub const API_BASE_PATH: &str = "/api/v1";

/// Supported API versions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
pub enum ApiVersion {
    #[serde(rename = "1")]
    V1,
}

impl ApiVersion {
    pub const CURRENT: ApiVersion = ApiVersion::V1;

    /// Parse a header value; `None` for unsupported versions.
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim() {
            "1" => Some(ApiVersion::V1),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            ApiVersion::V1 => "1",
        }
    }
}

/// One page of a cursor-paginated list. `next_cursor` is opaque and bound to the tenant and
/// query that produced it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Page<T> {
    pub items: Vec<T>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}
