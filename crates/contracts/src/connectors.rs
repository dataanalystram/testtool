//! Connector capability manifest. Mirrors `schemas/connectors/manifest.schema.json` (directive
//! §10): every capability states its verification status and an official source; read-only is
//! the default and write capabilities stay disabled until a tenant grants them explicitly.
//! Unknown fields are rejected, as in the JSON Schema (`additionalProperties: false`).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Verification {
    /// Read on the official documentation page cited.
    Verified,
    /// Seen in a search excerpt; the page was not opened.
    ExcerptOnly,
    /// An assumption.
    Unverified,
    NotSupported,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SourceRef {
    pub url: String,
    /// ISO date (YYYY-MM-DD) the source was reviewed.
    pub reviewed: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Operation {
    pub supported: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// Path template relative to the tenant base URL. Never invented: absent if not documented.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_records_per_call: Option<u32>,
    /// Defaults to true when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requires_write_grant: Option<bool>,
    pub verification: Verification,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<SourceRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub enum RateLimitWindow {
    #[serde(rename = "second")]
    Second,
    #[serde(rename = "10_seconds")]
    TenSeconds,
    #[serde(rename = "minute")]
    Minute,
    #[serde(rename = "5_minutes")]
    FiveMinutes,
    #[serde(rename = "hour")]
    Hour,
    #[serde(rename = "day")]
    Day,
    #[serde(rename = "24h_rolling")]
    Rolling24h,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RateLimitAlgorithm {
    FixedWindow,
    SlidingWindow,
    TokenBucket,
    Points,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RateLimit {
    /// e.g. sync, bulk, search, per-app, per-org.
    pub scope: String,
    pub limit: u64,
    pub window: RateLimitWindow,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<RateLimitAlgorithm>,
    pub verification: Verification,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<SourceRef>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ApiVersionStatus {
    Current,
    Supported,
    Deprecated,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ConnectorApiVersion {
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<ApiVersionStatus>,
    pub verification: Verification,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<SourceRef>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuthMethodKind {
    ApiKeyHeader,
    Oauth2AuthorizationCode,
    Oauth2ClientCredentials,
    Oauth2JwtBearer,
    PrivateAppToken,
    Basic,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthMethod {
    pub method: AuthMethodKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    pub verification: Verification,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<SourceRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_notes: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PermissionMode {
    Read,
    Write,
    Admin,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RequiredPermission {
    pub permission: String,
    pub mode: PermissionMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification: Option<Verification>,
}

/// The only allowed default mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DefaultMode {
    ReadOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SchemaDiscovery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub objects: Option<Operation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub properties: Option<Operation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub associations: Option<Operation>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ObjectKind {
    Standard,
    Custom,
    System,
    Derived,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ConnectorObject {
    pub api_name: String,
    pub display_name: String,
    pub kind: ObjectKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_id: Option<String>,
    /// Relative path to the vendor-specific JSON Schema.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_schema: Option<String>,
    /// Axiom canonical entity ids this object can map to.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub canonical_mapping: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read: Option<Operation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<Operation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub create: Option<Operation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update: Option<Operation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delete: Option<Operation>,
    pub verification: Verification,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<SourceRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ConfigurationOperation {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<Operation>,
    pub verification: Verification,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PaginationStyle {
    OffsetLimit,
    PageNumber,
    Cursor,
    NextUrl,
    Token,
    #[serde(rename = "none")]
    NoPagination,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Pagination {
    pub style: PaginationStyle,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_page_size: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applies_to: Option<String>,
    pub verification: Verification,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<SourceRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Webhooks {
    pub supported: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub events: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    pub verification: Verification,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<SourceRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum IncrementalStrategy {
    ModifiedSinceFilter,
    ChangeFeed,
    CdcEvents,
    DeltaToken,
    FullRefreshOnly,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IncrementalSync {
    pub strategy: IncrementalStrategy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor_field: Option<String>,
    pub verification: Verification,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<SourceRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DeletionStrategy {
    DeletedRecordsApi,
    TombstoneEvents,
    SoftDeleteFlag,
    ReconcileFullScan,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeletionHandling {
    pub strategy: DeletionStrategy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention_days: Option<u32>,
    pub verification: Verification,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<SourceRef>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BackoffKind {
    ExponentialJitter,
    RetryAfterHeader,
    Fixed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RetryPolicy {
    pub retry_on: Vec<String>,
    pub max_attempts: u32,
    pub backoff: BackoffKind,
    /// Defaults to true when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub respect_retry_after: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Idempotency {
    pub native: bool,
    /// e.g. Idempotency-Key header, external reference id, upsert by external key.
    pub strategy: String,
    pub verification: Verification,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<SourceRef>,
}

/// One manifest per connector and API version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ConnectorManifest {
    /// Semver `x.y.z`.
    pub manifest_version: String,
    /// `^[a-z][a-z0-9_]*$`.
    pub connector: String,
    pub vendor: String,
    pub api_versions: Vec<ConnectorApiVersion>,
    pub auth: Vec<AuthMethod>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_permissions: Vec<RequiredPermission>,
    pub default_mode: DefaultMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_discovery: Option<SchemaDiscovery>,
    pub objects: Vec<ConnectorObject>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub configuration_operations: Vec<ConfigurationOperation>,
    pub pagination: Vec<Pagination>,
    pub rate_limits: Vec<RateLimit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webhooks: Option<Webhooks>,
    pub incremental_sync: IncrementalSync,
    pub deletion_handling: DeletionHandling,
    pub retry_policy: RetryPolicy,
    pub idempotency: Idempotency,
    pub known_limitations: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_variation: Option<String>,
    pub sources: Vec<SourceRef>,
    /// ISO date (YYYY-MM-DD) of the last review.
    pub reviewed: String,
}

fn is_semver(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 3 && parts.iter().all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
}

fn is_connector_id(s: &str) -> bool {
    let mut chars = s.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_lowercase()) && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

impl ConnectorManifest {
    /// Structural rules the JSON Schema expresses beyond types, plus the write-grant rule:
    /// a supported write operation (create/update/delete) may not opt out of the tenant grant.
    pub fn validate(&self) -> Result<(), Vec<String>> {
        let mut errors = Vec::new();
        if !is_semver(&self.manifest_version) {
            errors.push(format!("manifest_version {:?} is not x.y.z", self.manifest_version));
        }
        if !is_connector_id(&self.connector) {
            errors.push(format!("connector {:?} does not match ^[a-z][a-z0-9_]*$", self.connector));
        }
        if self.api_versions.is_empty() {
            errors.push("api_versions must not be empty".into());
        }
        if self.auth.is_empty() {
            errors.push("auth must not be empty".into());
        }
        if self.sources.is_empty() {
            errors.push("sources must not be empty".into());
        }
        for o in &self.objects {
            for (name, op) in [("create", &o.create), ("update", &o.update), ("delete", &o.delete)] {
                if let Some(op) = op
                    && op.supported
                    && op.requires_write_grant == Some(false)
                {
                    errors.push(format!("{}.{name} is a write operation and must require a tenant write grant", o.api_name));
                }
            }
        }
        if errors.is_empty() { Ok(()) } else { Err(errors) }
    }
}
