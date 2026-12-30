//! Local stand-in for the shared `crates/contracts` types this workstream needs.
//!
//! AGENT_RULES "Contracts": shared interfaces (TenantId, Event envelope, ConnectorManifest, ...)
//! belong to `crates/contracts` (owner: axiom-int). That crate and `docs/integration/CONTRACTS.md`
//! were not on `main` (a1b73b5) when this was written, so this module mirrors only what M2 needs
//! and will be replaced by `axiom-contracts` re-exports when it merges. Nothing here is a new
//! shared definition:
//!
//! * `TenantId` is re-exported from `axiom-tenancy` (owner: King), not redefined.
//! * The outbox envelope is `axiom_events::EventEnvelope`, not redefined.
//! * `ConnectorManifest` is a typed *view* over the manifest document whose shape is defined
//!   by `schemas/connectors/manifest.schema.json`.

use serde::{Deserialize, Serialize};

pub use axiom_tenancy::TenantId;

/// Stable connector identifier, e.g. `gainsight`, `salesforce` (manifest `connector` field).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ConnectorId(String);

impl ConnectorId {
    pub fn new(id: impl Into<String>) -> Result<Self, crate::ConnectorError> {
        let id = id.into();
        let ok = !id.is_empty()
            && id.len() <= 64
            && id.starts_with(|c: char| c.is_ascii_lowercase())
            && id.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
        if ok { Ok(Self(id)) } else { Err(crate::ConnectorError::Config(format!("invalid connector id {id:?}"))) }
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// One configured connection of a connector inside one tenant (a tenant may connect two
/// Salesforce orgs). Opaque to the SDK.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ConnectionId(String);

impl ConnectionId {
    pub fn new(id: impl Into<String>) -> Result<Self, crate::ConnectorError> {
        let id = id.into();
        let ok = !id.is_empty() && id.len() <= 128 && id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
        if ok { Ok(Self(id)) } else { Err(crate::ConnectorError::Config("invalid connection id".into())) }
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Typed view of a validated capability manifest. Construct through
/// [`crate::manifest::ManifestValidator`], which validates against the JSON Schema first.
#[derive(Debug, Clone, PartialEq)]
pub struct ConnectorManifest {
    pub connector: ConnectorId,
    pub manifest_version: String,
    pub vendor: String,
    /// Always `read_only` (the schema pins it with `const`).
    pub default_mode: String,
    /// The full document, kept verbatim so no vendor detail is lost.
    pub document: serde_json::Value,
}

impl ConnectorManifest {
    /// Find an object entry by vendor API name (case-sensitive: `Company` != `company`).
    pub fn object(&self, api_name: &str) -> Option<&serde_json::Value> {
        self.document.get("objects")?.as_array()?.iter().find(|o| o.get("api_name").and_then(|v| v.as_str()) == Some(api_name))
    }

    /// Whether the manifest documents `op` (`create`/`update`/`delete`) as supported for `object`.
    pub fn documents_operation(&self, object: &str, op: &str) -> bool {
        self.object(object).and_then(|o| o.get(op)).and_then(|o| o.get("supported")).and_then(|v| v.as_bool()).unwrap_or(false)
    }
}
