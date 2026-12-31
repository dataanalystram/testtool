//! SDK-local identifiers. Shared identifiers (`TenantId`, `SourceSystemRef`, `EntityId`) come
//! from `axiom-contracts`; `ConnectionId` is internal to connector execution and is not a
//! cross-workstream type.

use serde::{Deserialize, Serialize};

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
