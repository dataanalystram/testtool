//! Tenant, principal and entity identifiers.

use std::fmt;
use std::str::FromStr;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Tenant identifier. Wire format: a UUID string.
///
/// Wire-compatible with `axiom_tenancy::TenantId` (a serde newtype over `Uuid`). A tenant id
/// used for data access must come from a verified credential (`axiom-identity`), never from a
/// request body or header alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(transparent)]
pub struct TenantId(Uuid);

impl TenantId {
    pub const fn from_uuid(id: Uuid) -> Self {
        Self(id)
    }
    pub const fn as_uuid(&self) -> Uuid {
        self.0
    }
}

impl fmt::Display for TenantId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl FromStr for TenantId {
    type Err = uuid::Error;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Uuid::parse_str(s).map(Self)
    }
}

/// Stable identifier of a principal within its tenant (Keycloak `sub`, service account id,
/// agent registry id). Wire format: a string.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(transparent)]
pub struct PrincipalId(String);

impl PrincipalId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PrincipalId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Kind of principal. Same strings as `axiom_tenancy::ActorType` and (minus `system`)
/// `axiom_authorization::SubjectKind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum PrincipalKind {
    Human,
    Service,
    Agent,
    Workload,
    System,
}

impl PrincipalKind {
    pub fn as_str(self) -> &'static str {
        match self {
            PrincipalKind::Human => "human",
            PrincipalKind::Service => "service",
            PrincipalKind::Agent => "agent",
            PrincipalKind::Workload => "workload",
            PrincipalKind::System => "system",
        }
    }
}

impl From<axiom_authorization::SubjectKind> for PrincipalKind {
    fn from(k: axiom_authorization::SubjectKind) -> Self {
        match k {
            axiom_authorization::SubjectKind::Human => PrincipalKind::Human,
            axiom_authorization::SubjectKind::Service => PrincipalKind::Service,
            axiom_authorization::SubjectKind::Agent => PrincipalKind::Agent,
            axiom_authorization::SubjectKind::Workload => PrincipalKind::Workload,
        }
    }
}

/// Who is acting: an authenticated principal of one tenant, optionally acting for another
/// principal (an agent acting for a human). Built by the API layer from a verified token only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Principal {
    pub tenant_id: TenantId,
    pub id: PrincipalId,
    pub kind: PrincipalKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acting_for: Option<PrincipalId>,
}

/// Stable Axiom entity identifier. New ids are UUIDv7 (time-ordered); ids are never reused
/// and never derived from source-system ids (those are kept in [`SourceSystemRef`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(transparent)]
pub struct EntityId(Uuid);

impl EntityId {
    /// A new time-ordered UUIDv7 id.
    pub fn new_v7() -> Self {
        Self(Uuid::now_v7())
    }
    pub const fn from_uuid(id: Uuid) -> Self {
        Self(id)
    }
    pub const fn as_uuid(&self) -> Uuid {
        self.0
    }
    pub fn is_v7(&self) -> bool {
        self.0.get_version_num() == 7
    }
}

impl fmt::Display for EntityId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl FromStr for EntityId {
    type Err = uuid::Error;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Uuid::parse_str(s).map(Self)
    }
}

/// Identity of a record in a source system (connector), e.g. `salesforce` / `Account` / `001...`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
pub struct SourceSystemRef {
    /// Connector id as in the connector manifest (`^[a-z][a-z0-9_]*$`).
    pub system: String,
    /// Source object api name.
    pub object_type: String,
    /// The source system's own record id.
    pub external_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_version: Option<String>,
}

/// Reference to an Axiom entity with the source-system records it was resolved from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EntityRef {
    pub tenant_id: TenantId,
    pub entity_id: EntityId,
    /// Ontology object type api name.
    pub object_type: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_ids: Vec<SourceSystemRef>,
}
