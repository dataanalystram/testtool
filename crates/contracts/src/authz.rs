//! Authorization contracts: the wire form of requests, decisions and permit bindings.
//!
//! Semantics are owned by `axiom-authorization` (workstream A, King). Decisions are made only
//! by `axiom_authorization::authorize` / [`Enforcer::check`], from a `Subject` the API layer
//! builds out of a verified token. The types here describe an operation and carry a decision
//! (to audit, to an API response, to another service); they are never an input from which a
//! caller may compute its own decision. Roles, attributes, clearance and MFA are deliberately
//! absent from [`AuthzRequest`]: they come from the identity provider, not from callers.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::ids::{Principal, PrincipalId, PrincipalKind, TenantId};

/// The single enforcement API (owned by King). A `Permit` can only be obtained from
/// `Enforcer::check`; code that performs a protected operation must require one.
pub use axiom_authorization::{Enforcer, Permit};

/// Data classification, lowest to highest. Same strings and order as
/// `axiom_authorization::Classification`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Classification {
    Public,
    #[default]
    Internal,
    Confidential,
    Restricted,
}

impl From<axiom_authorization::Classification> for Classification {
    fn from(c: axiom_authorization::Classification) -> Self {
        match c {
            axiom_authorization::Classification::Public => Classification::Public,
            axiom_authorization::Classification::Internal => Classification::Internal,
            axiom_authorization::Classification::Confidential => Classification::Confidential,
            axiom_authorization::Classification::Restricted => Classification::Restricted,
        }
    }
}

impl From<Classification> for axiom_authorization::Classification {
    fn from(c: Classification) -> Self {
        match c {
            Classification::Public => axiom_authorization::Classification::Public,
            Classification::Internal => axiom_authorization::Classification::Internal,
            Classification::Confidential => axiom_authorization::Classification::Confidential,
            Classification::Restricted => axiom_authorization::Classification::Restricted,
        }
    }
}

/// Action verb. Same strings as `axiom_authorization::Verb`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Verb {
    Read,
    List,
    Create,
    Update,
    Delete,
    Export,
    Execute,
    Approve,
    Administer,
    // Widen access (grant/share, fulfil an access request, add to a marking). Humans only.
    #[serde(rename = "expand_access")]
    ExpandAccess,
}

impl Verb {
    pub fn is_mutating(self) -> bool {
        !matches!(self, Verb::Read | Verb::List)
    }
}

impl From<axiom_authorization::Verb> for Verb {
    fn from(v: axiom_authorization::Verb) -> Self {
        match v {
            axiom_authorization::Verb::Read => Verb::Read,
            axiom_authorization::Verb::List => Verb::List,
            axiom_authorization::Verb::Create => Verb::Create,
            axiom_authorization::Verb::Update => Verb::Update,
            axiom_authorization::Verb::Delete => Verb::Delete,
            axiom_authorization::Verb::Export => Verb::Export,
            axiom_authorization::Verb::Execute => Verb::Execute,
            axiom_authorization::Verb::Approve => Verb::Approve,
            axiom_authorization::Verb::Administer => Verb::Administer,
            axiom_authorization::Verb::ExpandAccess => Verb::ExpandAccess,
        }
    }
}

impl From<Verb> for axiom_authorization::Verb {
    fn from(v: Verb) -> Self {
        match v {
            Verb::Read => axiom_authorization::Verb::Read,
            Verb::List => axiom_authorization::Verb::List,
            Verb::Create => axiom_authorization::Verb::Create,
            Verb::Update => axiom_authorization::Verb::Update,
            Verb::Delete => axiom_authorization::Verb::Delete,
            Verb::Export => axiom_authorization::Verb::Export,
            Verb::Execute => axiom_authorization::Verb::Execute,
            Verb::Approve => axiom_authorization::Verb::Approve,
            Verb::Administer => axiom_authorization::Verb::Administer,
            Verb::ExpandAccess => axiom_authorization::Verb::ExpandAccess,
        }
    }
}

/// Entry point a request came through. Same strings as `axiom_authorization::Channel`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Channel {
    Rest,
    Mcp,
    Graph,
    Search,
    Export,
    Job,
    Cache,
}

impl From<axiom_authorization::Channel> for Channel {
    fn from(c: axiom_authorization::Channel) -> Self {
        match c {
            axiom_authorization::Channel::Rest => Channel::Rest,
            axiom_authorization::Channel::Mcp => Channel::Mcp,
            axiom_authorization::Channel::Graph => Channel::Graph,
            axiom_authorization::Channel::Search => Channel::Search,
            axiom_authorization::Channel::Export => Channel::Export,
            axiom_authorization::Channel::Job => Channel::Job,
            axiom_authorization::Channel::Cache => Channel::Cache,
        }
    }
}

impl From<Channel> for axiom_authorization::Channel {
    fn from(c: Channel) -> Self {
        match c {
            Channel::Rest => axiom_authorization::Channel::Rest,
            Channel::Mcp => axiom_authorization::Channel::Mcp,
            Channel::Graph => axiom_authorization::Channel::Graph,
            Channel::Search => axiom_authorization::Channel::Search,
            Channel::Export => axiom_authorization::Channel::Export,
            Channel::Job => axiom_authorization::Channel::Job,
            Channel::Cache => axiom_authorization::Channel::Cache,
        }
    }
}

/// Decision reason. Same strings as `axiom_authorization::Reason`; a reason added there later
/// deserializes as `unknown` here until the contract is bumped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuthzReason {
    Allowed,
    NoMatchingGrant,
    ExplicitDeny,
    CrossTenantDenied,
    PolicyTenantMismatch,
    ClearanceExceeded,
    FieldNotPermitted,
    AgentUnknown,
    AgentSuspended,
    AgentActionNotAllowed,
    AgentToolNotAllowed,
    AgentClassificationExceeded,
    AgentReadOnly,
    ApprovalRequired,
    DelegatorDenied,
    DelegationDepthExceeded,
    MarkingNotHeld,
    PurposeActionNotAllowed,
    ExpandAccessRequiresHuman,
    #[serde(other)]
    Unknown,
}

/// What is being done: a verb on a resource type (`entity`, `object_type`, `tool:<name>`, ...).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub struct AuthzAction {
    pub verb: Verb,
    pub resource_type: String,
}

/// The resource an operation targets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ResourceRef {
    pub tenant_id: TenantId,
    pub resource_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default)]
    pub classification: Classification,
    /// Fields read or written; empty means a whole-record operation.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub fields: BTreeSet<String>,
}

/// Description of one operation for transport and audit. Not a decision input (see module docs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AuthzRequest {
    pub principal: Principal,
    pub action: AuthzAction,
    pub resource: ResourceRef,
    pub channel: Channel,
    /// Reference to a recorded human approval, for approval-gated operations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_ref: Option<String>,
}

/// Obligations the executing code must honour.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Obligations {
    /// `None` means every requested field is visible.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visible_fields: Option<BTreeSet<String>>,
    /// Execute as a dry run only (no side effects may commit).
    #[serde(default)]
    pub dry_run_only: bool,
}

/// A decision made by `axiom-authorization`, in wire form.
///
/// `matched` names policy rules and is for audit and internal diagnostics only: it must never be
/// returned to an API client (use [`crate::ErrorResponse::forbidden`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AuthzDecision {
    pub allowed: bool,
    pub reason: AuthzReason,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub matched: Vec<String>,
    #[serde(default)]
    pub obligations: Obligations,
    /// Version of the tenant policy the decision was made under (M0.1 permits carry it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_version: Option<u64>,
}

fn convert<A: Serialize, B: DeserializeOwned>(a: &A) -> Option<B> {
    serde_json::to_value(a).ok().and_then(|v| serde_json::from_value(v).ok())
}

impl From<&axiom_authorization::Decision> for AuthzDecision {
    fn from(d: &axiom_authorization::Decision) -> Self {
        Self {
            allowed: d.allowed,
            reason: convert(&d.reason).unwrap_or(AuthzReason::Unknown),
            matched: d.matched.clone(),
            obligations: Obligations { visible_fields: d.obligations.visible_fields.clone(), dry_run_only: d.obligations.dry_run_only },
            policy_version: None,
        }
    }
}

impl AuthzDecision {
    /// Attach the policy version the decision was made under.
    pub fn with_policy_version(mut self, version: u64) -> Self {
        self.policy_version = Some(version);
        self
    }
}

/// Everything an M0.1 permit is bound to (mirror of `axiom_authorization::PermitBinding` on
/// `hardening/m0.1`, PR #3). A permit is only valid for exactly this principal, tenant,
/// resource, field set, action, policy version, constraints digest, approval and channel.
/// The permit itself (with its MAC) never leaves the process; only the binding is recorded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PermitBinding {
    pub permit_id: Uuid,
    pub principal: PrincipalId,
    pub principal_kind: PrincipalKind,
    pub principal_tenant: TenantId,
    #[serde(default)]
    pub acting_for: Option<PrincipalId>,
    pub resource_tenant: TenantId,
    pub resource_type: String,
    #[serde(default)]
    pub resource_id: Option<String>,
    #[serde(default)]
    pub requested_fields: BTreeSet<String>,
    pub verb: Verb,
    pub action_resource_type: String,
    pub policy_version: u64,
    pub constraints_digest: String,
    #[serde(default)]
    pub approval_ref: Option<String>,
    pub channel: Channel,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}
