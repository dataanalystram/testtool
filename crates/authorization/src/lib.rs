//! Central authorization (directive §6.3).
//!
//! One pure function, [`authorize`], decides every request from REST, MCP tools, graph
//! expansion, search, exports and background jobs. Properties (property-tested):
//!
//! * **Default deny**: no matching grant => deny.
//! * **Deny overrides allow**.
//! * **Tenant boundary**: a resource in another tenant is denied unless an explicit,
//!   unexpired, approved cross-tenant grant matches - and the normal grants must still allow.
//! * **Clearance (ABAC)**: a resource above the subject's clearance is never readable.
//! * **Agents** are bounded by their registry profile (tools, actions, classification,
//!   execution mode, kill switch) AND by the human they act for (intersection).
//! * **Delegated grants** are time-boxed and revocable.
//! * **Field-level** decisions return the visible field set; writes to non-permitted fields deny.
//! * **No implied access** to connected entities: each resource is evaluated on its own.
//!
//! The language model is never an input to this function (ADR-004).

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub mod enforcer;
pub use enforcer::{Approval, ApprovalRequest, Authorized, Denied, Enforcer, POLICY_RESOURCE, Permit, PermitBinding, PermitError};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Classification {
    Public,
    Internal,
    Confidential,
    Restricted,
}

impl Classification {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "public" => Some(Self::Public),
            "internal" => Some(Self::Internal),
            "confidential" => Some(Self::Confidential),
            "restricted" => Some(Self::Restricted),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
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
}

impl Verb {
    pub const ALL: [Verb; 9] =
        [Verb::Read, Verb::List, Verb::Create, Verb::Update, Verb::Delete, Verb::Export, Verb::Execute, Verb::Approve, Verb::Administer];
    pub fn is_mutating(self) -> bool {
        !matches!(self, Verb::Read | Verb::List)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SubjectKind {
    Human,
    Service,
    Agent,
    Workload,
}

/// Entry point the request came through (for audit and channel-specific rules).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subject {
    pub tenant_id: Uuid,
    pub id: String,
    pub kind: SubjectKind,
    pub roles: BTreeSet<String>,
    pub attributes: BTreeMap<String, String>,
    pub clearance: Classification,
    pub mfa: bool,
    /// For agents: registry id.
    pub agent_id: Option<String>,
    /// For agents acting for a human: that human (evaluated recursively, must also allow).
    pub on_behalf_of: Option<Box<Subject>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Action {
    pub verb: Verb,
    /// e.g. "entity", "relationship", "document", "audit", "tool:propose_action".
    pub resource_type: String,
}

impl Action {
    pub fn new(verb: Verb, resource_type: &str) -> Self {
        Self { verb, resource_type: resource_type.to_string() }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resource {
    pub tenant_id: Uuid,
    pub resource_type: String,
    pub id: Option<String>,
    pub owner: Option<String>,
    pub classification: Classification,
    pub attributes: BTreeMap<String, String>,
    /// Fields the caller wants to read or write (empty = whole-record operation).
    pub fields: BTreeSet<String>,
}

#[derive(Debug, Clone)]
pub struct RequestContext {
    pub now: DateTime<Utc>,
    pub channel: Channel,
    /// Reference to a recorded human approval (required for approval-gated agent actions).
    pub approval_ref: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FieldRule {
    All,
    Only(BTreeSet<String>),
    Except(BTreeSet<String>),
}

impl FieldRule {
    fn allows(&self, f: &str) -> bool {
        match self {
            FieldRule::All => true,
            FieldRule::Only(s) => s.contains(f),
            FieldRule::Except(s) => !s.contains(f),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Condition {
    /// subject.attributes[key] == resource.attributes[key] (e.g. region, business unit).
    SameAttribute(String),
    /// resource.attributes[key] == value.
    ResourceAttributeEquals(String, String),
    /// Only the record owner.
    OwnerOnly,
    /// Subject must have authenticated with MFA.
    RequireMfa,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleGrant {
    pub id: String,
    pub role: String,
    /// Resource type or "*".
    pub resource_type: String,
    pub verbs: BTreeSet<Verb>,
    pub max_classification: Classification,
    pub conditions: Vec<Condition>,
    pub fields: FieldRule,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DenyRule {
    pub id: String,
    pub resource_type: String,
    pub verbs: BTreeSet<Verb>,
    /// Applies to subjects having any of these roles; empty = everyone.
    pub roles: BTreeSet<String>,
    pub subject_kinds: BTreeSet<SubjectKindKey>,
}

/// Serializable key for subject kinds in rule sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SubjectKindKey {
    Human,
    Service,
    Agent,
    Workload,
}

impl From<SubjectKind> for SubjectKindKey {
    fn from(k: SubjectKind) -> Self {
        match k {
            SubjectKind::Human => SubjectKindKey::Human,
            SubjectKind::Service => SubjectKindKey::Service,
            SubjectKind::Agent => SubjectKindKey::Agent,
            SubjectKind::Workload => SubjectKindKey::Workload,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExecutionMode {
    ReadOnly,
    DryRun,
    ApprovalRequired,
    Delegated,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentProfile {
    pub agent_id: String,
    pub allowed_tools: BTreeSet<String>,
    pub allowed_actions: BTreeSet<(String, Verb)>,
    pub max_classification: Classification,
    pub mode: ExecutionMode,
    /// Emergency termination switch.
    pub suspended: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegatedGrant {
    pub id: String,
    pub grantee: String,
    pub granted_by: String,
    pub resource_type: String,
    pub resource_id: Option<String>,
    pub verbs: BTreeSet<Verb>,
    pub not_before: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub revoked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossTenantGrant {
    pub id: String,
    pub subject_tenant: Uuid,
    pub target_tenant: Uuid,
    pub resource_type: String,
    pub verbs: BTreeSet<Verb>,
    pub expires_at: DateTime<Utc>,
    pub approval_ref: String,
}

/// All policy for one tenant.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PolicySet {
    pub tenant_id: Uuid,
    pub roles: Vec<RoleGrant>,
    pub denies: Vec<DenyRule>,
    pub agents: BTreeMap<String, AgentProfile>,
    pub delegations: Vec<DelegatedGrant>,
    pub cross_tenant: Vec<CrossTenantGrant>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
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
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Obligations {
    /// None = all requested fields visible.
    pub visible_fields: Option<BTreeSet<String>>,
    /// Execute as a dry run only (agent in DryRun mode).
    pub dry_run_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Decision {
    pub allowed: bool,
    pub reason: Reason,
    pub matched: Vec<String>,
    pub obligations: Obligations,
}

impl Decision {
    fn deny(reason: Reason) -> Self {
        Self { allowed: false, reason, matched: Vec::new(), obligations: Obligations { visible_fields: None, dry_run_only: false } }
    }
    pub fn policy_ref(&self) -> String {
        if self.matched.is_empty() { format!("{:?}", self.reason) } else { self.matched.join(",") }
    }
}

const MAX_DELEGATION_DEPTH: u8 = 1;

pub fn authorize(policies: &PolicySet, subject: &Subject, action: &Action, resource: &Resource, ctx: &RequestContext) -> Decision {
    authorize_depth(policies, subject, action, resource, ctx, 0)
}

fn authorize_depth(p: &PolicySet, s: &Subject, a: &Action, r: &Resource, ctx: &RequestContext, depth: u8) -> Decision {
    if s.tenant_id != p.tenant_id {
        return Decision::deny(Reason::PolicyTenantMismatch);
    }
    // Tenant boundary.
    let mut matched = Vec::new();
    if r.tenant_id != s.tenant_id {
        let grant = p.cross_tenant.iter().find(|g| {
            g.subject_tenant == s.tenant_id
                && g.target_tenant == r.tenant_id
                && type_matches(&g.resource_type, &r.resource_type)
                && g.verbs.contains(&a.verb)
                && ctx.now < g.expires_at
                && !g.approval_ref.is_empty()
        });
        match grant {
            Some(g) => matched.push(format!("cross_tenant:{}", g.id)),
            None => return Decision::deny(Reason::CrossTenantDenied),
        }
    }
    // Explicit deny overrides everything.
    if let Some(d) = p.denies.iter().find(|d| {
        type_matches(&d.resource_type, &r.resource_type)
            && type_matches(&d.resource_type, &a.resource_type)
            && d.verbs.contains(&a.verb)
            && (d.roles.is_empty() || d.roles.iter().any(|role| s.roles.contains(role)))
            && (d.subject_kinds.is_empty() || d.subject_kinds.contains(&s.kind.into()))
    }) {
        let mut dec = Decision::deny(Reason::ExplicitDeny);
        dec.matched.push(format!("deny:{}", d.id));
        return dec;
    }
    // Clearance (ABAC) applies to every subject kind.
    if r.classification > s.clearance {
        return Decision::deny(Reason::ClearanceExceeded);
    }
    // Agent bounds.
    let mut dry_run_only = false;
    if s.kind == SubjectKind::Agent {
        let Some(profile) = s.agent_id.as_ref().and_then(|id| p.agents.get(id)) else { return Decision::deny(Reason::AgentUnknown) };
        if profile.suspended {
            return Decision::deny(Reason::AgentSuspended);
        }
        if let Some(tool) = a.resource_type.strip_prefix("tool:")
            && !profile.allowed_tools.contains(tool)
        {
            return Decision::deny(Reason::AgentToolNotAllowed);
        }
        if !profile.allowed_actions.contains(&(a.resource_type.clone(), a.verb)) {
            return Decision::deny(Reason::AgentActionNotAllowed);
        }
        if r.classification > profile.max_classification {
            return Decision::deny(Reason::AgentClassificationExceeded);
        }
        if a.verb.is_mutating() {
            match profile.mode {
                ExecutionMode::ReadOnly => return Decision::deny(Reason::AgentReadOnly),
                ExecutionMode::DryRun => dry_run_only = true,
                ExecutionMode::ApprovalRequired if ctx.approval_ref.as_deref().is_none_or(str::is_empty) => {
                    return Decision::deny(Reason::ApprovalRequired);
                }
                _ => {}
            }
        }
        matched.push(format!("agent:{}", profile.agent_id));
    }

    // Grants: roles and delegations.
    let mut field_rules: Vec<&FieldRule> = Vec::new();
    for g in &p.roles {
        if s.roles.contains(&g.role)
            && type_matches(&g.resource_type, &r.resource_type)
            && type_matches(&g.resource_type, &a.resource_type)
            && g.verbs.contains(&a.verb)
            && r.classification <= g.max_classification
            && g.conditions.iter().all(|c| condition_holds(c, s, r))
        {
            matched.push(format!("role:{}", g.id));
            field_rules.push(&g.fields);
        }
    }
    let all_fields = FieldRule::All;
    for d in &p.delegations {
        if d.grantee == s.id
            && !d.revoked
            && ctx.now >= d.not_before
            && ctx.now < d.expires_at
            && type_matches(&d.resource_type, &r.resource_type)
            && d.verbs.contains(&a.verb)
            && d.resource_id.as_ref().is_none_or(|id| r.id.as_ref() == Some(id))
        {
            matched.push(format!("delegation:{}", d.id));
            field_rules.push(&all_fields);
        }
    }
    if field_rules.is_empty() {
        return Decision::deny(Reason::NoMatchingGrant);
    }

    // Field-level.
    let mut visible: Option<BTreeSet<String>> = None;
    if !r.fields.is_empty() && !field_rules.contains(&&FieldRule::All) {
        let allowed: BTreeSet<String> = r.fields.iter().filter(|f| field_rules.iter().any(|fr| fr.allows(f))).cloned().collect();
        if a.verb.is_mutating() && allowed.len() != r.fields.len() {
            return Decision::deny(Reason::FieldNotPermitted);
        }
        visible = Some(allowed);
    }

    // Agents acting for a human: the human must also be allowed (intersection).
    if let Some(human) = &s.on_behalf_of {
        if depth >= MAX_DELEGATION_DEPTH {
            return Decision::deny(Reason::DelegationDepthExceeded);
        }
        let hd = authorize_depth(p, human, a, r, ctx, depth + 1);
        if !hd.allowed {
            return Decision::deny(Reason::DelegatorDenied);
        }
        visible = match (visible, hd.obligations.visible_fields) {
            (None, x) | (x, None) => x,
            (Some(a), Some(b)) => Some(a.intersection(&b).cloned().collect()),
        };
        matched.push(format!("on_behalf_of:{}", human.id));
    }

    Decision { allowed: true, reason: Reason::Allowed, matched, obligations: Obligations { visible_fields: visible, dry_run_only } }
}

fn type_matches(rule: &str, actual: &str) -> bool {
    rule == "*" || rule == actual
}

fn condition_holds(c: &Condition, s: &Subject, r: &Resource) -> bool {
    match c {
        Condition::SameAttribute(k) => matches!((s.attributes.get(k), r.attributes.get(k)), (Some(a), Some(b)) if a == b),
        Condition::ResourceAttributeEquals(k, v) => r.attributes.get(k) == Some(v),
        Condition::OwnerOnly => r.owner.as_deref() == Some(s.id.as_str()),
        Condition::RequireMfa => s.mfa,
    }
}

/// Graph/search helper: evaluate each candidate independently and keep only permitted ones.
/// Access to one entity never implies access to its neighbours.
pub fn filter_authorized<'a>(
    p: &PolicySet,
    s: &Subject,
    a: &Action,
    candidates: &'a [Resource],
    ctx: &RequestContext,
) -> Vec<&'a Resource> {
    candidates.iter().filter(|r| authorize(p, s, a, r, ctx).allowed).collect()
}

/// Default role catalogue for a new tenant (M0). A DB-backed policy store is M1 scope.
pub fn default_policy(tenant_id: Uuid) -> PolicySet {
    let verbs = |v: &[Verb]| v.iter().copied().collect::<BTreeSet<_>>();
    let g = |id: &str, role: &str, rt: &str, v: &[Verb], max: Classification, conds: Vec<Condition>, fields: FieldRule| RoleGrant {
        id: id.into(),
        role: role.into(),
        resource_type: rt.into(),
        verbs: verbs(v),
        max_classification: max,
        conditions: conds,
        fields,
    };
    PolicySet {
        tenant_id,
        roles: vec![
            g("admin-all", "axiom_admin", "*", &Verb::ALL, Classification::Restricted, vec![Condition::RequireMfa], FieldRule::All),
            g(
                "ontology-admin-types",
                "ontology_admin",
                "object_type",
                &[Verb::Read, Verb::List, Verb::Create, Verb::Update],
                Classification::Internal,
                vec![],
                FieldRule::All,
            ),
            g(
                "ontology-admin-entities",
                "ontology_admin",
                "entity",
                &[Verb::Read, Verb::List, Verb::Create, Verb::Update],
                Classification::Confidential,
                vec![],
                FieldRule::All,
            ),
            g(
                "analyst-read",
                "analyst",
                "entity",
                &[Verb::Read, Verb::List],
                Classification::Confidential,
                vec![],
                FieldRule::Except(["ssn", "bank_account"].iter().map(|s| s.to_string()).collect()),
            ),
            g("analyst-types", "analyst", "object_type", &[Verb::Read, Verb::List], Classification::Internal, vec![], FieldRule::All),
            g("viewer-read", "viewer", "entity", &[Verb::Read, Verb::List], Classification::Public, vec![], FieldRule::All),
            g(
                "owner-edit",
                "editor",
                "entity",
                &[Verb::Read, Verb::Update, Verb::Create],
                Classification::Confidential,
                vec![Condition::OwnerOnly],
                FieldRule::All,
            ),
            g(
                "auditor-read",
                "auditor",
                "audit",
                &[Verb::Read, Verb::List],
                Classification::Restricted,
                vec![Condition::RequireMfa],
                FieldRule::All,
            ),
        ],
        denies: vec![DenyRule {
            id: "no-agent-export".into(),
            resource_type: "*".into(),
            verbs: verbs(&[Verb::Export, Verb::Administer]),
            roles: BTreeSet::new(),
            subject_kinds: [SubjectKindKey::Agent].into_iter().collect(),
        }],
        agents: BTreeMap::new(),
        delegations: Vec::new(),
        cross_tenant: Vec::new(),
    }
}

#[cfg(test)]
mod tests;
