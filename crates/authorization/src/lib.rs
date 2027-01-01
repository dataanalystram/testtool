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
//! * **Markings**: a resource carrying markings is visible only to a subject holding every one of
//!   them (attribute [`MARKINGS_ATTR`], set server-side only).
//! * **Access expansion** ([`Verb::ExpandAccess`]: granting, sharing, approving an access request,
//!   widening a marking) is a separate verb, never implied by `Approve`/`Administer` grants on
//!   other types, and is never available to agents, services or workloads (structural rule).
//! * **Scoped agent sessions** ([`AgentSession`]): an agent acting for a human gets the
//!   intersection of the human's markings and the session purpose's markings, the lower of the
//!   two clearances, only the purpose's actions, and the human must also be allowed.
//!
//! The language model is never an input to this function (ADR-004).

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub mod enforcer;
pub use enforcer::{
    Approval, ApprovalRequest, Authorized, Denied, Enforcer, POLICY_RESOURCE, Permit, PermitBinding, PermitError, SealedPermit,
};
/// PostgreSQL-backed permit ledger and approval store (feature `pg`).
#[cfg(feature = "pg")]
pub mod durable;
/// PostgreSQL-backed agent policy profiles (feature `pg`).
#[cfg(feature = "pg")]
pub mod profiles;

#[cfg(feature = "pg")]
pub mod principals;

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
    /// Widen who can see something: grant or share access, fulfil an access request, add a
    /// principal to a marking. Humans only (structural rule in [`authorize`]).
    #[serde(rename = "expand_access")]
    ExpandAccess,
}

impl Verb {
    pub const ALL: [Verb; 10] = [
        Verb::Read,
        Verb::List,
        Verb::Create,
        Verb::Update,
        Verb::Delete,
        Verb::Export,
        Verb::Execute,
        Verb::Approve,
        Verb::Administer,
        Verb::ExpandAccess,
    ];
    pub fn is_mutating(self) -> bool {
        !matches!(self, Verb::Read | Verb::List)
    }
    /// Parse a wire name.
    pub fn parse(s: &str) -> Option<Verb> {
        Verb::ALL.into_iter().find(|v| v.as_str() == s)
    }
    /// Wire name (same as serde).
    pub fn as_str(self) -> &'static str {
        match self {
            Verb::Read => "read",
            Verb::List => "list",
            Verb::Create => "create",
            Verb::Update => "update",
            Verb::Delete => "delete",
            Verb::Export => "export",
            Verb::Execute => "execute",
            Verb::Approve => "approve",
            Verb::Administer => "administer",
            Verb::ExpandAccess => "expand_access",
        }
    }
}

/// Resource types known to the central policy. Other workstreams use these names in
/// `Action::resource_type` / `Resource::resource_type` (no ad-hoc spellings).
pub mod resource_types {
    pub const ENTITY: &str = "entity";
    pub const OBJECT_TYPE: &str = "object_type";
    pub const RELATIONSHIP: &str = "relationship";
    pub const BUSINESS_EVENT: &str = "business_event";
    pub const ONTOLOGY_SCHEMA: &str = "ontology_schema";
    pub const EVIDENCE: &str = "evidence";
    pub const CATALOG_ASSET: &str = "catalog_asset";
    pub const ACCESS_REQUEST: &str = "access_request";
    pub const MARKING: &str = "marking";
    pub const DOCUMENT: &str = "document";
    pub const AUDIT: &str = "audit";
    pub const POLICY: &str = "policy";
    // M0.3: intelligence (F).
    /// A versioned metric definition (Approve = certify).
    pub const METRIC_DEFINITION: &str = "metric_definition";
    /// A computed insight / analysis answer.
    pub const INSIGHT: &str = "insight";
    // M0.3: outcomes (H).
    /// An outcome definition and its progress.
    pub const OUTCOME: &str = "outcome";
    /// An outcome contract (Approve = finance approval).
    pub const OUTCOME_CONTRACT: &str = "outcome_contract";
    /// The value ledger (Approve = certify an entry).
    pub const VALUE_LEDGER: &str = "value_ledger";
    /// The outcomes feed (next-best-action items / reminders shown to users).
    pub const FEED: &str = "feed";
    // M0.3: agents (G).
    /// An agent definition (Administer = kill switch / profile change).
    pub const AGENT: &str = "agent";
    /// A run of an agent for a human (Create = start a run).
    pub const AGENT_RUN: &str = "agent_run";
    /// A draft (proposed action) awaiting human review (Approve = human decision).
    pub const AGENT_DRAFT: &str = "agent_draft";
    /// Execution of one typed ontology action (Execute = the write; Approve = human decision).
    pub const ONTOLOGY_ACTION: &str = "ontology_action";
    // M0.4: principal administration (A).
    /// A person's status in the tenant (Administer = disable / offboard / re-activate).
    pub const PRINCIPAL: &str = "principal";
    // M0.4: automation (I, M7).
    /// A workflow definition (Create/Update = author; Approve = certify/publish; Administer = kill switch).
    pub const WORKFLOW: &str = "workflow";
    /// A workflow run (Create = start manually; Update = cancel; Approve = compensate).
    pub const WORKFLOW_RUN: &str = "workflow_run";
    /// A human approval step of a run (Approve = decide).
    pub const WORKFLOW_APPROVAL: &str = "workflow_approval";
    // M0.4: assurance (K, M9). Read-only surfaces.
    /// The readiness report (summary, controls, evidence).
    pub const ASSURANCE_REPORT: &str = "assurance_report";
    /// The AI system register.
    pub const ASSURANCE_AI_REGISTER: &str = "assurance_ai_register";
    // M10: data intelligence (connectors, discovery, mapping, identity, quality).
    /// Discovery snapshots, drift events, relationship proposals, capabilities and connection
    /// health (Update = test / discover / rotate a credential reference; Approve = decide a
    /// relationship proposal).
    pub const DATA_SCHEMA: &str = "data_schema";
    /// Mapping specs and versions (Create / Update = author and submit; Approve = approve or reject).
    pub const DATA_MAPPING: &str = "data_mapping";
    /// Identity links and the review queue (Create = run matching; Approve = decide a review item).
    pub const IDENTITY_LINK: &str = "identity_link";
    /// DQ metrics, reconciliation reports, provenance reads and the data-intel feed (Create = run).
    pub const DATA_QUALITY: &str = "data_quality";
    pub const ALL: [&str; 32] = [
        ENTITY,
        OBJECT_TYPE,
        RELATIONSHIP,
        BUSINESS_EVENT,
        ONTOLOGY_SCHEMA,
        EVIDENCE,
        CATALOG_ASSET,
        ACCESS_REQUEST,
        MARKING,
        DOCUMENT,
        AUDIT,
        POLICY,
        METRIC_DEFINITION,
        INSIGHT,
        OUTCOME,
        OUTCOME_CONTRACT,
        VALUE_LEDGER,
        FEED,
        AGENT,
        AGENT_RUN,
        AGENT_DRAFT,
        ONTOLOGY_ACTION,
        PRINCIPAL,
        WORKFLOW,
        WORKFLOW_RUN,
        WORKFLOW_APPROVAL,
        ASSURANCE_REPORT,
        ASSURANCE_AI_REGISTER,
        DATA_SCHEMA,
        DATA_MAPPING,
        IDENTITY_LINK,
        DATA_QUALITY,
    ];
}

/// Reserved attribute (subject and resource): comma-separated marking labels. Set only by
/// server-side code (identity mapping, the record's stored markings), never from client input.
pub const MARKINGS_ATTR: &str = "axiom.markings";
/// Reserved subject attribute: the agent session's purpose name.
pub const PURPOSE_ATTR: &str = "axiom.purpose";
/// Reserved subject attribute: `resource_type:verb` pairs the session purpose allows.
pub const PURPOSE_ACTIONS_ATTR: &str = "axiom.purpose_actions";
/// Reserved subject attribute: the agent session id.
pub const SESSION_ATTR: &str = "axiom.agent_session";

/// Valid marking label: lowercase `[a-z0-9_-]`, 1..=64 (commas are the separator).
pub fn valid_marking(m: &str) -> bool {
    !m.is_empty() && m.len() <= 64 && m.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

fn parse_set(attrs: &BTreeMap<String, String>, key: &str) -> Option<BTreeSet<String>> {
    attrs.get(key).map(|v| v.split(',').map(str::trim).filter(|m| !m.is_empty()).map(str::to_string).collect())
}

fn join_set(set: &BTreeSet<String>) -> String {
    set.iter().cloned().collect::<Vec<_>>().join(",")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SubjectKind {
    Human,
    Service,
    Agent,
    Workload,
}

impl Subject {
    /// Markings this subject holds.
    pub fn markings(&self) -> BTreeSet<String> {
        parse_set(&self.attributes, MARKINGS_ATTR).unwrap_or_default()
    }
    /// Set the markings this subject holds (invalid labels are dropped: fail closed).
    pub fn with_markings<I: IntoIterator<Item = S>, S: Into<String>>(mut self, markings: I) -> Self {
        let set: BTreeSet<String> = markings.into_iter().map(Into::into).filter(|m| valid_marking(m)).collect();
        self.attributes.insert(MARKINGS_ATTR.into(), join_set(&set));
        self
    }
}

impl Resource {
    /// Markings required to see this resource. An unparsable label is kept, so nobody holds it
    /// (fail closed).
    pub fn markings(&self) -> BTreeSet<String> {
        parse_set(&self.attributes, MARKINGS_ATTR).unwrap_or_default()
    }
    pub fn with_markings<I: IntoIterator<Item = S>, S: Into<String>>(mut self, markings: I) -> Self {
        let set: BTreeSet<String> = markings.into_iter().map(Into::into).collect();
        self.attributes.insert(MARKINGS_ATTR.into(), join_set(&set));
        self
    }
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

/// What an agent session is for (from the agent registry, server-side). Bounds the session in
/// addition to the agent's [`AgentProfile`] and the human it acts for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentPurpose {
    pub name: String,
    /// Markings the purpose may use; the session holds `human markings ∩ allowed_markings`.
    pub allowed_markings: BTreeSet<String>,
    /// Highest classification the purpose needs; the session clearance is the lower of this and
    /// the human's clearance.
    pub max_classification: Classification,
    /// `(resource_type, verb)` pairs the purpose allows.
    pub allowed_actions: BTreeSet<(String, Verb)>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AgentSessionError {
    #[error("agent session expired")]
    Expired,
    #[error("an agent session must act for an authenticated human acting for themselves")]
    NotAHuman,
    #[error("agent session belongs to another tenant")]
    TenantMismatch,
    #[error("invalid agent session: {0}")]
    Invalid(&'static str),
}

/// A scoped agent session: one agent, acting for one human, for one purpose, until `expires_at`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentSession {
    pub session_id: String,
    pub agent_id: String,
    pub tenant_id: Uuid,
    pub human: Subject,
    pub purpose: AgentPurpose,
    pub expires_at: DateTime<Utc>,
}

impl AgentSession {
    /// The principal to authorise the agent's calls with. Its effective access is the
    /// intersection of: the agent's registry profile, the purpose (actions, markings, ceiling),
    /// and the human (markings intersected here; every grant re-checked for the human through
    /// `on_behalf_of`). The agent never gains MFA, and never more markings or clearance than either.
    pub fn subject(&self, now: DateTime<Utc>) -> Result<Subject, AgentSessionError> {
        if now >= self.expires_at {
            return Err(AgentSessionError::Expired);
        }
        if self.human.kind != SubjectKind::Human || self.human.on_behalf_of.is_some() {
            return Err(AgentSessionError::NotAHuman);
        }
        if self.human.tenant_id != self.tenant_id {
            return Err(AgentSessionError::TenantMismatch);
        }
        if self.session_id.is_empty() || self.agent_id.is_empty() || self.session_id.contains(',') {
            return Err(AgentSessionError::Invalid("empty or malformed session/agent id"));
        }
        if self.purpose.allowed_actions.iter().any(|(t, _)| t.contains(',') || (t.contains(':') && !t.starts_with("tool:"))) {
            return Err(AgentSessionError::Invalid("malformed purpose action"));
        }
        let markings: BTreeSet<String> = self.human.markings().intersection(&self.purpose.allowed_markings).cloned().collect();
        let mut attributes: BTreeMap<String, String> =
            self.human.attributes.iter().filter(|(k, _)| !k.starts_with("axiom.")).map(|(k, v)| (k.clone(), v.clone())).collect();
        attributes.insert(PURPOSE_ATTR.into(), self.purpose.name.clone());
        attributes.insert(SESSION_ATTR.into(), self.session_id.clone());
        attributes.insert(
            PURPOSE_ACTIONS_ATTR.into(),
            self.purpose.allowed_actions.iter().map(|(t, v)| format!("{t}:{}", v.as_str())).collect::<Vec<_>>().join(","),
        );
        let subject = Subject {
            tenant_id: self.tenant_id,
            id: self.agent_id.clone(),
            kind: SubjectKind::Agent,
            roles: self.human.roles.clone(),
            attributes,
            clearance: self.human.clearance.min(self.purpose.max_classification),
            mfa: false,
            agent_id: Some(self.agent_id.clone()),
            on_behalf_of: Some(Box::new(self.human.clone())),
        };
        Ok(subject.with_markings(markings))
    }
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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
    MarkingNotHeld,
    PurposeActionNotAllowed,
    ExpandAccessRequiresHuman,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Obligations {
    /// None = all requested fields visible.
    pub visible_fields: Option<BTreeSet<String>>,
    /// Execute as a dry run only (agent in DryRun mode).
    pub dry_run_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    // Approval/certification is a human decision; no policy (even one that omits the deny rule)
    // can grant it to a machine principal.
    if a.verb == Verb::Approve && s.kind != SubjectKind::Human {
        let mut dec = Decision::deny(Reason::ExplicitDeny);
        dec.matched.push(format!("deny:{NO_MACHINE_APPROVE}"));
        return dec;
    }
    // Clearance (ABAC) applies to every subject kind.
    if r.classification > s.clearance {
        return Decision::deny(Reason::ClearanceExceeded);
    }
    // Markings: every marking on the resource must be held by the subject.
    let required = r.markings();
    if !required.is_empty() && !required.is_subset(&s.markings()) {
        return Decision::deny(Reason::MarkingNotHeld);
    }
    // Access expansion is a human decision; no policy can delegate it to a machine principal.
    if a.verb == Verb::ExpandAccess && (s.kind != SubjectKind::Human || s.on_behalf_of.is_some()) {
        return Decision::deny(Reason::ExpandAccessRequiresHuman);
    }
    // Scoped agent session: only the purpose's actions.
    if let Some(allowed) = parse_set(&s.attributes, PURPOSE_ACTIONS_ATTR)
        && !allowed.contains(&format!("{}:{}", a.resource_type, a.verb.as_str()))
    {
        return Decision::deny(Reason::PurposeActionNotAllowed);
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
            // M0.2 resource types (C/E requests). Ceilings mirror the entity grants: evidence and
            // relationships are read like entities (C request: evidence has entity-like ceilings).
            g(
                "ontology-admin-relationships",
                "ontology_admin",
                resource_types::RELATIONSHIP,
                &[Verb::Read, Verb::List, Verb::Create, Verb::Update],
                Classification::Confidential,
                vec![],
                FieldRule::All,
            ),
            g(
                "ontology-admin-schema",
                "ontology_admin",
                resource_types::ONTOLOGY_SCHEMA,
                &[Verb::Read, Verb::List, Verb::Create, Verb::Update],
                Classification::Internal,
                vec![],
                FieldRule::All,
            ),
            g(
                "ontology-admin-events",
                "ontology_admin",
                resource_types::BUSINESS_EVENT,
                &[Verb::Read, Verb::List, Verb::Create],
                Classification::Confidential,
                vec![],
                FieldRule::All,
            ),
            g(
                "ontology-admin-evidence",
                "ontology_admin",
                resource_types::EVIDENCE,
                &[Verb::Read, Verb::List, Verb::Create],
                Classification::Confidential,
                vec![],
                FieldRule::All,
            ),
            g(
                "analyst-read-graph",
                "analyst",
                resource_types::RELATIONSHIP,
                &[Verb::Read, Verb::List],
                Classification::Confidential,
                vec![],
                FieldRule::All,
            ),
            g(
                "analyst-read-events",
                "analyst",
                resource_types::BUSINESS_EVENT,
                &[Verb::Read, Verb::List],
                Classification::Confidential,
                vec![],
                FieldRule::All,
            ),
            g(
                "analyst-read-evidence",
                "analyst",
                resource_types::EVIDENCE,
                &[Verb::Read, Verb::List],
                Classification::Confidential,
                vec![],
                FieldRule::All,
            ),
            g(
                "analyst-read-schema",
                "analyst",
                resource_types::ONTOLOGY_SCHEMA,
                &[Verb::Read, Verb::List],
                Classification::Internal,
                vec![],
                FieldRule::All,
            ),
            g(
                "analyst-read-catalog",
                "analyst",
                resource_types::CATALOG_ASSET,
                &[Verb::Read, Verb::List],
                Classification::Confidential,
                vec![],
                FieldRule::All,
            ),
            g(
                "analyst-own-access-requests",
                "analyst",
                resource_types::ACCESS_REQUEST,
                &[Verb::Create, Verb::Read],
                Classification::Confidential,
                vec![Condition::OwnerOnly],
                FieldRule::All,
            ),
            g(
                "viewer-read-graph",
                "viewer",
                resource_types::RELATIONSHIP,
                &[Verb::Read, Verb::List],
                Classification::Public,
                vec![],
                FieldRule::All,
            ),
            g(
                "viewer-read-evidence",
                "viewer",
                resource_types::EVIDENCE,
                &[Verb::Read, Verb::List],
                Classification::Public,
                vec![],
                FieldRule::All,
            ),
            g(
                "analyst-read-markings",
                "analyst",
                resource_types::MARKING,
                &[Verb::Read, Verb::List],
                Classification::Internal,
                vec![],
                FieldRule::All,
            ),
            // Access administration: humans with MFA only (and ExpandAccess is human-only anyway).
            g(
                "access-admin-requests",
                "access_admin",
                resource_types::ACCESS_REQUEST,
                &[Verb::Read, Verb::List, Verb::Approve, Verb::ExpandAccess],
                Classification::Restricted,
                vec![Condition::RequireMfa],
                FieldRule::All,
            ),
            g(
                "access-admin-markings",
                "access_admin",
                resource_types::MARKING,
                &[Verb::Read, Verb::List, Verb::ExpandAccess],
                Classification::Restricted,
                vec![Condition::RequireMfa],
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
        ]
        .into_iter()
        .chain(m03_grants())
        .chain(m04_grants())
        .chain(m10_grants())
        .collect(),
        denies: vec![
            DenyRule {
                id: "no-agent-export".into(),
                resource_type: "*".into(),
                verbs: verbs(&[Verb::Export, Verb::Administer, Verb::ExpandAccess]),
                roles: BTreeSet::new(),
                subject_kinds: [SubjectKindKey::Agent].into_iter().collect(),
            },
            // M0.3: approval/certification is a human decision. No machine principal approves a
            // draft, a contract, a ledger entry or a metric, whatever grants it holds. M0.4: also
            // structural (see `with_policy_invariants` and the hard check in `authorize`).
            no_machine_approve_rule(),
        ],
        agents: BTreeMap::new(),
        delegations: Vec::new(),
        cross_tenant: Vec::new(),
    }
}

/// Id of the built-in deny rule that keeps approval/certification human-only.
pub const NO_MACHINE_APPROVE: &str = "no-machine-approve";

/// The built-in deny rule: agents, services and workloads never `Approve` anything.
pub fn no_machine_approve_rule() -> DenyRule {
    DenyRule {
        id: NO_MACHINE_APPROVE.into(),
        resource_type: "*".into(),
        verbs: [Verb::Approve].into_iter().collect(),
        roles: BTreeSet::new(),
        subject_kinds: [SubjectKindKey::Agent, SubjectKindKey::Service, SubjectKindKey::Workload].into_iter().collect(),
    }
}

/// True when `d` denies at least what [`no_machine_approve_rule`] denies (every type, Approve,
/// every role, all three machine kinds).
fn covers_no_machine_approve(d: &DenyRule) -> bool {
    d.resource_type == "*"
        && d.verbs.contains(&Verb::Approve)
        && d.roles.is_empty()
        && (d.subject_kinds.is_empty()
            || [SubjectKindKey::Agent, SubjectKindKey::Service, SubjectKindKey::Workload].iter().all(|k| d.subject_kinds.contains(k)))
}

/// Policy invariants no installed policy may drop (M0.4): the `no-machine-approve` deny rule is
/// added when the set lacks an equivalent one. Applied by every install path of the enforcer.
pub fn with_policy_invariants(mut policy: PolicySet) -> PolicySet {
    if !policy.denies.iter().any(covers_no_machine_approve) {
        policy.denies.push(no_machine_approve_rule());
    }
    policy
}

/// Policy role of the data steward (Keycloak realm role `axiom-data-steward`).
pub const DATA_STEWARD_ROLE: &str = "data_steward";
/// Policy role of the finance approver (Keycloak realm role `axiom-finance-approver`).
pub const FINANCE_APPROVER_ROLE: &str = "finance_approver";

/// M0.3 default grants for the intelligence (F), outcomes (H) and agent (G) resource types and the
/// `data_steward` / `finance_approver` roles. Least privilege:
///
/// * readers (`analyst`) read/list metrics, insights, outcomes, ledger and feed, use agents
///   (read agents, start runs, read/edit drafts) but approve, certify or execute nothing;
/// * `ontology_admin` authors metrics, outcomes and contracts and may execute ontology actions;
/// * `data_steward` curates catalog assets (CRUD, never `ExpandAccess`) and certifies metrics (MFA);
/// * `finance_approver` approves outcome contracts and certifies the value ledger, only with MFA;
/// * every approval/certification is human-only (deny rule `no-machine-approve`) and separation of
///   duties (author != certifier) stays enforced by each store.
///
/// Ceilings are Confidential: Restricted stays with the MFA admin (`admin-all`).
pub fn m03_grants() -> Vec<RoleGrant> {
    use Verb::*;
    use resource_types as rt;
    let c = Classification::Confidential;
    let g = |id: &str, role: &str, t: &str, v: &[Verb], conds: Vec<Condition>| RoleGrant {
        id: id.into(),
        role: role.into(),
        resource_type: t.into(),
        verbs: v.iter().copied().collect(),
        max_classification: c,
        conditions: conds,
        fields: FieldRule::All,
    };
    let mfa = || vec![Condition::RequireMfa];
    vec![
        // Intelligence (F).
        g("analyst-read-metrics", "analyst", rt::METRIC_DEFINITION, &[Read, List], vec![]),
        g("analyst-read-insights", "analyst", rt::INSIGHT, &[Read, List], vec![]),
        g("ontology-admin-metrics", "ontology_admin", rt::METRIC_DEFINITION, &[Read, List, Create, Update], vec![]),
        g("ontology-admin-insights", "ontology_admin", rt::INSIGHT, &[Read, List], vec![]),
        // Outcomes (H).
        g("analyst-read-outcomes", "analyst", rt::OUTCOME, &[Read, List], vec![]),
        g("analyst-read-contracts", "analyst", rt::OUTCOME_CONTRACT, &[Read, List], vec![]),
        g("analyst-read-ledger", "analyst", rt::VALUE_LEDGER, &[Read, List], vec![]),
        g("analyst-feed", "analyst", rt::FEED, &[Read, List, Update], vec![]),
        g("ontology-admin-outcomes", "ontology_admin", rt::OUTCOME, &[Read, List, Create, Update], vec![]),
        g("ontology-admin-contracts", "ontology_admin", rt::OUTCOME_CONTRACT, &[Read, List, Create, Update], vec![]),
        g("ontology-admin-ledger", "ontology_admin", rt::VALUE_LEDGER, &[Read, List, Create], vec![]),
        g("ontology-admin-feed", "ontology_admin", rt::FEED, &[Read, List, Create, Update], vec![]),
        g("finance-approver-contracts", FINANCE_APPROVER_ROLE, rt::OUTCOME_CONTRACT, &[Read, List, Approve], mfa()),
        g("finance-approver-ledger", FINANCE_APPROVER_ROLE, rt::VALUE_LEDGER, &[Read, List, Approve], mfa()),
        g("finance-approver-outcomes", FINANCE_APPROVER_ROLE, rt::OUTCOME, &[Read, List], mfa()),
        // Agents (G). The agent principal is further bounded by its profile and its human.
        g("analyst-read-agents", "analyst", rt::AGENT, &[Read, List], vec![]),
        g("analyst-agent-runs", "analyst", rt::AGENT_RUN, &[Create, Read, List], vec![]),
        g("analyst-agent-drafts", "analyst", rt::AGENT_DRAFT, &[Read, List, Update], vec![]),
        g("ontology-admin-agents", "ontology_admin", rt::AGENT, &[Read, List], vec![]),
        g("ontology-admin-agent-runs", "ontology_admin", rt::AGENT_RUN, &[Create, Read, List], vec![]),
        g("ontology-admin-agent-drafts", "ontology_admin", rt::AGENT_DRAFT, &[Read, List, Update], vec![]),
        g("ontology-admin-execute-actions", "ontology_admin", rt::ONTOLOGY_ACTION, &[Read, Execute], vec![]),
        // Data steward.
        g("data-steward-catalog-assets", DATA_STEWARD_ROLE, rt::CATALOG_ASSET, &[Read, List, Create, Update, Delete], vec![]),
        g("data-steward-metrics", DATA_STEWARD_ROLE, rt::METRIC_DEFINITION, &[Read, List], vec![]),
        // M0.4: certification is an approval and needs MFA, like the finance approver's.
        g("data-steward-certify-metrics", DATA_STEWARD_ROLE, rt::METRIC_DEFINITION, &[Approve], mfa()),
    ]
}

/// Policy role of the read-only auditor (Keycloak realm role `axiom-auditor`).
pub const AUDITOR_ROLE: &str = "auditor";

/// M0.4 default grants for automation (M7) and assurance (M9), replacing the stopgaps (the
/// automation crate's own grant list; assurance readable only through `admin-all`).
///
/// * `ontology_admin` authors workflows and starts / cancels runs (Confidential ceiling); it never
///   certifies, decides approvals, compensates or administers (those stay with the MFA admin's
///   `admin-all`, and the stores keep separation of duties: author != certifier, owner/starter
///   never decide their run's drafts or approvals);
/// * readers (`analyst`, `viewer`) get nothing on automation (unchanged from the stopgap);
/// * `auditor` is READ-ONLY and needs MFA: the readiness report and the AI register, nothing else
///   new (its existing grant is audit read). No write verb is granted to the role anywhere.
pub fn m04_grants() -> Vec<RoleGrant> {
    use Verb::*;
    use resource_types as rt;
    let g = |id: &str, role: &str, t: &str, v: &[Verb], max: Classification, conds: Vec<Condition>| RoleGrant {
        id: id.into(),
        role: role.into(),
        resource_type: t.into(),
        verbs: v.iter().copied().collect(),
        max_classification: max,
        conditions: conds,
        fields: FieldRule::All,
    };
    let c = Classification::Confidential;
    vec![
        g("ontology-admin-workflows", "ontology_admin", rt::WORKFLOW, &[Read, List, Create, Update], c, vec![]),
        g("ontology-admin-workflow-runs", "ontology_admin", rt::WORKFLOW_RUN, &[Read, List, Create, Update], c, vec![]),
        g("auditor-read-assurance-report", AUDITOR_ROLE, rt::ASSURANCE_REPORT, &[Read, List], c, vec![Condition::RequireMfa]),
        g("auditor-read-ai-register", AUDITOR_ROLE, rt::ASSURANCE_AI_REGISTER, &[Read, List], c, vec![Condition::RequireMfa]),
    ]
}

/// M10 default grants for data intelligence (requested by the M10 workstream; the grants the
/// data-intel crate previously asked tenants to install). Least privilege, default deny:
///
/// * `ontology_admin` (author) reads everything, authors and submits mappings, operates
///   connections (test / discover / rotate a credential reference) and runs DQ, reconciliation and
///   identity matching; it never approves;
/// * `data_steward` reads everything and approves mappings, identity review items and relationship
///   proposals, only with MFA; it never authors;
/// * `analyst` reads and lists only;
/// * every other role (viewer, auditor, finance approver) gets nothing; `Delete` is granted to
///   nobody; ceilings are Confidential (Restricted stays with the MFA admin's `admin-all`).
///
/// Approvals are human-only (deny rule `no-machine-approve`) and separation of duties
/// (author != approver) is enforced again by the workflow and by the database.
pub fn m10_grants() -> Vec<RoleGrant> {
    use Verb::*;
    use resource_types as rt;
    let g = |id: String, role: &str, t: &str, v: &[Verb], conds: Vec<Condition>| RoleGrant {
        id,
        role: role.into(),
        resource_type: t.into(),
        verbs: v.iter().copied().collect(),
        max_classification: Classification::Confidential,
        conditions: conds,
        fields: FieldRule::All,
    };
    let (author, steward, reader) = ("ontology_admin", DATA_STEWARD_ROLE, "analyst");
    let mut out = Vec::new();
    for t in [rt::DATA_SCHEMA, rt::DATA_MAPPING, rt::IDENTITY_LINK, rt::DATA_QUALITY] {
        for role in [author, steward, reader] {
            out.push(g(format!("dataintel-{role}-{t}-read"), role, t, &[Read, List], vec![]));
        }
    }
    out.push(g(format!("dataintel-{author}-mapping-write"), author, rt::DATA_MAPPING, &[Create, Update], vec![]));
    out.push(g(format!("dataintel-{author}-schema-operate"), author, rt::DATA_SCHEMA, &[Update], vec![]));
    out.push(g(format!("dataintel-{author}-quality-run"), author, rt::DATA_QUALITY, &[Create], vec![]));
    out.push(g(format!("dataintel-{author}-identity-run"), author, rt::IDENTITY_LINK, &[Create], vec![]));
    for t in [rt::DATA_SCHEMA, rt::DATA_MAPPING, rt::IDENTITY_LINK] {
        out.push(g(format!("dataintel-{steward}-{t}-approve"), steward, t, &[Approve], vec![Condition::RequireMfa]));
    }
    out
}

#[cfg(test)]
mod tests;
