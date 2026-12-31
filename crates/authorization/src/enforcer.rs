//! The single enforcement API used by every channel (REST handlers, future MCP tools, graph
//! expansion, jobs).
//!
//! M0.1 permit binding (ADR-006 amendment):
//! * A [`Permit`] can only be obtained from [`Enforcer::check`]. It is **bound** to the principal,
//!   tenant, resource (tenant, type, id), action, policy version, a digest of the constraints the
//!   decision depended on (classification, requested fields, attributes, owner, roles, clearance,
//!   MFA), the approval reference and the channel, and carries an HMAC under a per-process key, so
//!   it cannot be forged, edited or presented for another operation.
//! * [`Enforcer::redeem`] consumes the permit (move, plus a single-use ledger), re-verifies the
//!   binding against the operation actually being executed, and **revalidates** against the
//!   current policy when the policy changed, the operation is sensitive, or the permit is older
//!   than the revalidation window (delayed execution).
//! * The resulting [`Authorized`] enforces obligations: field-level redaction ([`Authorized::redact`])
//!   and dry-run ([`Authorized::ensure_may_commit`]).
//! * Policy installation/modification requires a redeemed `Administer` permit on the tenant's
//!   `policy` resource held by an MFA-authenticated human; the first install per tenant is a
//!   one-time bootstrap.
//! * Approvals are recorded only by an authenticated human (MFA) holding an `Approve` permit on the
//!   same resource, never by the requester; an `approval_ref` that does not resolve to such an
//!   approval for exactly this requester, resource and action is denied.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::sync::{Arc, Mutex, RwLock};

use chrono::{DateTime, Duration, Utc};
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{
    Action, Channel, Classification, Decision, Obligations, PolicySet, Reason, RequestContext, Resource, Subject, SubjectKind, Verb,
    authorize, default_policy,
};

/// Resource type of a tenant's policy set (target of `Administer` permits for policy changes).
pub const POLICY_RESOURCE: &str = "policy";

/// Everything a permit is bound to. Readable, never writable from outside this module.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermitBinding {
    pub permit_id: Uuid,
    pub principal: String,
    pub principal_kind: SubjectKind,
    pub principal_tenant: Uuid,
    pub acting_for: Option<String>,
    pub resource_tenant: Uuid,
    pub resource_type: String,
    pub resource_id: Option<String>,
    pub requested_fields: BTreeSet<String>,
    pub verb: Verb,
    pub action_resource_type: String,
    pub policy_version: u64,
    pub constraints_digest: String,
    pub approval_ref: Option<String>,
    pub channel: Channel,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

/// Proof that ONE specific operation was authorised. Not constructible, not cloneable, and
/// consumed by [`Enforcer::redeem`].
#[derive(Debug)]
pub struct Permit {
    binding: PermitBinding,
    decision: Decision,
    mac: String,
}

impl Permit {
    pub fn decision(&self) -> &Decision {
        &self.decision
    }
    pub fn binding(&self) -> &PermitBinding {
        &self.binding
    }
    /// Seal the permit for hand-over to another API instance or a job (delayed execution). The
    /// sealed form is still bound to exactly one operation, still expires, and is single-use
    /// across every instance ONLY when redeemed through the PostgreSQL ledger
    /// (`Enforcer::redeem_durable`, feature `pg`). Instances must share the permit key
    /// ([`Enforcer::with_key`]) to unseal it.
    pub fn seal(self) -> SealedPermit {
        let wire = SealedWire { binding: self.binding, decision: self.decision, mac: self.mac };
        SealedPermit(hex::encode(serde_json::to_vec(&wire).unwrap_or_default()))
    }
}

#[derive(Serialize, Deserialize)]
struct SealedWire {
    binding: PermitBinding,
    decision: Decision,
    mac: String,
}

/// A permit in transit (hex of its JSON). Carries no secret: its MAC only verifies under the
/// shared permit key. Never log it (it is a bearer capability for one operation).
#[derive(Clone, PartialEq, Eq)]
pub struct SealedPermit(String);

impl SealedPermit {
    pub fn as_str(&self) -> &str {
        &self.0
    }
    pub fn from_string(s: String) -> Self {
        Self(s)
    }
}

impl fmt::Debug for SealedPermit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SealedPermit(<redacted>)")
    }
}

#[derive(Debug, Clone)]
pub struct Denied(pub Decision);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PermitError {
    #[error("permit signature invalid")]
    Forged,
    #[error("permit is bound to a different {0}")]
    OperationMismatch(&'static str),
    #[error("permit expired")]
    Expired,
    #[error("permit already redeemed")]
    AlreadyRedeemed,
    #[error("authorisation no longer holds under the current policy ({0:?})")]
    Revoked(Reason),
    #[error("dry-run obligation: this operation may not commit")]
    DryRunOnly,
    #[error("policy administration requires an MFA-authenticated human with an Administer permit on the tenant policy")]
    NotPolicyAdmin,
    #[error("a policy is already installed for this tenant; changes need an Administer permit")]
    AlreadyBootstrapped,
    #[error("approval rejected: {0}")]
    ApprovalRejected(&'static str),
    #[error("permit/approval store unavailable")]
    StoreUnavailable,
}

/// What an approval authorises: exactly one requester, resource and verb.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApprovalRequest {
    pub requester: String,
    pub tenant_id: Uuid,
    pub resource_type: String,
    pub resource_id: Option<String>,
    pub verb: Verb,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Approval {
    pub approval_ref: String,
    pub request: ApprovalRequest,
    pub approver: String,
    pub approver_tenant: Uuid,
    pub approved_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub revoked: bool,
}

/// The result of redeeming a permit: the obligations the executing code must honour.
#[derive(Debug)]
pub struct Authorized {
    binding: PermitBinding,
    obligations: Obligations,
    revalidated: bool,
}

impl Authorized {
    pub fn binding(&self) -> &PermitBinding {
        &self.binding
    }
    pub fn obligations(&self) -> &Obligations {
        &self.obligations
    }
    /// True when redeem re-ran the policy (policy changed, sensitive, or delayed execution).
    pub fn revalidated(&self) -> bool {
        self.revalidated
    }
    /// Field-level restriction: keep only fields the decision made visible. Deny by default:
    /// when the permit named the fields it was checked for, nothing outside them is returned.
    pub fn redact<V>(&self, record: BTreeMap<String, V>) -> BTreeMap<String, V> {
        record
            .into_iter()
            .filter(|(k, _)| match &self.obligations.visible_fields {
                Some(visible) => visible.contains(k),
                None => self.binding.requested_fields.is_empty() || self.binding.requested_fields.contains(k),
            })
            .collect()
    }
    /// Dry-run obligation: refuse to commit side effects.
    pub fn ensure_may_commit(&self) -> Result<(), PermitError> {
        if self.obligations.dry_run_only { Err(PermitError::DryRunOnly) } else { Ok(()) }
    }
}

#[derive(Debug)]
struct Installed {
    policy: Arc<PolicySet>,
    version: u64,
}

struct Inner {
    policies: RwLock<HashMap<Uuid, Installed>>,
    key: [u8; 32],
    ledger: Mutex<HashMap<Uuid, DateTime<Utc>>>,
    approvals: RwLock<HashMap<String, Approval>>,
    permit_ttl: Duration,
    revalidate_after: Duration,
    approval_ttl: Duration,
}

#[derive(Clone)]
pub struct Enforcer {
    inner: Arc<Inner>,
}

impl fmt::Debug for Enforcer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Enforcer").field("key", &"<redacted>").field("permit_ttl", &self.inner.permit_ttl).finish()
    }
}

impl Default for Enforcer {
    fn default() -> Self {
        Self::new()
    }
}

fn deny(reason: Reason, matched: &str) -> Denied {
    Denied(Decision {
        allowed: false,
        reason,
        matched: vec![matched.to_string()],
        obligations: Obligations { visible_fields: None, dry_run_only: false },
    })
}

/// Digest of every input the decision depended on beyond the operation identity.
fn constraints_digest(s: &Subject, r: &Resource) -> String {
    let behalf = s.on_behalf_of.as_ref().map(|h| (h.id.clone(), h.roles.clone(), h.clearance, h.mfa));
    let canonical = format!(
        "{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}",
        r.classification, r.fields, r.attributes, r.owner, s.roles, s.attributes, s.clearance, s.mfa, s.agent_id, behalf
    );
    hex::encode(Sha256::digest(canonical.as_bytes()))
}

fn is_sensitive(a: &Action, r: &Resource) -> bool {
    a.verb.is_mutating() || r.classification >= Classification::Confidential
}

impl Enforcer {
    /// An enforcer with a fresh random permit key (permits verify only in this process).
    pub fn new() -> Self {
        let mut key = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut key);
        Self::with_key(key)
    }

    /// An enforcer with a permit key shared by every API instance of a deployment (from the
    /// secret manager), so sealed permits can be redeemed on another instance. Single use across
    /// instances is then guaranteed only by the durable ledger (`redeem_durable`).
    pub fn with_key(key: [u8; 32]) -> Self {
        Self {
            inner: Arc::new(Inner {
                policies: RwLock::new(HashMap::new()),
                key,
                ledger: Mutex::new(HashMap::new()),
                approvals: RwLock::new(HashMap::new()),
                permit_ttl: Duration::seconds(60),
                revalidate_after: Duration::seconds(5),
                approval_ttl: Duration::minutes(15),
            }),
        }
    }

    /// The tenant's policy (the built-in default until one is installed).
    pub fn policy_for(&self, tenant: Uuid) -> Arc<PolicySet> {
        self.installed(tenant).0
    }

    /// 0 = built-in default policy; increments on every install.
    pub fn policy_version(&self, tenant: Uuid) -> u64 {
        self.installed(tenant).1
    }

    fn installed(&self, tenant: Uuid) -> (Arc<PolicySet>, u64) {
        if let Ok(g) = self.inner.policies.read()
            && let Some(p) = g.get(&tenant)
        {
            return (p.policy.clone(), p.version);
        }
        (Arc::new(default_policy(tenant)), 0)
    }

    /// One-time install of a tenant's first policy set (provisioning). Every later change needs
    /// [`Enforcer::install_policy`] with an Administer permit.
    pub fn bootstrap_policy(&self, policy: PolicySet) -> Result<u64, PermitError> {
        let mut g = self.inner.policies.write().map_err(|_| PermitError::NotPolicyAdmin)?;
        if g.contains_key(&policy.tenant_id) {
            return Err(PermitError::AlreadyBootstrapped);
        }
        let policy = crate::with_policy_invariants(policy);
        g.insert(policy.tenant_id, Installed { policy: Arc::new(policy), version: 1 });
        Ok(1)
    }

    /// Replace a tenant's policy. `permit` must be an `Administer` permit on that tenant's
    /// `policy` resource, issued to `admin`, an MFA-authenticated human. Returns the new version.
    pub fn install_policy(&self, permit: Permit, admin: &Subject, policy: PolicySet, ctx: &RequestContext) -> Result<u64, PermitError> {
        if admin.kind != SubjectKind::Human || !admin.mfa || admin.on_behalf_of.is_some() {
            return Err(PermitError::NotPolicyAdmin);
        }
        let target = Self::policy_resource(policy.tenant_id);
        self.redeem(permit, admin, &Action::new(Verb::Administer, POLICY_RESOURCE), &target, ctx)?;
        let mut g = self.inner.policies.write().map_err(|_| PermitError::NotPolicyAdmin)?;
        let version = g.get(&policy.tenant_id).map(|p| p.version).unwrap_or(0) + 1;
        let policy = crate::with_policy_invariants(policy);
        g.insert(policy.tenant_id, Installed { policy: Arc::new(policy), version });
        Ok(version)
    }

    /// Replace the agent profiles of a tenant's installed policy (the built-in default when none is
    /// installed) with `agents`, bumping the policy version. Crate-private: reached only through
    /// `Enforcer::hydrate_agent_profiles` (feature `pg`), whose rows were written by an MFA human
    /// through the database's own checks. Agents absent from `agents` lose their profile (fail closed).
    #[cfg_attr(not(feature = "pg"), allow(dead_code))]
    pub(crate) fn replace_agent_profiles(&self, tenant: Uuid, agents: BTreeMap<String, crate::AgentProfile>) -> Result<u64, PermitError> {
        let mut g = self.inner.policies.write().map_err(|_| PermitError::StoreUnavailable)?;
        let (mut policy, version) = match g.get(&tenant) {
            Some(i) => ((*i.policy).clone(), i.version),
            None => (default_policy(tenant), 0),
        };
        policy.agents = agents;
        let policy = crate::with_policy_invariants(policy);
        let version = version + 1;
        g.insert(tenant, Installed { policy: Arc::new(policy), version });
        Ok(version)
    }

    /// The resource a policy-administration permit must be checked against.
    pub fn policy_resource(tenant: Uuid) -> Resource {
        Resource {
            tenant_id: tenant,
            resource_type: POLICY_RESOURCE.into(),
            id: Some(POLICY_RESOURCE.into()),
            owner: None,
            classification: Classification::Restricted,
            attributes: BTreeMap::new(),
            fields: BTreeSet::new(),
        }
    }

    /// Decide and, on allow, issue a permit bound to exactly this operation.
    pub fn check(&self, subject: &Subject, action: &Action, resource: &Resource, ctx: &RequestContext) -> Result<Permit, Denied> {
        if let Some(r) = ctx.approval_ref.as_deref()
            && self.approval_matches(r, subject, action, resource, ctx.now).is_err()
        {
            return Err(deny(Reason::ApprovalRequired, "approval-invalid"));
        }
        self.issue(subject, action, resource, ctx)
    }

    /// Rebuild a sealed permit. Fails unless its MAC verifies under this enforcer's key; the
    /// binding is then checked again at redemption like any permit.
    pub fn unseal(&self, sealed: &SealedPermit) -> Result<Permit, PermitError> {
        let bytes = hex::decode(sealed.as_str()).map_err(|_| PermitError::Forged)?;
        let wire: SealedWire = serde_json::from_slice(&bytes).map_err(|_| PermitError::Forged)?;
        let expected = self.sign(&wire.binding, &wire.decision);
        if Sha256::digest(expected.as_bytes()) != Sha256::digest(wire.mac.as_bytes()) {
            return Err(PermitError::Forged);
        }
        Ok(Permit { binding: wire.binding, decision: wire.decision, mac: wire.mac })
    }

    /// Decision + permit issuance once any approval reference has been verified by the caller.
    pub(crate) fn issue(&self, subject: &Subject, action: &Action, resource: &Resource, ctx: &RequestContext) -> Result<Permit, Denied> {
        if self.inner.policies.is_poisoned() {
            return Err(deny(Reason::NoMatchingGrant, "enforcer-poisoned"));
        }
        let (policy, version) = self.installed(subject.tenant_id);
        let d = authorize(&policy, subject, action, resource, ctx);
        if !d.allowed {
            return Err(Denied(d));
        }
        let binding = PermitBinding {
            permit_id: Uuid::new_v4(),
            principal: subject.id.clone(),
            principal_kind: subject.kind,
            principal_tenant: subject.tenant_id,
            acting_for: subject.on_behalf_of.as_ref().map(|h| h.id.clone()),
            resource_tenant: resource.tenant_id,
            resource_type: resource.resource_type.clone(),
            resource_id: resource.id.clone(),
            requested_fields: resource.fields.clone(),
            verb: action.verb,
            action_resource_type: action.resource_type.clone(),
            policy_version: version,
            constraints_digest: constraints_digest(subject, resource),
            approval_ref: ctx.approval_ref.clone(),
            channel: ctx.channel,
            issued_at: ctx.now,
            expires_at: ctx.now + self.inner.permit_ttl,
        };
        let mac = self.sign(&binding, &d);
        Ok(Permit { binding, decision: d, mac })
    }

    fn sign(&self, b: &PermitBinding, d: &Decision) -> String {
        let mut m = <Hmac<Sha256> as Mac>::new_from_slice(&self.inner.key).unwrap_or_else(|_| unreachable!("HMAC accepts any key length"));
        m.update(serde_json::to_string(b).unwrap_or_default().as_bytes());
        m.update(b"|");
        m.update(serde_json::to_string(d).unwrap_or_default().as_bytes());
        hex::encode(m.finalize().into_bytes())
    }

    /// Check that `permit` is genuine, unexpired, and bound to exactly this operation.
    pub fn verify(
        &self,
        permit: &Permit,
        subject: &Subject,
        action: &Action,
        resource: &Resource,
        ctx: &RequestContext,
    ) -> Result<(), PermitError> {
        let expected = self.sign(&permit.binding, &permit.decision);
        if Sha256::digest(expected.as_bytes()) != Sha256::digest(permit.mac.as_bytes()) {
            return Err(PermitError::Forged);
        }
        let b = &permit.binding;
        let checks: [(&'static str, bool); 12] = [
            ("principal", b.principal == subject.id && b.principal_kind == subject.kind),
            ("tenant", b.principal_tenant == subject.tenant_id),
            ("delegator", b.acting_for == subject.on_behalf_of.as_ref().map(|h| h.id.clone())),
            ("resource tenant", b.resource_tenant == resource.tenant_id),
            ("resource type", b.resource_type == resource.resource_type),
            ("resource id", b.resource_id == resource.id),
            ("field set", b.requested_fields == resource.fields),
            ("action", b.verb == action.verb),
            ("action resource type", b.action_resource_type == action.resource_type),
            ("constraints", b.constraints_digest == constraints_digest(subject, resource)),
            ("approval", b.approval_ref == ctx.approval_ref),
            ("channel", b.channel == ctx.channel),
        ];
        if let Some((what, _)) = checks.iter().find(|(_, ok)| !ok) {
            return Err(PermitError::OperationMismatch(what));
        }
        if ctx.now >= b.expires_at || ctx.now < b.issued_at {
            return Err(PermitError::Expired);
        }
        Ok(())
    }

    /// Consume the permit for exactly this operation. Revalidates against the current policy
    /// (and approval) when the policy version changed, the operation is sensitive, or the permit
    /// is older than the revalidation window.
    pub fn redeem(
        &self,
        permit: Permit,
        subject: &Subject,
        action: &Action,
        resource: &Resource,
        ctx: &RequestContext,
    ) -> Result<Authorized, PermitError> {
        let approval = |r: &str| self.approval_matches(r, subject, action, resource, ctx.now);
        let auth = self.redeem_unrecorded(permit, subject, action, resource, ctx, &approval)?;
        self.record_in_memory(&auth.binding, ctx.now)?;
        Ok(auth)
    }

    /// Verify + revalidate without consuming. `approval` re-checks `ctx.approval_ref` against the
    /// approval store in use (memory or PostgreSQL).
    pub(crate) fn redeem_unrecorded(
        &self,
        permit: Permit,
        subject: &Subject,
        action: &Action,
        resource: &Resource,
        ctx: &RequestContext,
        approval: &dyn Fn(&str) -> Result<(), PermitError>,
    ) -> Result<Authorized, PermitError> {
        self.verify(&permit, subject, action, resource, ctx)?;
        let (policy, version) = self.installed(subject.tenant_id);
        let stale = version != permit.binding.policy_version;
        let delayed = ctx.now - permit.binding.issued_at > self.inner.revalidate_after;
        let mut obligations = permit.decision.obligations.clone();
        let revalidated = stale || delayed || is_sensitive(action, resource);
        if revalidated {
            if let Some(r) = ctx.approval_ref.as_deref() {
                approval(r).map_err(|_| PermitError::Revoked(Reason::ApprovalRequired))?;
            }
            let fresh = authorize(&policy, subject, action, resource, ctx);
            if !fresh.allowed {
                return Err(PermitError::Revoked(fresh.reason));
            }
            obligations = fresh.obligations;
        }
        let mut binding = permit.binding;
        binding.policy_version = version;
        Ok(Authorized { binding, obligations, revalidated })
    }

    /// The per-process single-use ledger (first line; the durable ledger is authoritative).
    pub(crate) fn record_in_memory(&self, b: &PermitBinding, now: DateTime<Utc>) -> Result<(), PermitError> {
        let mut ledger = self.inner.ledger.lock().map_err(|_| PermitError::AlreadyRedeemed)?;
        ledger.retain(|_, exp| *exp > now - Duration::minutes(5));
        if ledger.insert(b.permit_id, b.expires_at).is_some() {
            return Err(PermitError::AlreadyRedeemed);
        }
        Ok(())
    }

    /// Default lifetime of a recorded approval.
    pub fn approval_ttl(&self) -> Duration {
        self.inner.approval_ttl
    }

    /// Record a human approval. `approver_permit` must be an `Approve` permit on the same
    /// resource; the approver must be an MFA-authenticated human of the same tenant and must not
    /// be the requester. Returns the approval reference.
    pub fn record_approval(
        &self,
        approver: &Subject,
        approver_permit: Permit,
        request: ApprovalRequest,
        resource: &Resource,
        ctx: &RequestContext,
    ) -> Result<String, PermitError> {
        validate_approver(approver, &request, resource)?;
        self.redeem(approver_permit, approver, &Action::new(Verb::Approve, &request.resource_type), resource, ctx)?;
        let approval_ref = format!("apr_{}", Uuid::new_v4().simple());
        let a = Approval {
            approval_ref: approval_ref.clone(),
            request,
            approver: approver.id.clone(),
            approver_tenant: approver.tenant_id,
            approved_at: ctx.now,
            expires_at: ctx.now + self.inner.approval_ttl,
            revoked: false,
        };
        self.inner.approvals.write().map_err(|_| PermitError::ApprovalRejected("store unavailable"))?.insert(approval_ref.clone(), a);
        Ok(approval_ref)
    }

    pub fn revoke_approval(&self, approval_ref: &str) {
        if let Ok(mut g) = self.inner.approvals.write()
            && let Some(a) = g.get_mut(approval_ref)
        {
            a.revoked = true;
        }
    }

    pub fn approval(&self, approval_ref: &str) -> Option<Approval> {
        self.inner.approvals.read().ok().and_then(|g| g.get(approval_ref).cloned())
    }

    fn approval_matches(&self, r: &str, s: &Subject, a: &Action, res: &Resource, now: DateTime<Utc>) -> Result<(), PermitError> {
        let g = self.inner.approvals.read().map_err(|_| PermitError::ApprovalRejected("store unavailable"))?;
        let ap = g.get(r).ok_or(PermitError::ApprovalRejected("unknown approval"))?;
        approval_covers(ap, s, a, res, now)
    }
}

/// The approver rules shared by the in-memory and durable stores.
pub(crate) fn validate_approver(approver: &Subject, request: &ApprovalRequest, resource: &Resource) -> Result<(), PermitError> {
    if approver.kind != SubjectKind::Human || !approver.mfa || approver.on_behalf_of.is_some() {
        return Err(PermitError::ApprovalRejected("approver must be an MFA-authenticated human acting for themselves"));
    }
    if approver.id == request.requester {
        return Err(PermitError::ApprovalRejected("requester cannot approve their own request"));
    }
    if approver.tenant_id != request.tenant_id
        || resource.tenant_id != request.tenant_id
        || resource.resource_type != request.resource_type
        || resource.id != request.resource_id
    {
        return Err(PermitError::ApprovalRejected("approval must target the requested resource in the approver's tenant"));
    }
    Ok(())
}

/// Whether a recorded approval covers exactly this requester, resource and verb, now.
pub(crate) fn approval_covers(ap: &Approval, s: &Subject, a: &Action, res: &Resource, now: DateTime<Utc>) -> Result<(), PermitError> {
    let q = &ap.request;
    let ok = !ap.revoked
        && now < ap.expires_at
        && q.requester == s.id
        && q.tenant_id == s.tenant_id
        && q.tenant_id == res.tenant_id
        && q.resource_type == res.resource_type
        && q.resource_id == res.id
        && q.verb == a.verb
        && ap.approver != s.id;
    if ok { Ok(()) } else { Err(PermitError::ApprovalRejected("approval does not cover this operation")) }
}

#[cfg(test)]
mod permit_internal_tests {
    use super::*;

    fn human(id: &str, roles: &[&str], mfa: bool) -> Subject {
        Subject {
            tenant_id: Uuid::from_bytes([1; 16]),
            id: id.into(),
            kind: SubjectKind::Human,
            roles: roles.iter().map(|r| r.to_string()).collect(),
            attributes: BTreeMap::new(),
            clearance: Classification::Restricted,
            mfa,
            agent_id: None,
            on_behalf_of: None,
        }
    }

    fn entity() -> Resource {
        Resource {
            tenant_id: Uuid::from_bytes([1; 16]),
            resource_type: "entity".into(),
            id: Some("e1".into()),
            owner: None,
            classification: Classification::Internal,
            attributes: BTreeMap::new(),
            fields: BTreeSet::new(),
        }
    }

    fn ctx() -> RequestContext {
        RequestContext { now: Utc::now(), channel: Channel::Rest, approval_ref: None }
    }

    #[test]
    fn edited_binding_is_detected_as_forged() {
        let e = Enforcer::new();
        let s = human("alice", &["analyst"], false);
        let c = ctx();
        let mut p = e.check(&s, &Action::new(Verb::Read, "entity"), &entity(), &c).unwrap();
        p.binding.resource_id = Some("e2".into());
        let mut other = entity();
        other.id = Some("e2".into());
        assert_eq!(e.verify(&p, &s, &Action::new(Verb::Read, "entity"), &other, &c), Err(PermitError::Forged));
    }

    #[test]
    fn permit_from_another_enforcer_is_forged() {
        let a = Enforcer::new();
        let b = Enforcer::new();
        let s = human("alice", &["analyst"], false);
        let c = ctx();
        let p = a.check(&s, &Action::new(Verb::Read, "entity"), &entity(), &c).unwrap();
        assert_eq!(b.verify(&p, &s, &Action::new(Verb::Read, "entity"), &entity(), &c), Err(PermitError::Forged));
    }
}
