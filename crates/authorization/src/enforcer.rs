//! The single enforcement API used by every channel (REST handlers, future MCP tools, graph
//! expansion, jobs). A [`Permit`] can only be obtained from [`Enforcer::check`], so code paths
//! that require one cannot be reached without a decision.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use uuid::Uuid;

use crate::{Action, Decision, PolicySet, Reason, RequestContext, Resource, Subject, authorize, default_policy};

/// Proof that an action was authorized. Not constructible outside this module.
#[derive(Debug, Clone)]
pub struct Permit {
    decision: Decision,
}

impl Permit {
    pub fn decision(&self) -> &Decision {
        &self.decision
    }
}

#[derive(Debug, Clone)]
pub struct Denied(pub Decision);

#[derive(Debug, Clone, Default)]
pub struct Enforcer {
    policies: Arc<RwLock<HashMap<Uuid, Arc<PolicySet>>>>,
}

impl Enforcer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Install or replace a tenant's policy set.
    pub fn set_policy(&self, policy: PolicySet) {
        if let Ok(mut g) = self.policies.write() {
            g.insert(policy.tenant_id, Arc::new(policy));
        }
    }

    pub fn policy_for(&self, tenant: Uuid) -> Arc<PolicySet> {
        if let Ok(g) = self.policies.read() {
            if let Some(p) = g.get(&tenant) {
                return p.clone();
            }
        }
        Arc::new(default_policy(tenant))
    }

    pub fn check(&self, subject: &Subject, action: &Action, resource: &Resource, ctx: &RequestContext) -> Result<Permit, Denied> {
        // Fail closed if the policy lock is poisoned.
        if self.policies.is_poisoned() {
            return Err(Denied(Decision {
                allowed: false,
                reason: Reason::NoMatchingGrant,
                matched: vec!["enforcer-poisoned".into()],
                obligations: crate::Obligations { visible_fields: None, dry_run_only: false },
            }));
        }
        let policy = self.policy_for(subject.tenant_id);
        let d = authorize(&policy, subject, action, resource, ctx);
        if d.allowed { Ok(Permit { decision: d }) } else { Err(Denied(d)) }
    }
}
