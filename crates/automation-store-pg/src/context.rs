//! The principal a workflow run executes as.
//!
//! A run never executes as its owner directly and never as an administrator: it executes as the
//! workflow's EXECUTOR AGENT (an M5 registry entry whose profile is the explicit, narrow grant:
//! allowed action types, classification ceiling, markings ceiling, never Export / Administer /
//! ExpandAccess) in a session ON BEHALF OF the owner, with the owner narrowed by the workflow's
//! own ceilings. The effective access is therefore agent ∩ purpose ∩ owner ∩ workflow ceiling,
//! re-checked by the central policy engine on every read and write.

use std::collections::BTreeSet;
use std::sync::Arc;

use axiom_agents::definition::{HumanSnapshot, session};
use axiom_agents_store_pg::exec::published;
use axiom_agents_store_pg::registry::{self, StoredAgent};
use axiom_authorization::{PolicySet, Subject};
use axiom_automation::definition::{Compiled, ValidationContext, WorkflowDefinition};
use axiom_ontology::model::OntologyDefinition;
use axiom_ontology::security::SecurityContext;
use axiom_tenancy::TenantTx;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::StoreError;
use crate::definitions::StoredVersion;

/// The owner as the run sees them: markings ∩ workflow ceiling, clearance ≤ workflow ceiling.
pub fn narrowed(owner: &HumanSnapshot, def: &WorkflowDefinition) -> HumanSnapshot {
    HumanSnapshot {
        id: owner.id.clone(),
        roles: owner.roles.clone(),
        clearance: owner.clearance.min(def.max_classification),
        markings: owner.markings.intersection(&def.markings_ceiling).cloned().collect(),
        groups: owner.groups.clone(),
    }
}

/// What validation needs from the environment: the published ontology and the agent allowlist.
pub async fn validation_context(tx: &mut TenantTx, agent_id: &str) -> Result<(ValidationContext, Option<StoredAgent>), StoreError> {
    let onto = published(tx).await.ok().map(|(_, d)| d);
    let agent = registry::current(tx, agent_id).await?;
    let mut cx = ValidationContext { agent_actions: agent.as_ref().map(|a| a.def.allowed_actions.clone()), ..ValidationContext::default() };
    if let Some(d) = &onto {
        cx.ontology_actions = d.action_types.iter().map(|a| a.api_name.clone()).collect();
        cx.event_types = d.event_types.iter().map(|e| e.api_name.clone()).collect();
        cx.object_types = d.object_types.iter().map(|o| o.api_name.clone()).collect();
    }
    Ok((cx, agent))
}

/// Everything needed to run (or simulate) one workflow version.
#[derive(Debug, Clone)]
pub struct RunContext {
    pub version: StoredVersion,
    pub compiled: Compiled,
    pub agent: StoredAgent,
    /// The owner narrowed by the workflow ceilings (what the agent session acts for).
    pub human: HumanSnapshot,
    pub ontology: Option<OntologyDefinition>,
}

impl RunContext {
    /// Load a version with its PINNED agent version and re-validate it against the CURRENT
    /// published ontology (an action type that disappeared fails the run, never runs blind).
    pub async fn load(tx: &mut TenantTx, version: StoredVersion) -> Result<RunContext, StoreError> {
        let agent_version = version.agent_version.ok_or_else(|| StoreError::Conflict("the workflow version is not published".into()))?;
        let agent = registry::version(tx, &version.executor_agent, agent_version)
            .await?
            .ok_or_else(|| StoreError::Conflict("the executor agent version no longer exists".into()))?;
        let (mut cx, _) = validation_context(tx, &version.executor_agent).await?;
        cx.agent_actions = Some(agent.def.allowed_actions.clone());
        let compiled = version.definition.compile(&cx).map_err(|is| {
            StoreError::Invalid(format!(
                "the workflow no longer validates: {}",
                is.iter().map(|i| format!("{} {}", i.pointer, i.message)).collect::<Vec<_>>().join("; ")
            ))
        })?;
        let ontology = published(tx).await.ok().map(|(_, d)| d);
        let human = narrowed(&version.owner, &version.definition);
        Ok(RunContext { version, compiled, agent, human, ontology })
    }

    /// The agent-session subject for `session_run` (an M5 agent run id; `Uuid::nil()` for
    /// trigger evaluation before any run exists).
    pub fn subject(&self, tenant: Uuid, session_run: Uuid, started_at: DateTime<Utc>, now: DateTime<Utc>) -> Result<Subject, StoreError> {
        session(&self.agent.def, &self.agent.action_needs, tenant, session_run, &self.human, started_at)
            .subject(now)
            .map_err(|e| StoreError::Forbidden(format!("agent session refused: {e}")))
    }

    /// The security context reads (trigger gating, conditions) are evaluated in.
    pub fn security(&self, tenant: Uuid, policy: Arc<PolicySet>, now: DateTime<Utc>) -> Result<SecurityContext, StoreError> {
        let s = self.subject(tenant, Uuid::nil(), now, now)?;
        let marks: BTreeSet<String> = s.markings();
        Ok(SecurityContext { now, ..SecurityContext::new(s, policy, marks) })
    }
}
