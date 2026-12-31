//! The principal a workflow run executes as.
//!
//! A run never executes as its owner directly and never as an administrator: it executes as the
//! workflow's EXECUTOR AGENT (an M5 registry entry whose profile is the explicit, narrow grant:
//! allowed action types, classification ceiling, markings ceiling, never Export / Administer /
//! ExpandAccess) in a session ON BEHALF OF the owner, with the owner narrowed by the workflow's
//! own ceilings. The effective access is therefore agent ∩ purpose ∩ owner ∩ workflow ceiling,
//! re-checked by the central policy engine on every read and write.
//!
//! Owner freshness: the owner part is NOT frozen at certification. It is the intersection of the
//! version's snapshot and the owner's latest ATTESTATION (`axiom.automation_owner_attestations`,
//! written only by the owner from their own validated token; refreshes need MFA). An attestation
//! older than [`OWNER_ATTESTATION_MAX_AGE_HOURS`], or followed by a session revocation recorded for
//! the owner (`axiom.subject_revoked_since`, durable: it does not lapse with the revocation row's
//! TTL), is not fresh: no trigger starts a run and the worker pauses in-flight runs until the owner
//! re-attests (or the run times out).
//!
//! Owner status (M0.4): an owner who is DISABLED or OFFBOARDED in the tenant
//! (`axiom.principal_inactive`, set by an MFA administrator) is checked first, whatever the
//! attestation says: no run starts and in-flight runs FAIL (they do not pause).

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

/// Maximum age of an owner attestation (matches the 24 h M5 agent-session bound).
pub const OWNER_ATTESTATION_MAX_AGE_HOURS: i64 = 24;

/// Whether the owner's authority may be used now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnerState {
    Fresh,
    /// No attestation row (never attested).
    Missing,
    /// Older than [`OWNER_ATTESTATION_MAX_AGE_HOURS`].
    Expired,
    /// A session revocation for the owner was recorded after the attestation.
    Revoked,
    /// The owner is disabled or offboarded in the tenant (runs fail, never resume).
    Disabled,
}

impl OwnerState {
    /// Stable reason string (audit policy, run outcome marker, API problem code).
    pub fn reason(self) -> &'static str {
        match self {
            OwnerState::Fresh => "owner_attestation_fresh",
            OwnerState::Missing => "owner_attestation_missing",
            OwnerState::Expired => "owner_attestation_expired",
            OwnerState::Revoked => "owner_session_revoked",
            OwnerState::Disabled => "owner_disabled",
        }
    }
}

/// The intersection of two snapshots of the same owner (roles, markings, groups intersected;
/// the lower clearance).
pub fn intersect(a: &HumanSnapshot, b: &HumanSnapshot) -> HumanSnapshot {
    HumanSnapshot {
        id: a.id.clone(),
        roles: a.roles.intersection(&b.roles).cloned().collect(),
        clearance: a.clearance.min(b.clearance),
        markings: a.markings.intersection(&b.markings).cloned().collect(),
        groups: a.groups.intersection(&b.groups).cloned().collect(),
    }
}

/// The owner's attestation of a workflow: (snapshot, attested_at).
pub async fn attestation(tx: &mut TenantTx, workflow_id: &str) -> Result<Option<(HumanSnapshot, DateTime<Utc>)>, StoreError> {
    let r: Option<(serde_json::Value, DateTime<Utc>)> =
        sqlx::query_as("SELECT snapshot, attested_at FROM axiom.automation_owner_attestations WHERE workflow_id = $1")
            .bind(workflow_id)
            .fetch_optional(tx.conn())
            .await?;
    r.map(|(s, at)| Ok((serde_json::from_value(s)?, at))).transpose()
}

/// Whether a session revocation for `subject` was issued at or after `since` (durable
/// per-subject marks; not bounded by the revocation rows' TTL).
pub async fn revoked_since(tx: &mut TenantTx, subject: &str, since: DateTime<Utc>) -> Result<bool, StoreError> {
    Ok(axiom_authorization::principals::subject_revoked_since(tx, subject, since).await?)
}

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
    /// When the owner last attested (`None` = never).
    pub attested_at: Option<DateTime<Utc>>,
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
        let att = attestation(tx, &version.workflow_id).await?;
        let owner = match &att {
            Some((snap, _)) if snap.id == version.owner_id => intersect(&version.owner, snap),
            _ => version.owner.clone(),
        };
        let attested_at = att.filter(|(s, _)| s.id == version.owner_id).map(|(_, at)| at);
        let human = narrowed(&owner, &version.definition);
        Ok(RunContext { version, compiled, agent, human, ontology, attested_at })
    }

    /// Whether the owner's authority is fresh at `now` (see the module docs).
    pub async fn owner_state(&self, tx: &mut TenantTx, now: DateTime<Utc>) -> Result<OwnerState, StoreError> {
        if axiom_authorization::principals::is_inactive(tx, &self.version.owner_id).await? {
            return Ok(OwnerState::Disabled);
        }
        let Some(at) = self.attested_at else { return Ok(OwnerState::Missing) };
        if now - at > chrono::Duration::hours(OWNER_ATTESTATION_MAX_AGE_HOURS) {
            return Ok(OwnerState::Expired);
        }
        if revoked_since(tx, &self.version.owner_id, at).await? {
            return Ok(OwnerState::Revoked);
        }
        Ok(OwnerState::Fresh)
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
