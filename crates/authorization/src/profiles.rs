//! Durable agent policy profiles (M0.3, migration 20261231000010; feature `pg`).
//!
//! The [`AgentProfile`] of each agent (tools, `(resource_type, verb)` actions, classification
//! ceiling, execution mode, kill switch) lives in `axiom.agent_policy_profiles`, so every API
//! instance and every restart sees the same profile and a pulled kill switch stays pulled.
//!
//! * **Writes** go only through `axiom.put_agent_profile()` / `axiom.set_agent_suspended()`
//!   (SECURITY DEFINER). The writer is the transaction's bound principal, never a parameter:
//!   creating, replacing or resuming needs an MFA human with [`AGENT_PROFILE_CAPABILITY`];
//!   suspending needs [`AGENT_PROFILE_CAPABILITY`] or [`AGENT_SUSPEND_CAPABILITY`]. The API adds a
//!   capability to the `BoundPrincipal` only after an `Administer` permit on the agent was redeemed.
//! * Every change is a new version (optimistic concurrency) with an append-only history row.
//! * Rows are tenant data: RLS enabled + forced; the runtime role can only SELECT them.
//! * [`Enforcer::hydrate_agent_profiles`] loads the tenant's profiles into the enforcer's policy
//!   (replacing the in-memory agent map, fail closed for agents without a row). Call it at start-up
//!   per tenant and after each change. Store errors fail closed.
//!
//! Consumer: the agent runtime (workstream G) switches from re-seeding profiles in memory to
//! [`put_agent_profile`] + [`Enforcer::hydrate_agent_profiles`].

use std::collections::{BTreeMap, BTreeSet};

use axiom_tenancy::TenantTx;
use chrono::{DateTime, Utc};
use sqlx::Row;

use crate::{AgentProfile, Classification, Enforcer, ExecutionMode, Verb};

/// Capability for creating, replacing and resuming agent profiles (MFA human only).
pub const AGENT_PROFILE_CAPABILITY: &str = "policy.agent_profiles";
/// Capability for pulling an agent's kill switch (any principal kind; suspension only removes access).
pub const AGENT_SUSPEND_CAPABILITY: &str = "policy.agent_suspend";

/// A profile as stored, with its version and last writer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredAgentProfile {
    pub profile: AgentProfile,
    pub version: i64,
    pub updated_by: String,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProfileStoreError {
    #[error("refused by the database: the bound principal may not make this change")]
    Forbidden,
    #[error("agent profile version conflict")]
    Conflict,
    #[error("invalid agent profile: {0}")]
    Invalid(String),
    #[error("no profile for this agent")]
    NotFound,
    #[error("agent profile store unavailable")]
    Unavailable,
}

fn store_err(e: sqlx::Error) -> ProfileStoreError {
    match e {
        sqlx::Error::Database(d) => match d.code().as_deref() {
            Some("42501") => ProfileStoreError::Forbidden,
            Some("40001") => ProfileStoreError::Conflict,
            Some("22023") | Some("23514") => ProfileStoreError::Invalid(d.message().to_string()),
            Some("P0002") => ProfileStoreError::NotFound,
            _ => ProfileStoreError::Unavailable,
        },
        _ => ProfileStoreError::Unavailable,
    }
}

fn class_str(c: Classification) -> &'static str {
    match c {
        Classification::Public => "public",
        Classification::Internal => "internal",
        Classification::Confidential => "confidential",
        Classification::Restricted => "restricted",
    }
}

/// Wire name of an execution mode in the store.
pub fn mode_str(m: ExecutionMode) -> &'static str {
    match m {
        ExecutionMode::ReadOnly => "read_only",
        ExecutionMode::DryRun => "dry_run",
        ExecutionMode::ApprovalRequired => "approval_required",
        ExecutionMode::Delegated => "delegated",
    }
}

fn parse_mode(s: &str) -> Option<ExecutionMode> {
    Some(match s {
        "read_only" => ExecutionMode::ReadOnly,
        "dry_run" => ExecutionMode::DryRun,
        "approval_required" => ExecutionMode::ApprovalRequired,
        "delegated" => ExecutionMode::Delegated,
        _ => return None,
    })
}

fn actions_json(p: &AgentProfile) -> serde_json::Value {
    serde_json::Value::Array(p.allowed_actions.iter().map(|(t, v)| serde_json::json!([t, v.as_str()])).collect())
}

/// Parse a stored row. A row that does not parse (it cannot, given the table CHECKs, unless the
/// schema drifted) is rejected rather than half-loaded.
fn from_row(row: &sqlx::postgres::PgRow) -> Result<StoredAgentProfile, ProfileStoreError> {
    let get = |_| ProfileStoreError::Unavailable;
    let bad = || ProfileStoreError::Invalid("stored profile does not parse".into());
    let agent_id: String = row.try_get("agent_id").map_err(get)?;
    let tools: Vec<String> = row.try_get("allowed_tools").map_err(get)?;
    let actions: serde_json::Value = row.try_get("allowed_actions").map_err(get)?;
    let mut allowed_actions = BTreeSet::new();
    for a in actions.as_array().ok_or_else(bad)? {
        let pair = a.as_array().filter(|p| p.len() == 2).ok_or_else(bad)?;
        let (t, v) = (pair[0].as_str().ok_or_else(bad)?, pair[1].as_str().and_then(Verb::parse).ok_or_else(bad)?);
        allowed_actions.insert((t.to_string(), v));
    }
    let max: String = row.try_get("max_classification").map_err(get)?;
    let mode: String = row.try_get("mode").map_err(get)?;
    Ok(StoredAgentProfile {
        profile: AgentProfile {
            agent_id,
            allowed_tools: tools.into_iter().collect(),
            allowed_actions,
            max_classification: Classification::parse(&max).ok_or_else(bad)?,
            mode: parse_mode(&mode).ok_or_else(bad)?,
            suspended: row.try_get("suspended").map_err(get)?,
        },
        version: row.try_get("version").map_err(get)?,
        updated_by: row.try_get("updated_by").map_err(get)?,
        updated_at: row.try_get("updated_at").map_err(get)?,
    })
}

/// Create (`expected_version = None`) or replace (`Some(current version)`) an agent's profile.
/// The profile's `suspended` flag is ignored: a replace keeps the stored state and a new profile
/// starts active; use [`set_agent_suspended`] for the kill switch. Returns the new version.
pub async fn put_agent_profile(tx: &mut TenantTx, profile: &AgentProfile, expected_version: Option<i64>) -> Result<i64, ProfileStoreError> {
    let tools: Vec<&str> = profile.allowed_tools.iter().map(String::as_str).collect();
    sqlx::query_scalar("SELECT axiom.put_agent_profile($1, $2, $3, $4, $5, $6)")
        .bind(&profile.agent_id)
        .bind(&tools)
        .bind(actions_json(profile))
        .bind(class_str(profile.max_classification))
        .bind(mode_str(profile.mode))
        .bind(expected_version)
        .fetch_one(tx.conn())
        .await
        .map_err(store_err)
}

/// Pull (`true`) or release (`false`) an agent's kill switch. Idempotent; returns the version.
pub async fn set_agent_suspended(tx: &mut TenantTx, agent_id: &str, suspended: bool) -> Result<i64, ProfileStoreError> {
    sqlx::query_scalar("SELECT axiom.set_agent_suspended($1, $2)")
        .bind(agent_id)
        .bind(suspended)
        .fetch_one(tx.conn())
        .await
        .map_err(store_err)
}

/// One agent's stored profile in the transaction's tenant (`None` when it has none).
pub async fn load_agent_profile(tx: &mut TenantTx, agent_id: &str) -> Result<Option<StoredAgentProfile>, ProfileStoreError> {
    let row = sqlx::query(
        "SELECT agent_id, version, allowed_tools, allowed_actions, max_classification, mode, suspended, updated_by, updated_at
         FROM axiom.agent_policy_profiles WHERE agent_id = $1",
    )
    .bind(agent_id)
    .fetch_optional(tx.conn())
    .await
    .map_err(store_err)?;
    row.as_ref().map(from_row).transpose()
}

/// Every stored profile in the transaction's tenant, by agent id.
pub async fn load_agent_profiles(tx: &mut TenantTx) -> Result<Vec<StoredAgentProfile>, ProfileStoreError> {
    let rows = sqlx::query(
        "SELECT agent_id, version, allowed_tools, allowed_actions, max_classification, mode, suspended, updated_by, updated_at
         FROM axiom.agent_policy_profiles ORDER BY agent_id",
    )
    .fetch_all(tx.conn())
    .await
    .map_err(store_err)?;
    rows.iter().map(from_row).collect()
}

impl Enforcer {
    /// Load the transaction tenant's stored agent profiles into this enforcer's policy for that
    /// tenant (replacing its agent map; agents without a stored profile are then unknown and
    /// denied). Returns the new in-memory policy version.
    pub async fn hydrate_agent_profiles(&self, tx: &mut TenantTx) -> Result<u64, ProfileStoreError> {
        let tenant = tx.context().tenant_id().as_uuid();
        let agents: BTreeMap<String, AgentProfile> =
            load_agent_profiles(tx).await?.into_iter().map(|s| (s.profile.agent_id.clone(), s.profile)).collect();
        self.replace_agent_profiles(tenant, agents).map_err(|_| ProfileStoreError::Unavailable)
    }
}
