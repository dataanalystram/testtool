//! Agent definitions: what an agent is for, what it may touch, and its limits. A definition is
//! registered by an MFA-authenticated administrator, compiled into an `AgentProfile` in the
//! tenant policy (the only place authorization reads it) and published as a catalog AI asset.

use std::collections::{BTreeMap, BTreeSet};

use axiom_authorization::{
    AgentProfile, AgentPurpose, AgentSession, Classification, ExecutionMode, Subject, SubjectKind, Verb, valid_marking,
};
use axiom_catalog::model::{AssetType, NewAsset};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::AgentError;
use crate::policy::ONTOLOGY_ACTION;

/// How an agent may act. Delegated (unapproved) writes do not exist in M5.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentMode {
    /// Reads and answers only; any proposal is refused.
    ReadOnly,
    /// May propose typed ontology actions; each executes only after a second human approves.
    ApprovalRequired,
}

/// Hard limits of one run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Budgets {
    /// Model turns + tool calls.
    pub max_steps: u32,
    /// Model tokens (input + output) across the run.
    pub max_tokens: u64,
    /// Wall-clock time of the planning loop.
    pub max_wall_ms: u64,
    /// Drafts one run may create.
    pub max_proposals: u32,
}

impl Default for Budgets {
    fn default() -> Self {
        Self { max_steps: 12, max_tokens: 50_000, max_wall_ms: 60_000, max_proposals: 3 }
    }
}

/// Upper bounds a definition may ask for.
pub const MAX_STEPS: u32 = 64;
pub const MAX_TOKENS: u64 = 2_000_000;
pub const MAX_WALL_MS: u64 = 15 * 60 * 1000;
pub const MAX_PROPOSALS: u32 = 20;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentDefinition {
    /// `^[a-z][a-z0-9_-]{2,63}$`; also the agent's principal id.
    pub agent_id: String,
    pub display_name: String,
    #[serde(default)]
    pub description: String,
    /// The approved objective (shown to reviewers and put in the system prompt).
    pub objective: String,
    /// Purpose name the session is scoped to (`^[a-z][a-z0-9_]{1,63}$`).
    pub purpose: String,
    pub allowed_tools: BTreeSet<String>,
    /// Ontology action types (api names) the agent may propose.
    #[serde(default)]
    pub allowed_actions: BTreeSet<String>,
    /// Markings the agent's sessions may ever hold (intersected with the human's).
    #[serde(default)]
    pub markings_ceiling: BTreeSet<String>,
    pub max_classification: Classification,
    /// Gateway model ids in preference order (approved failover).
    pub model_preference: Vec<String>,
    #[serde(default)]
    pub budgets: Budgets,
    pub mode: AgentMode,
}

fn ident(s: &str, min: usize, max: usize, extra: &[u8]) -> bool {
    (min..=max).contains(&s.len())
        && s.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || extra.contains(&b))
}

fn text(s: &str, max: usize) -> bool {
    s.len() <= max && !s.chars().any(|c| c.is_control() && c != '\n')
}

impl AgentDefinition {
    pub fn validate(&self, known_tools: &BTreeSet<String>) -> Result<(), AgentError> {
        let bad = |m: &str| Err(AgentError::Invalid(m.to_string()));
        if !ident(&self.agent_id, 3, 64, b"-") {
            return bad("agent_id must match ^[a-z][a-z0-9_-]{2,63}$");
        }
        if !ident(&self.purpose, 2, 64, b"") {
            return bad("purpose must match ^[a-z][a-z0-9_]{1,63}$");
        }
        if self.display_name.trim().is_empty() || !text(&self.display_name, 200) || self.display_name.contains('\n') {
            return bad("display_name must be 1..=200 bytes on one line");
        }
        if self.objective.trim().is_empty() || !text(&self.objective, 4000) || !text(&self.description, 8000) {
            return bad("objective (1..=4000) / description (<=8000) invalid");
        }
        if let Some(t) = self.allowed_tools.iter().find(|t| !known_tools.contains(*t)) {
            return Err(AgentError::Invalid(format!("unknown tool {t}")));
        }
        if self.allowed_tools.is_empty() {
            return bad("an agent needs at least one tool");
        }
        if self.allowed_actions.iter().any(|a| !ident(a, 1, 63, b"")) {
            return bad("allowed_actions must be ontology action api names");
        }
        if self.mode == AgentMode::ReadOnly && !self.allowed_actions.is_empty() {
            return bad("a read-only agent cannot list allowed_actions");
        }
        if self.markings_ceiling.iter().any(|m| !valid_marking(m)) {
            return bad("invalid marking label");
        }
        if self.model_preference.is_empty()
            || self.model_preference.len() > 8
            || self.model_preference.iter().any(|m| !ident(m, 1, 64, b"-."))
        {
            return bad("model_preference must list 1..=8 model ids");
        }
        let b = self.budgets;
        if b.max_steps == 0
            || b.max_steps > MAX_STEPS
            || b.max_tokens == 0
            || b.max_tokens > MAX_TOKENS
            || b.max_wall_ms == 0
            || b.max_wall_ms > MAX_WALL_MS
            || b.max_proposals > MAX_PROPOSALS
        {
            return bad("budgets out of range");
        }
        Ok(())
    }

    /// `(resource_type, verb)` pairs the agent needs: each allowed tool (Read), entity reads
    /// (tools read the ontology), Execute on ontology actions, and the object-level verbs the
    /// allowed actions' rules need (`action_needs`, from `executor::required_authz`).
    pub fn authz_actions(&self, action_needs: &BTreeSet<(String, Verb)>) -> BTreeSet<(String, Verb)> {
        let mut out: BTreeSet<(String, Verb)> = self.allowed_tools.iter().map(|t| (format!("tool:{t}"), Verb::Read)).collect();
        out.insert(("entity".into(), Verb::Read));
        out.insert(("entity".into(), Verb::List));
        out.insert(("relationship".into(), Verb::Read));
        if self.mode == AgentMode::ApprovalRequired && !self.allowed_actions.is_empty() {
            out.insert((ONTOLOGY_ACTION.into(), Verb::Execute));
            out.extend(action_needs.iter().cloned());
        }
        out
    }

    /// The registry profile compiled into the tenant policy. Mode is never `Delegated`.
    pub fn profile(&self, action_needs: &BTreeSet<(String, Verb)>, suspended: bool) -> AgentProfile {
        AgentProfile {
            agent_id: self.agent_id.clone(),
            allowed_tools: self.allowed_tools.clone(),
            allowed_actions: self.authz_actions(action_needs),
            max_classification: self.max_classification,
            mode: match self.mode {
                AgentMode::ReadOnly => ExecutionMode::ReadOnly,
                AgentMode::ApprovalRequired => ExecutionMode::ApprovalRequired,
            },
            suspended,
        }
    }

    pub fn purpose(&self, action_needs: &BTreeSet<(String, Verb)>) -> AgentPurpose {
        AgentPurpose {
            name: self.purpose.clone(),
            allowed_markings: self.markings_ceiling.clone(),
            max_classification: self.max_classification,
            allowed_actions: self.authz_actions(action_needs),
        }
    }

    /// The catalog AI asset describing this agent (metadata only; no secrets, no prompts with data).
    pub fn catalog_asset(&self, version: i32) -> NewAsset {
        NewAsset {
            asset_type: AssetType::Agent,
            qualified_name: format!("agents.{}", self.agent_id),
            name: self.display_name.clone(),
            description: Some(if self.description.is_empty() { self.objective.clone() } else { self.description.clone() }),
            parent_id: None,
            source_id: None,
            attributes: json!({
                "objective": self.objective,
                "purpose": self.purpose,
                "allowed_tools": self.allowed_tools,
                "allowed_actions": self.allowed_actions,
                "markings_ceiling": self.markings_ceiling,
                "max_classification": self.max_classification,
                "model_preference": self.model_preference,
                // Key names avoid the catalog's credential markers (e.g. "token").
                "budgets": {
                    "max_steps": self.budgets.max_steps,
                    "max_model_usage_units": self.budgets.max_tokens,
                    "max_wall_ms": self.budgets.max_wall_ms,
                    "max_proposals": self.budgets.max_proposals,
                },
                "mode": self.mode,
                "definition_version": version,
            }),
            classification: Classification::Internal,
            domain: Some("agents".into()),
            markings: BTreeSet::new(),
        }
    }
}

/// What the runtime keeps about the human a run acts for (taken from the validated token when
/// the run starts; MFA is never carried into an agent session).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HumanSnapshot {
    pub id: String,
    pub roles: BTreeSet<String>,
    pub clearance: Classification,
    pub markings: BTreeSet<String>,
    /// Keycloak group names (last path segment) for action submission criteria.
    #[serde(default)]
    pub groups: BTreeSet<String>,
}

impl HumanSnapshot {
    pub fn from_subject(s: &Subject, groups: BTreeSet<String>) -> Self {
        Self { id: s.id.clone(), roles: s.roles.clone(), clearance: s.clearance, markings: s.markings(), groups }
    }
    pub fn subject(&self, tenant: Uuid) -> Subject {
        Subject {
            tenant_id: tenant,
            id: self.id.clone(),
            kind: SubjectKind::Human,
            roles: self.roles.clone(),
            attributes: BTreeMap::new(),
            clearance: self.clearance,
            mfa: false,
            agent_id: None,
            on_behalf_of: None,
        }
        .with_markings(self.markings.iter().cloned())
    }
}

/// Lifetime of an agent session (a run must finish planning and execution within it).
pub const SESSION_TTL_HOURS: i64 = 24;

/// The scoped session of one run: this agent, for this human, for the definition's purpose.
pub fn session(
    def: &AgentDefinition,
    action_needs: &BTreeSet<(String, Verb)>,
    tenant: Uuid,
    run_id: Uuid,
    human: &HumanSnapshot,
    started_at: DateTime<Utc>,
) -> AgentSession {
    AgentSession {
        session_id: format!("run-{}", run_id.simple()),
        agent_id: def.agent_id.clone(),
        tenant_id: tenant,
        human: human.subject(tenant),
        purpose: def.purpose(action_needs),
        expires_at: started_at + chrono::Duration::hours(SESSION_TTL_HOURS),
    }
}
