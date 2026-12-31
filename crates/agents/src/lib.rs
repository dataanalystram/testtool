//! Axiom governed agent runtime core (M5). Storage-independent; the PostgreSQL store, durable
//! queue and executor live in `axiom-agents-store-pg`, the HTTP routes in `axiom-api`.
//!
//! * [`definition`] - agent definitions (purpose, tools, actions, markings ceiling, budgets),
//!   compiled into the tenant policy's `AgentProfile` and the session's `AgentPurpose`, and
//!   published as catalog AI assets.
//! * [`tools`] - the allowlisted tool registry; no tool can write or widen access.
//! * [`injection`] - untrusted-data wrapping, the fixed system prompt, an indicator scan.
//! * [`planner`] - the planning loop (allowlist, central authorization per tool call, step /
//!   token / time budgets, kill switch). Produces proposals only.
//! * [`drafts`] - the draft life cycle (requester edits, a different MFA human decides).
//! * [`executor`] - typed action-rule planning for M1 action types: dry-run diff, edits,
//!   compensation record.
//! * [`policy`] - resource types and grants for agents.
//! * [`eval`] - golden tasks and their scoring (the deterministic scripted model used to run them
//!   lives with the tests, `tests/support/script.rs`).
//!
//! Agents never authorise themselves: every decision is `axiom_authorization::authorize` with
//! the AgentSession subject (agent ∩ purpose ∩ human), and every write needs a recorded human
//! approval that is re-verified at execution.

pub mod definition;
pub mod drafts;
pub mod executor;
pub mod injection;
pub mod planner;
pub mod policy;
pub mod tools;

pub mod eval;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AgentError {
    #[error("invalid: {0}")]
    Invalid(String),
    /// Missing, or not visible to the caller (deliberately the same).
    #[error("not found")]
    NotFound,
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("not executable: {0}")]
    NotExecutable(String),
    #[error("agent is stopped by the kill switch")]
    Killed,
    #[error("storage error: {0}")]
    Storage(String),
}
