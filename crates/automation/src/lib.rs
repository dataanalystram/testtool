//! Axiom M7 automation core (pure; no I/O):
//!
//! * [`definition`] - `axiom.workflow/v1` definitions and their validation (acyclic, bounded).
//! * [`expr`] - the restricted condition language (no code execution, total, fail closed).
//! * [`gate`] - trigger gating: hidden objects never trigger and never reach a condition.
//! * [`runtime`] - run / step state machines, backoff, trigger idempotency keys, schedule slots.
//! * [`policy`] - resource types and role grants.
//! * [`events`] - event types produced / consumed (action_taken uses the M6 type).
//!
//! Every data change a workflow makes is an M5 agent draft executed by the M5 governed executor
//! (`axiom-agents-store-pg::exec`); this crate has no write path at all.

pub mod definition;
pub mod events;
pub mod expr;
pub mod gate;
pub mod policy;
pub mod runtime;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AutomationError {
    #[error("invalid: {0}")]
    Invalid(String),
    #[error("not found")]
    NotFound,
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("conflict: {0}")]
    Conflict(String),
}
