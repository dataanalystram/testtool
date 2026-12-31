//! Event types this workstream produces or consumes. The `axiom.action_taken/v1` payload itself
//! is NOT redefined here: the store crate uses `axiom_outcomes::actions::ActionTakenEvent`
//! (the outcomes workstream's definition, contracts backlog CB-2) so the wire shape cannot drift.

/// `event_type` of the action-taken envelope (M6 interface).
pub const ACTION_TAKEN_EVENT_TYPE: &str = "outcomes.action_taken";
/// In-app notification feed events (no outbound channel in this milestone).
pub const NOTIFICATION_EVENT_TYPE: &str = "automation.notification";
/// Run lifecycle events.
pub const RUN_STARTED_EVENT_TYPE: &str = "automation.run.started";
pub const RUN_FINISHED_EVENT_TYPE: &str = "automation.run.finished";
/// The outcome-breach event interface a workflow can trigger on (planned producer: M6; payload
/// `{outcome, outcome_id?, subject_entity_id?, markings[], classification?}`; see CONTRACTS.md).
pub const OUTCOME_BREACHED_EVENT_TYPE: &str = "outcomes.outcome_breached";

/// Idempotency key (and outbox key) of the action-taken event of one step of one run.
pub fn action_taken_key(run_id: uuid::Uuid, step: &str) -> String {
    format!("automation-action:{run_id}:{step}")
}
