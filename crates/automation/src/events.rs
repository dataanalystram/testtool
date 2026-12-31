//! `axiom.action_taken/v1` (event type `outcomes.action_taken`), emitted for every executed (or
//! failed / cancelled) action step. `contract_shim`: mirrors `ActionTakenEvent` as defined by the
//! outcomes workstream (contracts backlog CB-2) until it moves into `axiom-contracts`; swap then.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const ACTION_TAKEN_SCHEMA: &str = "axiom.action_taken/v1";
pub const ACTION_TAKEN_EVENT_TYPE: &str = "outcomes.action_taken";
/// In-app notification feed events (no outbound channel in this milestone).
pub const NOTIFICATION_EVENT_TYPE: &str = "automation.notification";
/// The M6 outcome-breach event interface a workflow can trigger on (planned; see CONTRACTS.md).
pub const OUTCOME_BREACHED_EVENT_TYPE: &str = "outcomes.outcome_breached";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionTakenEvent {
    pub schema: String,
    pub event_id: Uuid,
    pub idempotency_key: String,
    pub action_type: String,
    /// Always `automation` from this producer.
    pub source: String,
    /// `workflow:<id>@<version>`.
    pub executed_by: String,
    /// `completed | failed | cancelled`.
    pub status: String,
    pub occurred_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recommendation_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub insight_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<Uuid>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<Uuid>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub markings: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_ref: Option<String>,
}

impl ActionTakenEvent {
    /// The event for one action step of one run (idempotent per run + step).
    #[allow(clippy::too_many_arguments)]
    pub fn for_step(
        run_id: Uuid,
        step: &str,
        workflow: &str,
        version: i32,
        action_type: &str,
        status: &str,
        occurred_at: DateTime<Utc>,
        targets: Vec<Uuid>,
        markings: BTreeSet<String>,
        approval_ref: Option<String>,
        insight_id: Option<String>,
    ) -> Self {
        Self {
            schema: ACTION_TAKEN_SCHEMA.into(),
            event_id: Uuid::now_v7(),
            idempotency_key: format!("automation:{run_id}:{step}"),
            action_type: action_type.into(),
            source: "automation".into(),
            executed_by: format!("workflow:{workflow}@{version}"),
            status: status.into(),
            occurred_at,
            outcome: None,
            recommendation_id: None,
            insight_id,
            targets,
            evidence: vec![],
            markings,
            approval_ref,
        }
    }
}
