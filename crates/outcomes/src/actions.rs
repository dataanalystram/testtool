//! Recommended actions and the "action taken" event interface.
//!
//! M5 agents and M7 automation are not merged yet, so this module DEFINES the interface they use
//! to tell Outcomes that something was done: an [`ActionTakenEvent`] (`axiom.action_taken/v1`),
//! which travels either over HTTP (`POST /api/v1/outcomes/actions`) or as the payload of a
//! contracts [`EventEnvelope`] (`event_type = outcomes.action_taken`) through the transactional
//! outbox. The event holds references and ids only. Recording an action never changes an
//! outcome's status: an activity is not an outcome (see [`crate::progress`]).

use std::collections::BTreeSet;

use axiom_authorization::Classification;
use axiom_contracts::events::EventEnvelope;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::spec::{Issue, valid_marking, valid_name};

/// Schema identifier of the event payload.
pub const ACTION_TAKEN_SCHEMA: &str = "axiom.action_taken/v1";
/// `event_type` of the envelope carrying an [`ActionTakenEvent`].
pub const ACTION_TAKEN_EVENT_TYPE: &str = "outcomes.action_taken";
/// Clock skew tolerated for `occurred_at` in the future.
pub const MAX_FUTURE_SKEW_SECONDS: i64 = 300;
/// How far in the past `occurred_at` may lie when the event is recorded (back-dating bound,
/// 7 days; also a database CHECK against the server-set `recorded_at`). Producers deliver
/// within this lag; a later delivery is refused rather than allowed to move an intervention
/// instant backwards.
pub const MAX_REPORTING_LAG_SECONDS: i64 = 7 * 24 * 3600;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionSource {
    Agent,
    Automation,
    Human,
}

impl ActionSource {
    pub fn as_str(self) -> &'static str {
        match self {
            ActionSource::Agent => "agent",
            ActionSource::Automation => "automation",
            ActionSource::Human => "human",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "agent" => Some(ActionSource::Agent),
            "automation" => Some(ActionSource::Automation),
            "human" => Some(ActionSource::Human),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionStatus {
    Completed,
    Failed,
    Cancelled,
}

impl ActionStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            ActionStatus::Completed => "completed",
            ActionStatus::Failed => "failed",
            ActionStatus::Cancelled => "cancelled",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "completed" => Some(ActionStatus::Completed),
            "failed" => Some(ActionStatus::Failed),
            "cancelled" => Some(ActionStatus::Cancelled),
            _ => None,
        }
    }
}

/// What the producer (agent runtime, workflow engine, or a person) reports.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionTakenEvent {
    pub schema: String,
    /// Producer-side id; together with `idempotency_key` it makes delivery at-least-once safe.
    pub event_id: Uuid,
    pub idempotency_key: String,
    /// Ontology action type that was executed (for example `open_exposure_review`).
    pub action_type: String,
    pub source: ActionSource,
    /// Agent id / workflow id / reference of the executor as the producer names it
    /// (informational; the authenticated reporter is recorded separately by the server).
    pub executed_by: String,
    pub status: ActionStatus,
    pub occurred_at: DateTime<Utc>,
    /// Outcome name this action is meant to move (a reference; never resolved for the producer).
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
    /// Markings a reader must hold to see this record.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub markings: BTreeSet<String>,
    /// Approval reference when the action needed one (M0.2 approval store).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_ref: Option<String>,
}

/// `ins_` + 32 lowercase hex (M4 insight id).
pub fn valid_insight_id(s: &str) -> bool {
    s.strip_prefix("ins_").is_some_and(|h| h.len() == 32 && h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}

fn printable(s: &str, max: usize) -> bool {
    !s.is_empty() && s.chars().count() <= max && !s.chars().any(char::is_control)
}

impl ActionTakenEvent {
    pub fn validate(&self, now: DateTime<Utc>) -> Result<(), Vec<Issue>> {
        let mut is = Vec::new();
        if self.schema != ACTION_TAKEN_SCHEMA {
            is.push(Issue::new("schema", format!("must be {ACTION_TAKEN_SCHEMA}")));
        }
        if !printable(&self.idempotency_key, 200) {
            is.push(Issue::new("idempotency_key", "1..=200 printable characters"));
        }
        if !valid_name(&self.action_type) {
            is.push(Issue::new("action_type", "must be an action type name"));
        }
        if !printable(&self.executed_by, 256) {
            is.push(Issue::new("executed_by", "1..=256 printable characters"));
        }
        if self.occurred_at > now + Duration::seconds(MAX_FUTURE_SKEW_SECONDS) {
            is.push(Issue::new("occurred_at", "must not be in the future"));
        }
        if self.occurred_at < now - Duration::seconds(MAX_REPORTING_LAG_SECONDS) {
            is.push(Issue::new("occurred_at", "must not be more than 7 days before the event is recorded"));
        }
        if self.outcome.as_deref().is_some_and(|o| !valid_name(o)) {
            is.push(Issue::new("outcome", "must be an outcome name"));
        }
        if self.insight_id.as_deref().is_some_and(|i| !valid_insight_id(i)) {
            is.push(Issue::new("insight_id", "must be an axiom.insight/v1 id"));
        }
        if self.targets.len() > 64 || self.evidence.len() > 64 {
            is.push(Issue::new("targets", "at most 64 targets and 64 evidence ids"));
        }
        if self.markings.len() > 16 || !self.markings.iter().all(|m| valid_marking(m)) {
            is.push(Issue::new("markings", "at most 16 marking labels matching [a-z0-9_-]{1,64}"));
        }
        if self.approval_ref.as_deref().is_some_and(|a| !printable(a, 200)) {
            is.push(Issue::new("approval_ref", "1..=200 printable characters"));
        }
        if is.is_empty() { Ok(()) } else { Err(is) }
    }

    /// Read the event from an outbox envelope (the asynchronous path for M5 / M7).
    pub fn from_envelope(env: &EventEnvelope) -> Result<ActionTakenEvent, Vec<Issue>> {
        if env.event_type != ACTION_TAKEN_EVENT_TYPE {
            return Err(vec![Issue::new("event_type", format!("must be {ACTION_TAKEN_EVENT_TYPE}"))]);
        }
        let ev: ActionTakenEvent = serde_json::from_value(env.payload.clone()).map_err(|e| vec![Issue::new("payload", e.to_string())])?;
        if ev.event_id != env.event_id || ev.idempotency_key != env.idempotency_key {
            return Err(vec![Issue::new("payload", "event_id and idempotency_key must equal the envelope's")]);
        }
        Ok(ev)
    }
}

/// A stored action-taken record (the event plus what the server added).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActionTaken {
    pub id: Uuid,
    pub event: ActionTakenEvent,
    pub reported_by: String,
    pub recorded_at: DateTime<Utc>,
    pub clearance: Classification,
}

/// A recommendation: an insight the caller could see, turned into a proposed action for an
/// outcome. Its markings are the union of the insight's and the outcome's.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Recommendation {
    pub id: Uuid,
    pub outcome: String,
    pub insight_id: String,
    pub action_type: String,
    pub rationale: String,
    /// The insight's label at the time it was recommended.
    pub insight_label: axiom_intelligence::Label,
    pub markings: BTreeSet<String>,
    pub clearance: Classification,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
}

/// Whether an action is attested for `outcome`: it names the outcome and carries every marking
/// of the outcome (which ingestion only accepts from a reporter who could see the outcome and
/// holds those markings). Only attested actions count as activities of the outcome or can set
/// its intervention instant.
pub fn attested(a: &ActionTaken, outcome: &str, outcome_markings: &BTreeSet<String>) -> bool {
    a.event.outcome.as_deref() == Some(outcome) && outcome_markings.is_subset(&a.event.markings)
}
