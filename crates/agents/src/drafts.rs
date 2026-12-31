//! The draft (proposed action) life cycle. Pure; the PostgreSQL store enforces the same graph
//! with a trigger, and binds every decision to the transaction's authenticated principal.
//!
//! ```text
//! pending_approval --edit(requester)--> pending_approval (version + 1)
//! pending_approval --request_changes(reviewer)--> changes_requested --edit(requester)--> pending_approval
//! pending_approval --approve(reviewer, MFA, not the requester)--> approved --execute--> executed | failed
//! pending_approval | changes_requested --reject(reviewer)--> rejected
//! pending_approval | changes_requested --cancel(requester)--> cancelled
//! executed --compensate(reviewer)--> compensated
//! ```

use serde::{Deserialize, Serialize};

use crate::AgentError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DraftStatus {
    PendingApproval,
    ChangesRequested,
    Approved,
    Rejected,
    Cancelled,
    Executed,
    Failed,
    Compensated,
}

impl DraftStatus {
    pub const ALL: [DraftStatus; 8] = [
        DraftStatus::PendingApproval,
        DraftStatus::ChangesRequested,
        DraftStatus::Approved,
        DraftStatus::Rejected,
        DraftStatus::Cancelled,
        DraftStatus::Executed,
        DraftStatus::Failed,
        DraftStatus::Compensated,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            DraftStatus::PendingApproval => "pending_approval",
            DraftStatus::ChangesRequested => "changes_requested",
            DraftStatus::Approved => "approved",
            DraftStatus::Rejected => "rejected",
            DraftStatus::Cancelled => "cancelled",
            DraftStatus::Executed => "executed",
            DraftStatus::Failed => "failed",
            DraftStatus::Compensated => "compensated",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|d| d.as_str() == s)
    }
    pub fn is_terminal(self) -> bool {
        matches!(self, DraftStatus::Rejected | DraftStatus::Cancelled | DraftStatus::Failed | DraftStatus::Compensated)
    }
}

/// Who is acting on a draft, relative to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Actor {
    /// The human the agent run acts for.
    Requester,
    /// Another human holding the reviewer grant (MFA checked by authorization).
    Reviewer,
    /// The runtime (execution worker).
    System,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DraftEvent {
    Edit,
    RequestChanges,
    Approve,
    Reject,
    Cancel,
    ExecuteSucceeded,
    ExecuteFailed,
    Compensate,
}

impl DraftEvent {
    /// Parse a reviewer decision as the web panel sends it.
    pub fn parse_decision(s: &str) -> Option<Self> {
        match s {
            "approve" | "approved" => Some(DraftEvent::Approve),
            "reject" | "rejected" => Some(DraftEvent::Reject),
            "request_changes" | "changes_requested" => Some(DraftEvent::RequestChanges),
            _ => None,
        }
    }
}

/// The next status, or why the event is not allowed. The requester can never decide on their
/// own draft, and a reviewer can never edit it (they request changes instead).
pub fn transition(from: DraftStatus, event: DraftEvent, actor: Actor) -> Result<DraftStatus, AgentError> {
    use DraftEvent as E;
    use DraftStatus as S;
    let ok = |to| Ok(to);
    match (from, event, actor) {
        (S::PendingApproval | S::ChangesRequested, E::Edit, Actor::Requester) => ok(S::PendingApproval),
        (S::PendingApproval, E::RequestChanges, Actor::Reviewer) => ok(S::ChangesRequested),
        (S::PendingApproval, E::Approve, Actor::Reviewer) => ok(S::Approved),
        (S::PendingApproval | S::ChangesRequested, E::Reject, Actor::Reviewer) => ok(S::Rejected),
        (S::PendingApproval | S::ChangesRequested, E::Cancel, Actor::Requester) => ok(S::Cancelled),
        (S::Approved, E::ExecuteSucceeded, Actor::System) => ok(S::Executed),
        (S::Approved, E::ExecuteFailed, Actor::System) => ok(S::Failed),
        (S::Executed, E::Compensate, Actor::Reviewer) => ok(S::Compensated),
        (_, E::Approve | E::Reject | E::RequestChanges, Actor::Requester) => {
            Err(AgentError::Forbidden("the requester cannot decide on their own draft".into()))
        }
        _ => Err(AgentError::Conflict(format!("{} cannot {:?} as {:?}", from.as_str(), event, actor))),
    }
}
