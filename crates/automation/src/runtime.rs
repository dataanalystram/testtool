//! The run and step state machines (pure). The PostgreSQL worker applies them; keeping them here
//! makes the invariants testable without a database:
//!
//! * an action step can only reach `succeeded` after the M5 draft it proposed was EXECUTED by
//!   the governed executor (which itself required a second human's MFA approval) - there is no
//!   transition from "proposed" to "succeeded" without that observation;
//! * an approval step only succeeds on a recorded human approval;
//! * terminal states are final; the step graph is acyclic, so every run terminates.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    Pending,
    Running,
    WaitingForApproval,
    Succeeded,
    Failed,
    Cancelled,
    Compensating,
    Compensated,
}

impl RunStatus {
    pub const ALL: [RunStatus; 8] = [
        RunStatus::Pending,
        RunStatus::Running,
        RunStatus::WaitingForApproval,
        RunStatus::Succeeded,
        RunStatus::Failed,
        RunStatus::Cancelled,
        RunStatus::Compensating,
        RunStatus::Compensated,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            RunStatus::Pending => "pending",
            RunStatus::Running => "running",
            RunStatus::WaitingForApproval => "waiting_for_approval",
            RunStatus::Succeeded => "succeeded",
            RunStatus::Failed => "failed",
            RunStatus::Cancelled => "cancelled",
            RunStatus::Compensating => "compensating",
            RunStatus::Compensated => "compensated",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|x| x.as_str() == s)
    }
    /// No further step runs.
    pub fn is_terminal(self) -> bool {
        matches!(self, RunStatus::Succeeded | RunStatus::Failed | RunStatus::Cancelled | RunStatus::Compensated)
    }
    /// Counts against the concurrency limit.
    pub fn is_active(self) -> bool {
        matches!(self, RunStatus::Pending | RunStatus::Running | RunStatus::WaitingForApproval)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepStatus {
    Pending,
    Running,
    Waiting,
    WaitingForApproval,
    Succeeded,
    Failed,
    Skipped,
    Cancelled,
    Compensated,
}

impl StepStatus {
    pub const ALL: [StepStatus; 9] = [
        StepStatus::Pending,
        StepStatus::Running,
        StepStatus::Waiting,
        StepStatus::WaitingForApproval,
        StepStatus::Succeeded,
        StepStatus::Failed,
        StepStatus::Skipped,
        StepStatus::Cancelled,
        StepStatus::Compensated,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            StepStatus::Pending => "pending",
            StepStatus::Running => "running",
            StepStatus::Waiting => "waiting",
            StepStatus::WaitingForApproval => "waiting_for_approval",
            StepStatus::Succeeded => "succeeded",
            StepStatus::Failed => "failed",
            StepStatus::Skipped => "skipped",
            StepStatus::Cancelled => "cancelled",
            StepStatus::Compensated => "compensated",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|x| x.as_str() == s)
    }
    pub fn is_terminal(self) -> bool {
        matches!(self, StepStatus::Succeeded | StepStatus::Failed | StepStatus::Skipped | StepStatus::Cancelled | StepStatus::Compensated)
    }
    /// The contracts `StepStatus` (coarser): waiting states map to `running`.
    pub fn contract(self) -> &'static str {
        match self {
            StepStatus::Pending => "pending",
            StepStatus::Running | StepStatus::Waiting | StepStatus::WaitingForApproval => "running",
            StepStatus::Succeeded => "succeeded",
            StepStatus::Failed | StepStatus::Cancelled => "failed",
            StepStatus::Skipped => "skipped",
            StepStatus::Compensated => "compensated",
        }
    }
}

/// Status of the M5 draft an action step proposed, as observed by the worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DraftObservation {
    PendingApproval,
    ChangesRequested,
    Approved,
    Executed,
    Failed,
    Rejected,
    Cancelled,
    Compensated,
}

impl DraftObservation {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "pending_approval" => Self::PendingApproval,
            "changes_requested" => Self::ChangesRequested,
            "approved" => Self::Approved,
            "executed" => Self::Executed,
            "failed" => Self::Failed,
            "rejected" => Self::Rejected,
            "cancelled" => Self::Cancelled,
            "compensated" => Self::Compensated,
            _ => return None,
        })
    }
}

/// Everything that can happen to a step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepEvent {
    /// The worker starts the step.
    Start,
    /// An action step's draft was proposed (dry run passed).
    Proposed,
    /// The worker observed the draft's status.
    Draft(DraftObservation),
    /// An approval step's approval was created.
    ApprovalRequested,
    /// A human decided the approval step (true = approved).
    Decided(bool),
    /// A wait step's timer is armed / has fired.
    Armed,
    Fired,
    /// Notify / branch steps finish immediately.
    Done,
    /// The step's deadline passed.
    TimedOut,
    /// The step was refused (authorization, validation, stale data) - final.
    Refused,
    /// The run was cancelled.
    Cancel,
    /// The executed draft was compensated.
    Compensated,
}

/// The step-level transition function. `Err` = the event is not allowed in this state.
pub fn step_transition(kind: &str, from: StepStatus, ev: StepEvent) -> Result<StepStatus, String> {
    use DraftObservation as D;
    use StepEvent as E;
    use StepStatus as S;
    let bad = || Err(format!("{kind} step: {:?} in state {}", ev, from.as_str()));
    if from.is_terminal() && !(from == S::Succeeded && kind == "action" && ev == E::Compensated) {
        return bad();
    }
    match (kind, from, ev) {
        (_, S::Pending, E::Start) => Ok(S::Running),
        (_, s, E::Cancel) if !s.is_terminal() => Ok(S::Cancelled),
        (_, S::Running, E::Refused) => Ok(S::Failed),
        ("action", S::Running, E::Proposed) => Ok(S::WaitingForApproval),
        ("action", S::WaitingForApproval, E::Draft(D::PendingApproval | D::ChangesRequested | D::Approved)) => Ok(S::WaitingForApproval),
        // The ONLY way an action step succeeds: the governed executor executed the draft.
        ("action", S::WaitingForApproval, E::Draft(D::Executed)) => Ok(S::Succeeded),
        ("action", S::WaitingForApproval, E::Draft(D::Failed | D::Rejected | D::Cancelled | D::Compensated)) => Ok(S::Failed),
        ("action", S::WaitingForApproval, E::TimedOut) => Ok(S::Failed),
        ("action", S::Succeeded, E::Compensated) => Ok(S::Compensated),
        ("approval", S::Running, E::ApprovalRequested) => Ok(S::WaitingForApproval),
        ("approval", S::WaitingForApproval, E::Decided(true)) => Ok(S::Succeeded),
        ("approval", S::WaitingForApproval, E::Decided(false) | E::TimedOut) => Ok(S::Failed),
        ("wait", S::Running, E::Armed) => Ok(S::Waiting),
        ("wait", S::Waiting, E::Fired) => Ok(S::Succeeded),
        ("notify" | "branch", S::Running, E::Done) => Ok(S::Succeeded),
        _ => bad(),
    }
}

/// Capped exponential backoff in milliseconds: `base * 2^(attempt-1)`, at most 5 minutes.
pub fn backoff_ms(base_ms: u64, attempt: u32) -> u64 {
    let exp = attempt.saturating_sub(1).min(20);
    base_ms.saturating_mul(1u64 << exp).min(300_000)
}

/// Idempotency key of one trigger occurrence. The same occurrence always maps to the same key,
/// so at-least-once delivery creates at most one run per workflow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TriggerOccurrence<'a> {
    BusinessEvent { event_id: uuid::Uuid },
    Outbox { event_id: uuid::Uuid },
    Schedule { slot_unix: i64 },
    Insight { insight_id: &'a str },
    Manual { key: &'a str },
}

pub fn trigger_key(o: &TriggerOccurrence<'_>) -> String {
    match o {
        TriggerOccurrence::BusinessEvent { event_id } => format!("be:{event_id}"),
        TriggerOccurrence::Outbox { event_id } => format!("ev:{event_id}"),
        TriggerOccurrence::Schedule { slot_unix } => format!("sched:{slot_unix}"),
        TriggerOccurrence::Insight { insight_id } => format!("ins:{insight_id}"),
        TriggerOccurrence::Manual { key } => format!("manual:{key}"),
    }
}

/// The schedule slot containing `now_unix` for an interval (aligned to the epoch).
pub fn schedule_slot(now_unix: i64, every_seconds: u64) -> i64 {
    let e = i64::try_from(every_seconds.max(1)).unwrap_or(i64::MAX);
    now_unix.div_euclid(e) * e
}
