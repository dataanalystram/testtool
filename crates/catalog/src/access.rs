//! Access request workflow: a requester asks for access to an asset's data; an approver who is
//! NOT the requester approves or denies; an approval produces a time-boxed grant record. Every
//! transition is audited by the caller. The database enforces the same rules (state machine
//! trigger and `approver <> requester` checks) as defence in depth.

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

use crate::{CatalogError, invalid, is_text};

/// Longest grant an approval may create.
pub const MAX_GRANT_DAYS: i64 = 90;
pub const DEFAULT_GRANT_DAYS: i64 = 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestStatus {
    Pending,
    Approved,
    Denied,
    Cancelled,
}

impl RequestStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            RequestStatus::Pending => "pending",
            RequestStatus::Approved => "approved",
            RequestStatus::Denied => "denied",
            RequestStatus::Cancelled => "cancelled",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        [RequestStatus::Pending, RequestStatus::Approved, RequestStatus::Denied, RequestStatus::Cancelled]
            .into_iter()
            .find(|x| x.as_str() == s)
    }
}

/// Access levels a request may ask for (data access; metadata visibility is policy-driven).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessLevel {
    Read,
}

impl AccessLevel {
    pub fn as_str(self) -> &'static str {
        "read"
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionKind {
    Approve,
    Deny,
}

/// The approver's decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    pub decision: DecisionKind,
    #[serde(default)]
    pub note: Option<String>,
    /// Grant length for approvals; default [`DEFAULT_GRANT_DAYS`], at most [`MAX_GRANT_DAYS`].
    #[serde(default)]
    pub grant_days: Option<i64>,
}

pub fn validate_reason(r: &str) -> Result<(), CatalogError> {
    if !is_text(r, 2_000) {
        return Err(invalid("reason must be 1..=2000 bytes without control characters"));
    }
    Ok(())
}

/// Outcome of a valid decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transition {
    pub status: RequestStatus,
    /// For approvals: when the grant expires.
    pub grant_expires_at: Option<DateTime<Utc>>,
}

/// Validate a decision on a request. Self-approval (and self-denial) is refused: the approver
/// must be a different principal than the requester.
pub fn decide(
    current: RequestStatus,
    requester: &str,
    approver: &str,
    d: &Decision,
    now: DateTime<Utc>,
) -> Result<Transition, CatalogError> {
    if requester == approver {
        return Err(CatalogError::Forbidden("a requester cannot decide their own access request".into()));
    }
    if current != RequestStatus::Pending {
        return Err(CatalogError::Conflict(format!("request is {}, not pending", current.as_str())));
    }
    if let Some(n) = &d.note
        && !is_text(n, 2_000)
    {
        return Err(invalid("note must be 1..=2000 bytes without control characters"));
    }
    match d.decision {
        DecisionKind::Deny => {
            if d.grant_days.is_some() {
                return Err(invalid("grant_days applies to approvals only"));
            }
            Ok(Transition { status: RequestStatus::Denied, grant_expires_at: None })
        }
        DecisionKind::Approve => {
            let days = d.grant_days.unwrap_or(DEFAULT_GRANT_DAYS);
            if !(1..=MAX_GRANT_DAYS).contains(&days) {
                return Err(invalid(format!("grant_days must be 1..={MAX_GRANT_DAYS}")));
            }
            Ok(Transition { status: RequestStatus::Approved, grant_expires_at: Some(now + Duration::days(days)) })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(k: DecisionKind, days: Option<i64>) -> Decision {
        Decision { decision: k, note: None, grant_days: days }
    }

    #[test]
    fn never_self_approve() {
        let now = Utc::now();
        assert!(matches!(
            decide(RequestStatus::Pending, "u1", "u1", &d(DecisionKind::Approve, None), now),
            Err(CatalogError::Forbidden(_))
        ));
        assert!(matches!(decide(RequestStatus::Pending, "u1", "u1", &d(DecisionKind::Deny, None), now), Err(CatalogError::Forbidden(_))));
    }

    #[test]
    fn only_pending_requests_are_decided() {
        let now = Utc::now();
        assert!(matches!(
            decide(RequestStatus::Approved, "u1", "u2", &d(DecisionKind::Deny, None), now),
            Err(CatalogError::Conflict(_))
        ));
    }

    #[test]
    fn grants_are_time_boxed() {
        let now = Utc::now();
        let t = decide(RequestStatus::Pending, "u1", "u2", &d(DecisionKind::Approve, None), now).unwrap();
        assert_eq!(t.status, RequestStatus::Approved);
        assert_eq!(t.grant_expires_at, Some(now + Duration::days(DEFAULT_GRANT_DAYS)));
        assert!(decide(RequestStatus::Pending, "u1", "u2", &d(DecisionKind::Approve, Some(91)), now).is_err());
        assert!(decide(RequestStatus::Pending, "u1", "u2", &d(DecisionKind::Approve, Some(0)), now).is_err());
        assert!(decide(RequestStatus::Pending, "u1", "u2", &d(DecisionKind::Deny, Some(5)), now).is_err());
    }
}
