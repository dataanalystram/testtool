//! The mapping approval workflow.
//!
//! ```text
//! draft --submit(author)--> in_review --approve(data steward, != author, human)--> approved
//!                              |  \--reject(data steward, != author, human)--> rejected
//! approved --(breaking schema drift; system)--> blocked --submit(author)--> in_review
//! ```
//!
//! Only `approved` materialises. Separation of duties: the author never approves or rejects
//! their own mapping. No machine principal (service, agent, workload) submits, approves or
//! rejects; the central policy's `no-machine-approve` deny rule and the database trigger enforce
//! the same independently. A rejected mapping is final; a change is a new version (draft).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MappingStatus {
    Draft,
    InReview,
    Approved,
    Rejected,
    Blocked,
}

impl MappingStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            MappingStatus::Draft => "draft",
            MappingStatus::InReview => "in_review",
            MappingStatus::Approved => "approved",
            MappingStatus::Rejected => "rejected",
            MappingStatus::Blocked => "blocked",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "draft" => MappingStatus::Draft,
            "in_review" => MappingStatus::InReview,
            "approved" => MappingStatus::Approved,
            "rejected" => MappingStatus::Rejected,
            "blocked" => MappingStatus::Blocked,
            _ => return None,
        })
    }

    /// Whether a mapping in this state may materialise records.
    pub fn materialises(self) -> bool {
        self == MappingStatus::Approved
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MappingAction {
    Submit,
    Approve,
    Reject,
}

impl MappingAction {
    pub fn as_str(self) -> &'static str {
        match self {
            MappingAction::Submit => "submit",
            MappingAction::Approve => "approve",
            MappingAction::Reject => "reject",
        }
    }
}

/// Who is acting.
#[derive(Debug, Clone, Copy)]
pub struct Actor<'a> {
    pub id: &'a str,
    pub human: bool,
    /// Holds the data steward role (checked by the policy engine too).
    pub steward: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WorkflowError {
    #[error("only a human may {0}")]
    HumanOnly(&'static str),
    #[error("only the author may submit")]
    NotAuthor,
    #[error("separation of duties: the author may not {0} their own mapping")]
    SelfDecision(&'static str),
    #[error("only a data steward may {0}")]
    NotSteward(&'static str),
    #[error("cannot {action} a mapping that is {from}")]
    BadTransition { action: &'static str, from: &'static str },
}

/// The next state, or why the action is refused.
pub fn transition(from: MappingStatus, action: MappingAction, actor: Actor<'_>, author: &str) -> Result<MappingStatus, WorkflowError> {
    if !actor.human {
        return Err(WorkflowError::HumanOnly(action.as_str()));
    }
    match action {
        MappingAction::Submit => {
            if actor.id != author {
                return Err(WorkflowError::NotAuthor);
            }
            match from {
                MappingStatus::Draft | MappingStatus::Blocked => Ok(MappingStatus::InReview),
                other => Err(WorkflowError::BadTransition { action: "submit", from: other.as_str() }),
            }
        }
        MappingAction::Approve | MappingAction::Reject => {
            let a = action.as_str();
            if actor.id == author {
                return Err(WorkflowError::SelfDecision(a));
            }
            if !actor.steward {
                return Err(WorkflowError::NotSteward(a));
            }
            match from {
                MappingStatus::InReview if action == MappingAction::Approve => Ok(MappingStatus::Approved),
                MappingStatus::InReview => Ok(MappingStatus::Rejected),
                other => Err(WorkflowError::BadTransition { action: a, from: other.as_str() }),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::MappingAction::*;
    use super::MappingStatus::*;
    use super::*;

    const AUTHOR: Actor<'static> = Actor { id: "ana", human: true, steward: false };
    const STEWARD: Actor<'static> = Actor { id: "sid", human: true, steward: true };

    #[test]
    fn happy_path_and_reapproval_after_drift() {
        let s = transition(Draft, Submit, AUTHOR, "ana").unwrap();
        assert_eq!(s, InReview);
        assert_eq!(transition(s, Approve, STEWARD, "ana").unwrap(), Approved);
        assert!(Approved.materialises() && !InReview.materialises() && !Blocked.materialises() && !Draft.materialises());
        assert_eq!(transition(Blocked, Submit, AUTHOR, "ana").unwrap(), InReview, "blocked needs re-approval");
        assert_eq!(transition(InReview, Reject, STEWARD, "ana").unwrap(), Rejected);
    }

    #[test]
    fn separation_of_duties_and_no_machine() {
        let steward_author = Actor { id: "sid", human: true, steward: true };
        assert_eq!(transition(InReview, Approve, steward_author, "sid"), Err(WorkflowError::SelfDecision("approve")));
        assert_eq!(transition(InReview, Reject, steward_author, "sid"), Err(WorkflowError::SelfDecision("reject")));
        let machine = Actor { id: "svc", human: false, steward: true };
        assert_eq!(transition(InReview, Approve, machine, "ana"), Err(WorkflowError::HumanOnly("approve")));
        assert_eq!(
            transition(Draft, Submit, Actor { id: "ana", human: false, steward: false }, "ana"),
            Err(WorkflowError::HumanOnly("submit"))
        );
        let other = Actor { id: "bob", human: true, steward: false };
        assert_eq!(transition(InReview, Approve, other, "ana"), Err(WorkflowError::NotSteward("approve")));
        assert_eq!(transition(Draft, Submit, other, "ana"), Err(WorkflowError::NotAuthor));
    }

    #[test]
    fn illegal_transitions() {
        for from in [Draft, Approved, Rejected, Blocked] {
            assert!(transition(from, Approve, STEWARD, "ana").is_err(), "{from:?}");
        }
        for from in [InReview, Approved, Rejected] {
            assert!(transition(from, Submit, AUTHOR, "ana").is_err(), "{from:?}");
        }
        for s in [Draft, InReview, Approved, Rejected, Blocked] {
            assert_eq!(MappingStatus::parse(s.as_str()), Some(s));
        }
        assert_eq!(MappingStatus::parse("APPROVED"), None);
    }
}
