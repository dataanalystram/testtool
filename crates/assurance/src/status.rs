//! Control assessment: evidence in this run's ledger + the declaration overlay -> one status per
//! control. There is no "met", "compliant" or "certified" status.

use std::collections::{BTreeMap, BTreeSet};

use axiom_contracts::{EvidenceStatus, EvidenceTarget};
use serde::{Deserialize, Serialize};

use crate::AssuranceError;
use crate::ledger::LedgerEntry;
use crate::mapping::{Declared, EvidenceMap, Overlay, target_rank, target_str};
use crate::matrix::Matrix;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlStatus {
    /// A passing internal test record from this run and commit, at or above the control's minimum
    /// environment, is mapped to the control, and no mapped record failed.
    ImplementedTested,
    /// A mapped record failed in this run. Never reported as tested.
    TestFailing,
    /// Declared implemented, or mapped evidence exists but none counts (skipped, below the
    /// minimum environment, or from another commit).
    ImplementedUntested,
    /// Nothing implemented or evidenced yet.
    Planned,
    /// Declared not applicable (with a basis).
    NotApplicable,
    /// Open legal question (EU AI Act, GDPR, EU Data Act, DORA, contract terms): counsel decides.
    CounselDecision,
}

impl ControlStatus {
    pub const ALL: [ControlStatus; 6] = [
        ControlStatus::ImplementedTested,
        ControlStatus::TestFailing,
        ControlStatus::ImplementedUntested,
        ControlStatus::Planned,
        ControlStatus::NotApplicable,
        ControlStatus::CounselDecision,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            ControlStatus::ImplementedTested => "implemented_tested",
            ControlStatus::TestFailing => "test_failing",
            ControlStatus::ImplementedUntested => "implemented_untested",
            ControlStatus::Planned => "planned",
            ControlStatus::NotApplicable => "not_applicable",
            ControlStatus::CounselDecision => "counsel_decision",
        }
    }
}

/// Why a mapped record does or does not count for its control.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Counted {
    Counts,
    Skipped,
    BelowMinTarget,
    OtherCommit,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceRef {
    pub seq: u64,
    pub entry_hash: String,
    pub suite: String,
    pub test_id: String,
    pub status: EvidenceStatus,
    pub target: EvidenceTarget,
    pub git_commit: String,
    pub counted: Counted,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceCounts {
    pub pass: u64,
    pub fail: u64,
    pub skipped: u64,
    pub below_min_target: u64,
    pub other_commit: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlAssessment {
    pub control_id: String,
    pub title: String,
    pub domain: String,
    pub owner_role: String,
    pub status: ControlStatus,
    pub declared: Declared,
    pub min_target: EvidenceTarget,
    pub basis: String,
    pub reason: String,
    pub counts: EvidenceCounts,
    pub evidence: Vec<EvidenceRef>,
    pub refs: BTreeMap<String, Vec<String>>,
    pub gaps: String,
}

/// Assess every matrix control. `run_commit`: only records from this commit count (empty: any).
pub fn assess(matrix: &Matrix, overlay: &Overlay, map: &EvidenceMap, entries: &[LedgerEntry], run_commit: &str) -> Vec<ControlAssessment> {
    let mut by_control: BTreeMap<String, Vec<&LedgerEntry>> = BTreeMap::new();
    for e in entries {
        for c in map.controls_for(&e.record.suite, &e.record.test_id) {
            by_control.entry(c).or_default().push(e);
        }
    }
    matrix
        .controls
        .iter()
        .map(|c| {
            let d = overlay.get(&c.id);
            let mut counts = EvidenceCounts::default();
            let mut evidence = Vec::new();
            for e in by_control.get(&c.id).map(Vec::as_slice).unwrap_or_default() {
                let r = &e.record;
                let counted = if !run_commit.is_empty() && r.git_commit != run_commit {
                    counts.other_commit += 1;
                    Counted::OtherCommit
                } else {
                    match r.status {
                        EvidenceStatus::Skipped => {
                            counts.skipped += 1;
                            Counted::Skipped
                        }
                        // A failure counts at any environment: a failing emulator test is still a failure.
                        EvidenceStatus::Fail => {
                            counts.fail += 1;
                            Counted::Counts
                        }
                        EvidenceStatus::Pass if target_rank(r.target) < target_rank(d.min_target) => {
                            counts.below_min_target += 1;
                            Counted::BelowMinTarget
                        }
                        EvidenceStatus::Pass => {
                            counts.pass += 1;
                            Counted::Counts
                        }
                    }
                };
                evidence.push(EvidenceRef {
                    seq: e.seq,
                    entry_hash: e.entry_hash.clone(),
                    suite: r.suite.clone(),
                    test_id: r.test_id.clone(),
                    status: r.status,
                    target: r.target,
                    git_commit: r.git_commit.clone(),
                    counted,
                });
            }
            let (status, reason) = decide(&d.declared, d.min_target, &counts, evidence.len());
            ControlAssessment {
                control_id: c.id.clone(),
                title: c.title.clone(),
                domain: c.domain.clone(),
                owner_role: c.owner_role.clone(),
                status,
                declared: d.declared,
                min_target: d.min_target,
                basis: d.basis,
                reason,
                counts,
                evidence,
                refs: c.refs.clone(),
                gaps: c.gaps.clone(),
            }
        })
        .collect()
}

fn decide(declared: &Declared, min: EvidenceTarget, n: &EvidenceCounts, mapped: usize) -> (ControlStatus, String) {
    match declared {
        Declared::NotApplicable => return (ControlStatus::NotApplicable, "declared not applicable (see basis)".into()),
        Declared::CounselDecision => {
            return (ControlStatus::CounselDecision, "open legal question; internal tests cannot settle it (see basis)".into());
        }
        _ => {}
    }
    if n.fail > 0 {
        return (ControlStatus::TestFailing, format!("{} mapped record(s) failed in this run", n.fail));
    }
    if n.pass > 0 {
        return (
            ControlStatus::ImplementedTested,
            format!("{} passing internal test record(s) at >= {} from this commit", n.pass, target_str(min)),
        );
    }
    if mapped > 0 {
        return (
            ControlStatus::ImplementedUntested,
            format!(
                "mapped evidence does not count: {} skipped, {} below minimum environment {}, {} from another commit",
                n.skipped,
                n.below_min_target,
                target_str(min),
                n.other_commit
            ),
        );
    }
    if *declared == Declared::Implemented {
        return (ControlStatus::ImplementedUntested, "declared implemented; no automated evidence mapped yet".into());
    }
    (ControlStatus::Planned, "no implementation declared and no evidence mapped".into())
}

/// The safety invariant: every `implemented_tested` control is backed by a passing, counted record
/// present in `entries`, mapped to it by `map`, from `run_commit` (when set), and no mapped
/// record from this commit failed. Report generation refuses to emit a report that violates it.
pub fn check_invariants(
    assessments: &[ControlAssessment],
    map: &EvidenceMap,
    entries: &[LedgerEntry],
    run_commit: &str,
) -> Result<(), AssuranceError> {
    let by_hash: BTreeMap<&str, &LedgerEntry> = entries.iter().map(|e| (e.entry_hash.as_str(), e)).collect();
    for a in assessments {
        let mapped: BTreeSet<&str> = entries
            .iter()
            .filter(|e| map.controls_for(&e.record.suite, &e.record.test_id).contains(&a.control_id))
            .filter(|e| run_commit.is_empty() || e.record.git_commit == run_commit)
            .map(|e| e.entry_hash.as_str())
            .collect();
        let any_fail = mapped.iter().any(|h| by_hash.get(h).is_some_and(|e| e.record.status == EvidenceStatus::Fail));
        if a.status == ControlStatus::ImplementedTested {
            let backed = a.evidence.iter().any(|r| {
                r.counted == Counted::Counts
                    && r.status == EvidenceStatus::Pass
                    && mapped.contains(r.entry_hash.as_str())
                    && by_hash.get(r.entry_hash.as_str()).is_some_and(|e| {
                        e.record.status == EvidenceStatus::Pass && target_rank(e.record.target) >= target_rank(a.min_target)
                    })
            });
            if !backed {
                return Err(AssuranceError::Invariant(format!("{} is implemented_tested without a passing mapped record", a.control_id)));
            }
            if any_fail {
                return Err(AssuranceError::Invariant(format!("{} is implemented_tested although a mapped record failed", a.control_id)));
            }
        }
        if any_fail && !matches!(a.status, ControlStatus::TestFailing | ControlStatus::NotApplicable | ControlStatus::CounselDecision) {
            return Err(AssuranceError::Invariant(format!("{} has a failing mapped record but is {}", a.control_id, a.status.as_str())));
        }
    }
    Ok(())
}
