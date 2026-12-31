//! Control assessment: evidence in this run's ledger + the declaration overlay -> one status per
//! control. There is no "met", "compliant" or "certified" status.

use std::collections::BTreeMap;

use axiom_contracts::{EvidenceStatus, EvidenceTarget};
use serde::{Deserialize, Serialize};

use crate::AssuranceError;
use crate::ledger::LedgerEntry;
use crate::mapping::{Coverage, Declared, EvidenceMap, Overlay, target_rank, target_str};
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
    /// minimum environment, from another commit, or passing only through partial-coverage rows).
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
    /// A pass mapped to the control only through `partial` evidence-map rows: it exercises part
    /// of the control and never makes it `implemented_tested`.
    Partial,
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
    /// Strongest evidence-map coverage through which this record maps to the control.
    #[serde(default)]
    pub coverage: Coverage,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceCounts {
    pub pass: u64,
    pub fail: u64,
    pub skipped: u64,
    pub below_min_target: u64,
    pub other_commit: u64,
    /// Passes that map only through partial-coverage rows.
    #[serde(default)]
    pub partial: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlAssessment {
    pub control_id: String,
    pub title: String,
    pub domain: String,
    pub owner_role: String,
    pub status: ControlStatus,
    /// Strongest evidence-map coverage of the rows naming this control: `partial` when every such
    /// row is marked partial; `None` when no row maps it.
    #[serde(default)]
    pub coverage: Option<Coverage>,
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
    let mut by_control: BTreeMap<String, Vec<(&LedgerEntry, Coverage)>> = BTreeMap::new();
    for e in entries {
        for (c, cov) in map.coverage_for(&e.record.suite, &e.record.test_id) {
            by_control.entry(c).or_default().push((e, cov));
        }
    }
    matrix
        .controls
        .iter()
        .map(|c| {
            let d = overlay.get(&c.id);
            let mut counts = EvidenceCounts::default();
            let mut evidence = Vec::new();
            for (e, cov) in by_control.get(&c.id).map(Vec::as_slice).unwrap_or_default() {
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
                        EvidenceStatus::Pass if *cov == Coverage::Partial => {
                            counts.partial += 1;
                            Counted::Partial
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
                    coverage: *cov,
                });
            }
            let (status, reason) = decide(&d.declared, d.min_target, &counts, evidence.len());
            ControlAssessment {
                control_id: c.id.clone(),
                title: c.title.clone(),
                domain: c.domain.clone(),
                owner_role: c.owner_role.clone(),
                status,
                coverage: map.control_coverage(&c.id),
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
    if n.partial > 0 {
        return (
            ControlStatus::ImplementedUntested,
            format!(
                "{} passing record(s) exercise only part of this control (evidence-map coverage: partial); not reported as tested",
                n.partial
            ),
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
/// present in `entries`, mapped to it by a FULL-coverage row of `map`, from `run_commit` (when
/// set), and no mapped record from this commit failed. Every assessment also matches `overlay`:
/// its declaration and minimum environment are the overlay's, a `counsel_decision` or
/// `not_applicable` control keeps exactly that status (evidence can never promote it), and no
/// other control claims either. Report generation refuses to emit a report that violates it.
pub fn check_invariants(
    assessments: &[ControlAssessment],
    overlay: &Overlay,
    map: &EvidenceMap,
    entries: &[LedgerEntry],
    run_commit: &str,
) -> Result<(), AssuranceError> {
    let by_hash: BTreeMap<&str, &LedgerEntry> = entries.iter().map(|e| (e.entry_hash.as_str(), e)).collect();
    for a in assessments {
        let id = a.control_id.as_str();
        let d = overlay.get(id);
        if a.declared != d.declared || a.min_target != d.min_target {
            return Err(AssuranceError::Invariant(format!("{id} does not carry the overlay declaration")));
        }
        let fixed = match d.declared {
            Declared::CounselDecision => Some(ControlStatus::CounselDecision),
            Declared::NotApplicable => Some(ControlStatus::NotApplicable),
            _ => None,
        };
        match fixed {
            Some(st) if a.status != st => {
                let (want, got) = (st.as_str(), a.status.as_str());
                return Err(AssuranceError::Invariant(format!("{id} is declared {want} but reported {got}")));
            }
            None if matches!(a.status, ControlStatus::CounselDecision | ControlStatus::NotApplicable) => {
                return Err(AssuranceError::Invariant(format!("{id} is reported {} without that declaration", a.status.as_str())));
            }
            _ => {}
        }
        let mut mapped: BTreeMap<&str, Coverage> = BTreeMap::new();
        for e in entries.iter().filter(|e| run_commit.is_empty() || e.record.git_commit == run_commit) {
            if let Some(c) = map.coverage_for(&e.record.suite, &e.record.test_id).get(id) {
                mapped.insert(e.entry_hash.as_str(), *c);
            }
        }
        let any_fail = mapped.keys().any(|h| by_hash.get(h).is_some_and(|e| e.record.status == EvidenceStatus::Fail));
        if a.status == ControlStatus::ImplementedTested {
            let backed = a.evidence.iter().any(|r| {
                r.counted == Counted::Counts
                    && r.status == EvidenceStatus::Pass
                    && mapped.get(r.entry_hash.as_str()) == Some(&Coverage::Full)
                    && by_hash.get(r.entry_hash.as_str()).is_some_and(|e| {
                        e.record.status == EvidenceStatus::Pass && target_rank(e.record.target) >= target_rank(a.min_target)
                    })
            });
            if !backed {
                return Err(AssuranceError::Invariant(format!("{id} is implemented_tested without a passing full-coverage record")));
            }
            if any_fail {
                return Err(AssuranceError::Invariant(format!("{id} is implemented_tested although a mapped record failed")));
            }
        }
        if any_fail && !matches!(a.status, ControlStatus::TestFailing | ControlStatus::NotApplicable | ControlStatus::CounselDecision) {
            return Err(AssuranceError::Invariant(format!("{id} has a failing mapped record but is {}", a.status.as_str())));
        }
    }
    Ok(())
}
