//! Property tests: no control is ever reported `implemented_tested` without a passing, mapped
//! record from this commit at its minimum environment; a mapped failure is never hidden.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use axiom_assurance::ControlStatus;
use axiom_assurance::ingest::SourceFile;
use axiom_assurance::ledger::{Ledger, LedgerHeader};
use axiom_assurance::mapping::{Coverage, Declared, EvidenceMap, Overlay, target_rank};
use axiom_assurance::matrix::Matrix;
use axiom_assurance::status::{Counted, assess, check_invariants};
use axiom_contracts::{EvidenceRecord, EvidenceStatus, EvidenceTarget};
use proptest::prelude::*;

const MATRIX: &str = "control_id,domain,title,owner_role,test_result,gaps,soc2,aiact\n\
AX-T-001,T,one,o,Not tested,,CC6.1,\n\
AX-T-002,T,two,o,Not tested,,CC6.1; CC6.6,\n\
AX-T-003,T,three,o,Not tested,,,Art.50\n\
AX-T-004,T,four,o,Not tested,,CC7.2,\n\
AX-T-005,T,five,o,Not tested,,,\n";

const OVERLAY: &str = "control_id,declared,min_target,basis\n\
AX-T-003,counsel_decision,,legal question\n\
AX-T-004,planned,real,needs a real cloud\n\
AX-T-005,implemented,local,code exists\n";

const MAP: &str = "suite,test_id_prefix,controls,rationale\n\
sa,,AX-T-001,whole suite\n\
sa,X-1,AX-T-002,prefix\n\
sb,,AX-T-002;AX-T-003;AX-T-004,several\n\
sc,Y-,AX-T-004,prefix\n";

/// AX-T-001 is only partially exercised by suite `sa`; AX-T-002 fully by `sa` X-1*.
const MAP_COV: &str = "suite,test_id_prefix,controls,rationale,coverage\n\
sa,,AX-T-001,narrow test of a broad control,partial\n\
sa,X-1,AX-T-002,complete,full\n";

fn header() -> LedgerHeader {
    LedgerHeader {
        format: String::new(),
        run_id: "r".into(),
        git_commit: "c1".into(),
        created_at: "t".into(),
        sources: vec![SourceFile { path: "p".into(), sha256: "0".repeat(64), records: 0 }],
    }
}

prop_compose! {
    fn record()(suite in prop_oneof![Just("sa"), Just("sb"), Just("sc"), Just("sd")],
                test_id in prop_oneof![Just("X-100"), Just("X-200"), Just("Y-1"), Just("Z-9")],
                status in prop_oneof![Just(EvidenceStatus::Pass), Just(EvidenceStatus::Fail), Just(EvidenceStatus::Skipped)],
                target in prop_oneof![Just(EvidenceTarget::Local), Just(EvidenceTarget::Emulator), Just(EvidenceTarget::Real)],
                commit in prop_oneof![Just("c1"), Just("c2")]) -> EvidenceRecord {
        EvidenceRecord {
            test_id: test_id.into(), suite: suite.into(), controls: vec![], environment: "ci".into(), provider: "local".into(),
            target, component_version: "0".into(), git_commit: commit.into(), timestamp: "t".into(), expected: "e".into(),
            actual: "a".into(), status, artifact: None, limitations: None,
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn tested_only_with_passing_mapped_evidence(records in prop::collection::vec(record(), 0..30)) {
        let m = Matrix::parse(MATRIX).unwrap();
        let o = Overlay::parse(OVERLAY, &m).unwrap();
        let map = EvidenceMap::parse(MAP, &m).unwrap();
        let ledger = Ledger::build(header(), records, None).unwrap();
        let a = assess(&m, &o, &map, &ledger.entries, "c1");
        prop_assert!(check_invariants(&a, &o, &map, &ledger.entries, "c1").is_ok());
        for c in &a {
            let mapped: Vec<_> = ledger.entries.iter()
                .filter(|e| map.controls_for(&e.record.suite, &e.record.test_id).contains(&c.control_id))
                .filter(|e| e.record.git_commit == "c1")
                .collect();
            let min = o.get(&c.control_id).min_target;
            let passing = mapped.iter().any(|e| e.record.status == EvidenceStatus::Pass && target_rank(e.record.target) >= target_rank(min));
            let failing = mapped.iter().any(|e| e.record.status == EvidenceStatus::Fail);
            match c.status {
                ControlStatus::ImplementedTested => prop_assert!(passing && !failing, "{} tested without evidence", c.control_id),
                ControlStatus::TestFailing => prop_assert!(failing),
                _ => {}
            }
            // counsel decisions and N/A are never turned into "tested" by evidence
            if c.control_id == "AX-T-003" {
                prop_assert_eq!(c.status, ControlStatus::CounselDecision);
            }
            // a real-only control never counts local or emulator passes
            if c.control_id == "AX-T-004" && c.status == ControlStatus::ImplementedTested {
                prop_assert!(mapped.iter().any(|e| e.record.target == EvidenceTarget::Real && e.record.status == EvidenceStatus::Pass));
            }
            // records from another commit never count
            prop_assert!(c.evidence.iter().filter(|r| r.git_commit != "c1").all(|r| r.counted == Counted::OtherCommit));
            if failing && c.control_id != "AX-T-003" {
                prop_assert_eq!(c.status, ControlStatus::TestFailing);
            }
            if mapped.is_empty() && c.control_id == "AX-T-005" {
                prop_assert_eq!(c.status, ControlStatus::ImplementedUntested);
            }
        }
    }

    #[test]
    fn forged_assessments_are_rejected(records in prop::collection::vec(record(), 0..20), idx in 0usize..5) {
        let m = Matrix::parse(MATRIX).unwrap();
        let o = Overlay::parse(OVERLAY, &m).unwrap();
        let map = EvidenceMap::parse(MAP, &m).unwrap();
        let ledger = Ledger::build(header(), records, None).unwrap();
        let mut a = assess(&m, &o, &map, &ledger.entries, "c1");
        let honest = a[idx].status;
        a[idx].status = ControlStatus::ImplementedTested;
        let res = check_invariants(&a, &o, &map, &ledger.entries, "c1");
        // a counsel decision or not-applicable control can never be promoted, whatever the evidence
        if matches!(o.get(&a[idx].control_id).declared, Declared::CounselDecision | Declared::NotApplicable) {
            prop_assert!(res.is_err(), "{} promoted past its declaration", a[idx].control_id);
        }
        if honest != ControlStatus::ImplementedTested {
            // promoting a control that the evidence does not support is caught
            let supported = a[idx].evidence.iter().any(|r| r.counted == Counted::Counts && r.status == EvidenceStatus::Pass)
                && !a[idx].evidence.iter().any(|r| r.counted == Counted::Counts && r.status == EvidenceStatus::Fail);
            prop_assert!(res.is_err() || supported);
        }
        // and evidence not in the ledger cannot back a claim
        let mut b = assess(&m, &o, &map, &ledger.entries, "c1");
        b[idx].status = ControlStatus::ImplementedTested;
        prop_assert!(check_invariants(&b, &o, &map, &[], "c1").is_err());
        // an assessment that drops its overlay declaration is refused
        let mut c = assess(&m, &o, &map, &ledger.entries, "c1");
        c[idx].declared = if c[idx].declared == Declared::Planned { Declared::Implemented } else { Declared::Planned };
        prop_assert!(check_invariants(&c, &o, &map, &ledger.entries, "c1").is_err());
    }

    #[test]
    fn partial_coverage_never_makes_a_control_tested(records in prop::collection::vec(record(), 0..30)) {
        let m = Matrix::parse(MATRIX).unwrap();
        let o = Overlay::parse(OVERLAY, &m).unwrap();
        let map = EvidenceMap::parse(MAP_COV, &m).unwrap();
        let ledger = Ledger::build(header(), records, None).unwrap();
        let a = assess(&m, &o, &map, &ledger.entries, "c1");
        prop_assert!(check_invariants(&a, &o, &map, &ledger.entries, "c1").is_ok());
        let one = a.iter().find(|c| c.control_id == "AX-T-001").unwrap();
        prop_assert_ne!(one.status, ControlStatus::ImplementedTested);
        prop_assert_eq!(one.coverage, Some(Coverage::Partial));
        prop_assert_eq!(one.counts.pass, 0);
        // forging it to tested (even with its partial passes re-labelled as counted) is refused
        let mut f = a.clone();
        let i = f.iter().position(|c| c.control_id == "AX-T-001").unwrap();
        f[i].status = ControlStatus::ImplementedTested;
        for r in &mut f[i].evidence {
            if r.counted == Counted::Partial {
                r.counted = Counted::Counts;
            }
        }
        prop_assert!(check_invariants(&f, &o, &map, &ledger.entries, "c1").is_err());
    }
    }
}

#[test]
fn no_evidence_means_nothing_tested() {
    let m = Matrix::parse(MATRIX).unwrap();
    let o = Overlay::parse(OVERLAY, &m).unwrap();
    let map = EvidenceMap::parse(MAP, &m).unwrap();
    let a = assess(&m, &o, &map, &[], "c1");
    let s: Vec<_> = a.iter().map(|c| (c.control_id.as_str(), c.status)).collect();
    assert_eq!(
        s,
        vec![
            ("AX-T-001", ControlStatus::Planned),
            ("AX-T-002", ControlStatus::Planned),
            ("AX-T-003", ControlStatus::CounselDecision),
            ("AX-T-004", ControlStatus::Planned),
            ("AX-T-005", ControlStatus::ImplementedUntested),
        ]
    );
}

#[test]
fn a_partial_pass_is_untested_and_a_full_pass_is_tested() {
    let m = Matrix::parse(MATRIX).unwrap();
    let o = Overlay::parse(OVERLAY, &m).unwrap();
    let map = EvidenceMap::parse(MAP_COV, &m).unwrap();
    let r = EvidenceRecord {
        test_id: "X-100".into(),
        suite: "sa".into(),
        controls: vec![],
        environment: "ci".into(),
        provider: "local".into(),
        target: EvidenceTarget::Local,
        component_version: "0".into(),
        git_commit: "c1".into(),
        timestamp: "t".into(),
        expected: "e".into(),
        actual: "a".into(),
        status: EvidenceStatus::Pass,
        artifact: None,
        limitations: None,
    };
    let ledger = Ledger::build(header(), vec![r.clone()], None).unwrap();
    let a = assess(&m, &o, &map, &ledger.entries, "c1");
    let st = |id: &str| a.iter().find(|c| c.control_id == id).unwrap();
    assert_eq!(st("AX-T-001").status, ControlStatus::ImplementedUntested);
    assert_eq!(st("AX-T-001").counts.partial, 1);
    assert!(st("AX-T-001").reason.contains("partial"));
    assert_eq!(st("AX-T-001").evidence[0].counted, Counted::Partial);
    assert_eq!(st("AX-T-002").status, ControlStatus::ImplementedTested);
    assert!(check_invariants(&a, &o, &map, &ledger.entries, "c1").is_ok());
    // a failure through a partial row is still a failure
    let failing = Ledger::build(header(), vec![EvidenceRecord { status: EvidenceStatus::Fail, ..r }], None).unwrap();
    let b = assess(&m, &o, &map, &failing.entries, "c1");
    assert_eq!(b.iter().find(|c| c.control_id == "AX-T-001").unwrap().status, ControlStatus::TestFailing);
}
