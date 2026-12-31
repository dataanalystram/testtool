//! The committed assurance inputs (matrix, overlay, evidence map, AI register) are valid, and a
//! report generated from them is honest: titled "not a certification", nothing tested without
//! evidence, and verifiable against its ledger.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use axiom_assurance::ingest::{Ingested, ingest_text};
use axiom_assurance::ledger::SignatureCheck;
use axiom_assurance::mapping::{Coverage, Declared, EvidenceMap, Overlay};
use axiom_assurance::matrix::Matrix;
use axiom_assurance::report::{Inputs, Report};
use axiom_assurance::{ControlStatus, DISCLAIMER, REPORT_TITLE, SigningKey};

const MATRIX: &str = include_str!("../../../compliance/control_matrix.csv");
const OVERLAY: &str = include_str!("../../../compliance/assurance/control_overlay.csv");
const MAP: &str = include_str!("../../../compliance/assurance/evidence_map.csv");
const AI: &str = include_str!("../../../compliance/assurance/ai_register.json");

fn rec(suite: &str, id: &str, status: &str, target: &str, commit: &str) -> String {
    format!(
        r#"{{"test_id":"{id}","suite":"{suite}","controls":["SOC2-CC6.1"],"environment":"ci","provider":"local","target":"{target}","component_version":"0.1.0","git_commit":"{commit}","timestamp":"2026-12-31T00:00:00.000Z","expected":"e","actual":"a","status":"{status}","artifact":null,"limitations":{}}}"#,
        if status == "skipped" { "\"no emulator in Stage A\"" } else { "null" }
    )
}

fn evidence() -> Ingested {
    let lines = [
        rec("tenant-isolation", "TI-003-predicate-cannot-widen", "pass", "local", "c1"),
        rec("schema-conformance", "SC-001-rls-force-restrictive-everywhere", "pass", "local", "c1"),
        rec("api-e2e", "E2E-008-rate-limit", "fail", "local", "c1"),
        rec("cloud-e2e-outbox", "E2E-001-outbox", "pass", "emulator", "c1"),
        rec("cloud-gcp-contract", "GCP-001", "skipped", "emulator", "c1"),
        rec("agents-pg", "AG-PG-001-golden-tasks", "pass", "local", "c1"),
        rec("audit-integrity", "AU-002-runtime-role-cannot-mutate", "pass", "local", "old-commit"),
        rec("selftest", "EVD-001", "pass", "local", "c1"),
    ];
    let mut out = Ingested::default();
    ingest_text("stage-a/evidence.jsonl", &(lines.join("\n") + "\n"), &mut out);
    out
}

fn inputs(key: Option<&SigningKey>) -> Inputs<'_> {
    Inputs {
        matrix: MATRIX,
        overlay: OVERLAY,
        evidence_map: MAP,
        ai_register: AI,
        ingested: evidence(),
        run_id: "run-7".into(),
        git_commit: "c1".into(),
        now: "2026-12-31T19:00:00.000Z".into(),
        ledger_file: "evidence-ledger.jsonl".into(),
        key,
    }
}

#[test]
fn committed_inputs_are_valid() {
    let m = Matrix::parse(MATRIX).unwrap();
    assert_eq!(m.controls.len(), 201, "the control matrix has 201 controls");
    let o = Overlay::parse(OVERLAY, &m).unwrap();
    let map = EvidenceMap::parse(MAP, &m).unwrap();
    assert!(!map.rows.is_empty());
    // every open EU AI Act / DORA / Data Act item in the overlay is a counsel decision with a basis
    for id in ["AX-AIG-008", "AX-CLD-011", "AX-DORA-001", "AX-DORA-007"] {
        let d = o.get(id);
        assert_eq!(d.declared, Declared::CounselDecision, "{id}");
        assert!(!d.basis.is_empty());
    }
}

#[test]
fn report_is_honest_and_verifiable() {
    let key = SigningKey::new(b"ci-test-ledger-key-0123456789abcdef-not-a-secret").unwrap();
    let (ledger, report) = Report::generate(inputs(Some(&key))).unwrap();
    assert_eq!(report.title, REPORT_TITLE);
    assert_eq!(report.title, "Readiness evidence — not a certification");
    assert_eq!(report.disclaimer, DISCLAIMER);
    assert_eq!(report.controls.len(), 201);
    assert_eq!(report.ingest.excluded_selftest, 1);
    assert_eq!(report.ledger.entries, 7);
    assert_eq!(report.ledger.seal, "hmac_sha256");
    assert_eq!(report.tests.pass, 4);
    assert_eq!(report.tests.fail, 1);
    assert_eq!(report.tests.skipped_emulator, 1);
    assert_eq!(report.tests.other_commit, 1);
    assert_eq!(report.unmapped_suites.get("cloud-gcp-contract"), Some(&1));

    let st = |id: &str| report.control(id).unwrap().status;
    assert_eq!(st("AX-TEN-002"), ControlStatus::ImplementedTested);
    assert_eq!(st("AX-TEN-007"), ControlStatus::ImplementedTested);
    // E2E-008 failed: rate limiting is failing, never tested
    assert_eq!(st("AX-NET-004"), ControlStatus::TestFailing);
    // the whole api-e2e suite maps to AX-IAM-003, so the failure shows there too
    assert_eq!(st("AX-IAM-003"), ControlStatus::TestFailing);
    // emulator pass on a real-only control does not count
    assert_eq!(st("AX-CLD-002"), ControlStatus::ImplementedUntested);
    // evidence from another commit does not count
    assert_eq!(st("AX-LOG-002"), ControlStatus::ImplementedUntested);
    assert_eq!(st("AX-AIG-008"), ControlStatus::CounselDecision);
    assert_eq!(st("AX-AIG-002"), ControlStatus::ImplementedUntested);
    assert_eq!(st("AX-PHY-001"), ControlStatus::Planned);

    // the AI register picks up this run's golden-task evidence and the code-derived facts
    let agents = report.ai_register.systems.iter().find(|s| s.system.id == "agent-runtime").unwrap();
    assert_eq!(agents.eval_summary.pass, 1);
    assert!(report.ai_register.tools.iter().any(|t| t.name == "propose_action" && t.capability == "propose"));
    assert!(report.ai_register.golden_tasks.len() >= 7);
    assert_eq!(report.ai_register.prompts[0].template_sha256.len(), 64);

    let md = report.to_markdown();
    assert!(md.starts_with("# Readiness evidence — not a certification\n"));
    for word in ["| compliant", "| certified", "| met |"] {
        assert!(!md.contains(word), "status vocabulary must not contain {word}");
    }

    // round trip + verification against the ledger
    let json = serde_json::to_string(&report).unwrap();
    let jsonl = ledger.to_jsonl().unwrap();
    let (back, check) = Report::load_verified(&json, &jsonl, Some(&key)).unwrap();
    assert_eq!(check, SignatureCheck::Verified);
    assert_eq!(back, report);
    // a report edited to promote a control no longer matches... its ledger still verifies, but the
    // head binding catches a report paired with another run's ledger
    let (other_ledger, _) = Report::generate(Inputs { run_id: "run-8".into(), ..inputs(Some(&key)) }).unwrap();
    assert!(Report::load_verified(&json, &other_ledger.to_jsonl().unwrap(), Some(&key)).is_err());
    // a tampered ledger line is refused
    let tampered = jsonl.replacen("\"status\":\"fail\"", "\"status\":\"pass\"", 1);
    assert!(Report::load_verified(&json, &tampered, Some(&key)).is_err());
}

#[test]
fn unsigned_reports_say_so() {
    let (_, report) = Report::generate(inputs(None)).unwrap();
    assert_eq!(report.ledger.seal, "unsigned");
    assert!(report.ledger.key_id.is_none());
    assert!(report.ledger.note.contains("Hash chain only"));
}

/// M9 m1: a report is accepted only when it is the exact report its ledger sealed.
#[test]
fn edited_reports_are_refused_at_load() {
    let key = SigningKey::new(b"ci-test-ledger-key-0123456789abcdef-not-a-secret").unwrap();
    let (ledger, report) = Report::generate(inputs(Some(&key))).unwrap();
    let jsonl = ledger.to_jsonl().unwrap();
    assert_eq!(ledger.seal.report_sha256.as_deref(), Some(report.digest().unwrap().as_str()));
    // pretty and compact forms of the same report both verify
    assert!(Report::load_verified(&serde_json::to_string_pretty(&report).unwrap(), &jsonl, Some(&key)).is_ok());
    let load = |r: &Report, k: Option<&SigningKey>| Report::load_verified(&serde_json::to_string(r).unwrap(), &jsonl, k);

    // a reworded disclaimer
    let mut r = report.clone();
    r.disclaimer = "Certified compliant.".into();
    assert!(load(&r, Some(&key)).is_err());
    // a counsel decision promoted, with the summary edited to stay consistent
    let mut r = report.clone();
    let i = r.controls.iter().position(|c| c.control_id == "AX-AIG-008").unwrap();
    r.controls[i].status = ControlStatus::ImplementedTested;
    *r.status_summary.get_mut("counsel_decision").unwrap() -= 1;
    *r.status_summary.get_mut("implemented_tested").unwrap() += 1;
    assert!(load(&r, Some(&key)).is_err());
    assert!(load(&r, None).is_err(), "the digest binding holds without a key too");
    assert!(r.check_against(&ledger).is_err(), "the body check alone also refuses a promoted counsel decision");
    // a planned control promoted without evidence fails the body check even before the digest
    let mut r = report.clone();
    let i = r.controls.iter().position(|c| c.control_id == "AX-PHY-001").unwrap();
    r.controls[i].status = ControlStatus::ImplementedTested;
    *r.status_summary.get_mut("planned").unwrap() -= 1;
    *r.status_summary.get_mut("implemented_tested").unwrap() += 1;
    assert!(r.check_against(&ledger).is_err());
    assert!(load(&r, Some(&key)).is_err());
    // inconsistent counts
    let mut r = report.clone();
    r.tests.pass += 1;
    assert!(r.check_against(&ledger).is_err());
    assert!(load(&r, Some(&key)).is_err());
    // the honest report passes the body check
    assert!(report.check_against(&ledger).is_ok());

    // a ledger whose seal carries no report digest cannot vouch for any report
    let mut unbound = ledger.clone();
    unbound.seal.report_sha256 = None;
    assert!(Report::load_verified(&serde_json::to_string(&report).unwrap(), &unbound.to_jsonl().unwrap(), None).is_err());
    // re-pointing the sealed digest at an edited report breaks the MAC
    let mut r = report.clone();
    r.disclaimer = "Certified compliant.".into();
    let mut forged = ledger.clone();
    forged.seal.report_sha256 = Some(r.digest().unwrap());
    assert!(forged.verify(Some(&key)).is_err());
}

/// M9 m2: narrow tests of broad controls are marked partial and never reported as tested.
#[test]
fn partial_coverage_rows_keep_controls_untested() {
    let m = Matrix::parse(MATRIX).unwrap();
    let map = EvidenceMap::parse(MAP, &m).unwrap();
    for id in [
        "AX-AUTHZ-006",
        "AX-SDLC-003",
        "AX-GOV-003",
        "AX-GOV-011",
        "AX-EVAL-001",
        "AX-CLD-007",
        "AX-SEC-004",
        "AX-NET-004",
        "AX-TEN-005",
        "AX-AUTHZ-002",
        "AX-AUTHZ-003",
        "AX-SDLC-009",
    ] {
        assert_eq!(map.control_coverage(id), Some(Coverage::Partial), "{id} must be mapped only through partial rows");
    }
    assert_eq!(map.control_coverage("AX-TEN-002"), Some(Coverage::Full));
    let key = SigningKey::new(b"ci-test-ledger-key-0123456789abcdef-not-a-secret").unwrap();
    let (_, report) = Report::generate(inputs(Some(&key))).unwrap();
    // AG-PG-001 passed: AX-EVAL-001 is mapped only partially, so it stays untested
    let eval = report.control("AX-EVAL-001").unwrap();
    assert_eq!(eval.status, ControlStatus::ImplementedUntested);
    assert_eq!(eval.counts.partial, 1);
    assert_eq!(eval.coverage, Some(Coverage::Partial));
    assert!(report.to_markdown().contains("| AX-EVAL-001 | implemented_untested | partial |"));
    assert!(report.controls.iter().filter(|c| c.coverage == Some(Coverage::Partial)).all(|c| c.status != ControlStatus::ImplementedTested));
}
