//! Property tests: the evidence ledger detects tampering.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use axiom_assurance::ingest::SourceFile;
use axiom_assurance::ledger::{Ledger, LedgerError, LedgerHeader, SignatureCheck, SigningKey, record_hash};
use axiom_contracts::{EvidenceRecord, EvidenceStatus, EvidenceTarget};
use proptest::prelude::*;

const KEY: &[u8] = b"ci-test-ledger-key-0123456789abcdef-not-a-secret";

fn status() -> impl Strategy<Value = EvidenceStatus> {
    prop_oneof![Just(EvidenceStatus::Pass), Just(EvidenceStatus::Fail), Just(EvidenceStatus::Skipped)]
}

fn target() -> impl Strategy<Value = EvidenceTarget> {
    prop_oneof![Just(EvidenceTarget::Local), Just(EvidenceTarget::Emulator), Just(EvidenceTarget::Real)]
}

prop_compose! {
    fn record()(suite in "[a-z]{2,8}", test_id in "[A-Z]{1,3}-[0-9]{3}", status in status(), target in target(),
                actual in "[ -~]{0,40}", commit in prop_oneof![Just("c1".to_string()), Just("c2".to_string())]) -> EvidenceRecord {
        EvidenceRecord {
            test_id, suite, controls: vec!["SOC2-CC6.1".into()], environment: "ci".into(), provider: "local".into(), target,
            component_version: "0.1.0".into(), git_commit: commit, timestamp: "2026-12-31T00:00:00.000Z".into(),
            expected: "e".into(), actual, status, artifact: None, limitations: None,
        }
    }
}

fn header() -> LedgerHeader {
    LedgerHeader {
        format: String::new(),
        run_id: "run-1".into(),
        git_commit: "c1".into(),
        created_at: "2026-12-31T00:00:00.000Z".into(),
        sources: vec![SourceFile { path: "stage-a/x.jsonl".into(), sha256: "0".repeat(64), records: 1 }],
    }
}

#[derive(Debug, Clone)]
enum Tamper {
    EditRecord(usize),
    EditRecordAndRecordHash(usize),
    Delete(usize),
    Swap(usize),
    Duplicate(usize),
    TruncateTail,
    EditHeader,
    EditSealCount,
}

fn tamper() -> impl Strategy<Value = Tamper> {
    prop_oneof![
        any::<usize>().prop_map(Tamper::EditRecord),
        any::<usize>().prop_map(Tamper::EditRecordAndRecordHash),
        any::<usize>().prop_map(Tamper::Delete),
        any::<usize>().prop_map(Tamper::Swap),
        any::<usize>().prop_map(Tamper::Duplicate),
        Just(Tamper::TruncateTail),
        Just(Tamper::EditHeader),
        Just(Tamper::EditSealCount),
    ]
}

/// Apply a tamper; false when it does not apply to this ledger size.
fn apply(l: &mut Ledger, t: &Tamper) -> bool {
    let n = l.entries.len();
    match *t {
        Tamper::EditRecord(i) if n > 0 => l.entries[i % n].record.actual.push('x'),
        Tamper::EditRecordAndRecordHash(i) if n > 0 => {
            let e = &mut l.entries[i % n];
            e.record.status = match e.record.status {
                EvidenceStatus::Pass => EvidenceStatus::Fail,
                _ => EvidenceStatus::Pass,
            };
            e.record_sha256 = record_hash(&e.record).unwrap();
        }
        Tamper::Delete(i) if n > 0 => {
            l.entries.remove(i % n);
        }
        Tamper::Swap(i) if n > 1 => l.entries.swap(i % (n - 1), i % (n - 1) + 1),
        Tamper::Duplicate(i) if n > 0 => {
            let e = l.entries[i % n].clone();
            l.entries.insert(i % n + 1, e);
        }
        Tamper::TruncateTail if n > 0 => {
            l.entries.pop();
        }
        Tamper::EditHeader => l.header.git_commit.push('x'),
        Tamper::EditSealCount => l.seal.count += 1,
        _ => return false,
    }
    true
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn untampered_ledgers_verify_and_round_trip(records in prop::collection::vec(record(), 0..24)) {
        let key = SigningKey::new(KEY).unwrap();
        let unsigned = Ledger::build(header(), records.clone(), None).unwrap();
        prop_assert_eq!(unsigned.verify(None).unwrap(), SignatureCheck::Unsigned);
        let signed = Ledger::build(header(), records, Some(&key)).unwrap();
        prop_assert_eq!(signed.verify(Some(&key)).unwrap(), SignatureCheck::Verified);
        prop_assert_eq!(signed.verify(None).unwrap(), SignatureCheck::NotChecked);
        let back = Ledger::from_jsonl(&signed.to_jsonl().unwrap()).unwrap();
        prop_assert_eq!(&back, &signed);
        prop_assert_eq!(back.verify(Some(&key)).unwrap(), SignatureCheck::Verified);
        // a signed ledger demands its key; an unsigned one cannot pass as signed
        prop_assert!(matches!(unsigned.verify(Some(&key)), Err(LedgerError::MissingSignature)));
    }

    #[test]
    fn every_tamper_is_detected_with_and_without_key(records in prop::collection::vec(record(), 0..24), t in tamper()) {
        let key = SigningKey::new(KEY).unwrap();
        for k in [None, Some(&key)] {
            let mut l = Ledger::build(header(), records.clone(), k).unwrap();
            if !apply(&mut l, &t) {
                return Ok(());
            }
            prop_assert!(l.verify(k).is_err(), "tamper {:?} not detected (key: {})", t, k.is_some());
            // and survives serialisation: the parsed tampered ledger still fails
            if let Ok(parsed) = Ledger::from_jsonl(&l.to_jsonl().unwrap()) {
                prop_assert!(parsed.verify(k).is_err());
            }
        }
    }

    #[test]
    fn a_full_recomputation_is_caught_only_by_the_key(records in prop::collection::vec(record(), 1..16), i in any::<usize>()) {
        let key = SigningKey::new(KEY).unwrap();
        let original = Ledger::build(header(), records.clone(), Some(&key)).unwrap();
        let mut forged_records = records;
        let n = forged_records.len();
        forged_records[i % n].status = EvidenceStatus::Pass;
        forged_records[i % n].actual.push_str(" forged");
        // forger without the key: recompute the chain and copy the old signature onto the new seal
        let mut forged = Ledger::build(header(), forged_records.clone(), None).unwrap();
        forged.seal.signature = original.seal.signature.clone();
        prop_assert!(matches!(forged.verify(Some(&key)), Err(LedgerError::Mac)));
        // forger with another key: key id mismatch
        let other = SigningKey::new(b"another-key-that-is-long-enough-000000000").unwrap();
        let forged2 = Ledger::build(header(), forged_records, Some(&other)).unwrap();
        let key_id_mismatch = matches!(forged2.verify(Some(&key)), Err(LedgerError::KeyId { .. }));
        prop_assert!(key_id_mismatch);
        // documented limitation: without a key, a full recomputation is internally consistent
        let mut unsigned = forged.clone();
        unsigned.seal.signature = None;
        prop_assert_eq!(unsigned.verify(None).unwrap(), SignatureCheck::Unsigned);
    }
}

#[test]
fn short_keys_and_malformed_ledgers_are_refused() {
    assert!(matches!(SigningKey::new(b"short"), Err(LedgerError::ShortKey)));
    assert!(format!("{:?}", SigningKey::new(KEY).unwrap()).contains("key_id"));
    assert!(!format!("{:?}", SigningKey::new(KEY).unwrap()).contains("ci-test-ledger-key"));
    let l = Ledger::build(header(), vec![], None).unwrap();
    let text = l.to_jsonl().unwrap();
    let mut lines: Vec<&str> = text.lines().collect();
    assert!(Ledger::from_jsonl(lines[1]).is_err(), "seal without header");
    lines.push(lines[0]);
    assert!(Ledger::from_jsonl(&lines.join("\n")).is_err(), "content after seal");
    assert!(Ledger::from_jsonl("{\"header\":{}}").is_err());
    let mut wrong = l.clone();
    wrong.header.format = "other/v9".into();
    assert!(matches!(wrong.verify(None), Err(LedgerError::Format(_))));
}

/// M9 m1: the report digest in the seal is covered by the MAC; the chain itself is unchanged.
#[test]
fn the_sealed_report_digest_is_mac_covered() {
    let key = SigningKey::new(KEY).unwrap();
    let mut l = Ledger::build(header(), vec![], Some(&key)).unwrap();
    let head = l.seal.head.clone();
    l.bind_report(&"a".repeat(64), Some(&key)).unwrap();
    assert_eq!(l.seal.head, head);
    assert_eq!(l.verify(Some(&key)).unwrap(), SignatureCheck::Verified);
    let text = l.to_jsonl().unwrap();
    assert!(text.contains("\"report_sha256\""));
    assert_eq!(Ledger::from_jsonl(&text).unwrap(), l);
    let mut swapped = l.clone();
    swapped.seal.report_sha256 = Some("b".repeat(64));
    assert_eq!(swapped.verify(Some(&key)), Err(LedgerError::Mac));
    let mut stripped = l.clone();
    stripped.seal.report_sha256 = None;
    assert_eq!(stripped.verify(Some(&key)), Err(LedgerError::Mac));
    // without a key a swapped digest is not detectable (documented limitation of unsigned ledgers)
    assert_eq!(swapped.verify(None).unwrap(), SignatureCheck::NotChecked);
    assert!(l.bind_report("not-hex", Some(&key)).is_err());
}
