//! Contract reporting shared by the emulator suites (copied per crate so the shared
//! `axiom-cloud` contract module stays untouched).
//!
//! * Every check result is counted as PASS or FAIL. Only checks listed in an explicit
//!   `known_gaps` table (capability the emulator lacks, with the reason and upstream reference)
//!   may be reported as SKIPPED, and then only when they actually failed; a gap that passes is
//!   counted as a pass and flagged as stale. Skips are never counted as passes.
//! * One JSON line per suite is appended to `$AXIOM_CONTRACT_SUMMARY` (if set) so CI can print
//!   passed / failed / skipped per provider in the job summary.
#![allow(dead_code)]

use std::io::Write as _;

use axiom_cloud::contract::CheckResult;
use axiom_evidence::{Evidence, Target};

pub struct Gap {
    pub id: &'static str,
    pub reason: &'static str,
}

pub fn report(cloud: &str, suite: &str, provider: &str, results: &[CheckResult], known_gaps: &[Gap]) {
    let mut passed = 0u32;
    let mut failed = Vec::new();
    let mut skipped = Vec::new();
    let mut stale = Vec::new();
    for r in results {
        let gap = known_gaps.iter().find(|g| g.id == r.id);
        match (r.passed, gap) {
            (true, Some(_)) => {
                passed += 1;
                stale.push(r.id);
            }
            (true, None) => passed += 1,
            (false, Some(g)) => {
                Evidence::new(suite, &format!("{}-{provider}", r.id))
                    .provider(provider, Target::Emulator)
                    .skipped(format!("emulator capability gap: {}; observed: {}", g.reason, r.detail));
                skipped.push(r.id);
            }
            (false, None) => failed.push(r.clone()),
        }
    }
    let line = serde_json::json!({
        "cloud": cloud, "suite": suite, "provider": provider,
        "passed": passed, "failed": failed.len(), "skipped": skipped.len(),
        "failed_ids": failed.iter().map(|f| f.id).collect::<Vec<_>>(),
        "skipped_ids": skipped, "stale_gaps": stale,
    });
    println!("CONTRACT-SUMMARY {line}");
    if let Ok(path) = std::env::var("AXIOM_CONTRACT_SUMMARY") {
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
            let _ = f.write_all(format!("{line}\n").as_bytes());
        }
    }
    assert!(failed.is_empty(), "{provider} contract failures: {failed:#?}");
}

/// Record one extra check (outside the shared suite): evidence record + summary line.
pub fn extra(cloud: &str, suite: &str, provider: &str, id: &'static str, passed: bool, detail: String, known_gaps: &[Gap]) {
    let r = CheckResult { id, passed, detail: detail.clone() };
    Evidence::new(suite, &format!("{id}-{provider}")).provider(provider, Target::Emulator).expected(id).outcome(passed, detail);
    report(cloud, suite, provider, &[r], known_gaps);
}

pub fn single(cloud: &str, suite: &str, provider: &str, id: &'static str, passed: bool, detail: String) {
    extra(cloud, suite, provider, id, passed, detail, &[]);
}
