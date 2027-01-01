//! Evidence harness.
//!
//! Every security/contract test records one JSON line describing *what was checked,
//! against which environment, what was expected and what actually happened*. Files are
//! written to `$AXIOM_EVIDENCE_DIR` (default `<workspace>/evidence`) as
//! `<suite>-<run_id>.jsonl` and uploaded as CI artifacts.
//!
//! Records are only written from real executions. A test that cannot run (for example
//! a cloud contract test without an emulator) records `status = "skipped"` with the
//! reason in `limitations`, never `pass`.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::process::Command;
use std::sync::OnceLock;

use chrono::{SecondsFormat, Utc};
use serde::Serialize;

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Pass,
    Fail,
    Skipped,
}

/// Where the check ran.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Target {
    /// In-process or local service (local PostgreSQL, in-memory adapter).
    Local,
    /// A cloud emulator such as Floci.
    Emulator,
    /// A real cloud account.
    Real,
}

#[derive(Debug, Clone, Serialize)]
pub struct EvidenceRecord {
    pub test_id: String,
    pub suite: String,
    pub controls: Vec<String>,
    pub environment: String,
    pub provider: String,
    pub target: Target,
    pub component_version: String,
    pub git_commit: String,
    pub timestamp: String,
    pub expected: String,
    pub actual: String,
    pub status: Status,
    pub artifact: Option<String>,
    pub limitations: Option<String>,
}

/// Fluent builder used by tests.
#[derive(Debug, Clone)]
pub struct Evidence {
    rec: EvidenceRecord,
}

impl Evidence {
    pub fn new(suite: &str, test_id: &str) -> Self {
        Self {
            rec: EvidenceRecord {
                test_id: test_id.to_string(),
                suite: suite.to_string(),
                controls: Vec::new(),
                environment: std::env::var("AXIOM_EVIDENCE_ENV").unwrap_or_else(|_| default_environment()),
                provider: "local".into(),
                target: Target::Local,
                component_version: env!("CARGO_PKG_VERSION").to_string(),
                git_commit: git_commit().to_string(),
                timestamp: String::new(),
                expected: String::new(),
                actual: String::new(),
                status: Status::Fail,
                artifact: None,
                limitations: None,
            },
        }
    }
    pub fn controls(mut self, controls: &[&str]) -> Self {
        self.rec.controls = controls.iter().map(|c| c.to_string()).collect();
        self
    }
    pub fn provider(mut self, provider: &str, target: Target) -> Self {
        self.rec.provider = provider.to_string();
        self.rec.target = target;
        self
    }
    pub fn version(mut self, v: &str) -> Self {
        self.rec.component_version = v.to_string();
        self
    }
    pub fn expected(mut self, e: impl Into<String>) -> Self {
        self.rec.expected = e.into();
        self
    }
    pub fn artifact(mut self, a: impl Into<String>) -> Self {
        self.rec.artifact = Some(a.into());
        self
    }
    pub fn limitations(mut self, l: impl Into<String>) -> Self {
        self.rec.limitations = Some(l.into());
        self
    }
    /// Record the observed result; the record is written immediately.
    pub fn outcome(mut self, ok: bool, actual: impl Into<String>) -> EvidenceRecord {
        self.rec.actual = actual.into();
        self.rec.status = if ok { Status::Pass } else { Status::Fail };
        self.write()
    }
    pub fn skipped(mut self, reason: impl Into<String>) -> EvidenceRecord {
        self.rec.actual = "not executed".into();
        self.rec.status = Status::Skipped;
        self.rec.limitations = Some(reason.into());
        self.write()
    }

    /// A REQUIRED integration dependency (database, Keycloak, PgBouncer, ...) is absent.
    /// With `AXIOM_REQUIRE_INTEGRATION=1` (set in CI) this is recorded as a failure and panics,
    /// so a misconfigured job can never pass by skipping. Otherwise it is recorded as a skip.
    pub fn dependency_missing(mut self, reason: impl Into<String>) -> EvidenceRecord {
        let reason = reason.into();
        if integration_required() {
            self.rec.actual = format!("required dependency missing: {reason}");
            self.rec.status = Status::Fail;
            let _ = self.write();
            panic!("required integration dependency missing (AXIOM_REQUIRE_INTEGRATION=1): {reason}");
        }
        self.skipped(reason)
    }

    fn write(mut self) -> EvidenceRecord {
        self.rec.timestamp = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
        // One marker line per record on the test's captured stdout. nextest stores it in the JUnit
        // report (profile `ci`: store-success-output), and tools/ci/evidence_summary.py marks a test
        // function whose records were all skipped as `skipped` instead of `passed`.
        let status = match self.rec.status {
            Status::Pass => "pass",
            Status::Fail => "fail",
            Status::Skipped => "skipped",
        };
        println!("{EVIDENCE_MARKER} {status} {}/{}", self.rec.suite, self.rec.test_id);
        let dir = evidence_dir();
        if fs::create_dir_all(&dir).is_ok() {
            let path = dir.join(format!("{}-{}.jsonl", sanitize(&self.rec.suite), run_id()));
            if let (Ok(mut f), Ok(line)) = (OpenOptions::new().create(true).append(true).open(path), serde_json::to_string(&self.rec)) {
                // One write call per line keeps concurrent test threads from interleaving records.
                let _ = f.write_all(format!("{line}\n").as_bytes());
            }
        }
        self.rec
    }
}

/// Prefix of the per-record marker line written to stdout (parsed by tools/ci/evidence_summary.py).
pub const EVIDENCE_MARKER: &str = "AXIOM-EVIDENCE";

/// `AXIOM_REQUIRE_INTEGRATION=1`: required integration tests must run, never skip.
pub fn integration_required() -> bool {
    std::env::var("AXIOM_REQUIRE_INTEGRATION").as_deref() == Ok("1")
}

fn sanitize(s: &str) -> String {
    s.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' }).collect()
}

fn default_environment() -> String {
    if std::env::var("GITHUB_ACTIONS").is_ok() { "ci-github-actions".into() } else { "developer-local".into() }
}

pub fn evidence_dir() -> PathBuf {
    if let Ok(d) = std::env::var("AXIOM_EVIDENCE_DIR") {
        return PathBuf::from(d);
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../evidence")
}

fn run_id() -> &'static str {
    static ID: OnceLock<String> = OnceLock::new();
    ID.get_or_init(|| std::env::var("AXIOM_EVIDENCE_RUN_ID").unwrap_or_else(|_| Utc::now().format("%Y%m%dT%H%M%SZ").to_string()))
}

pub fn git_commit() -> &'static str {
    static SHA: OnceLock<String> = OnceLock::new();
    SHA.get_or_init(|| {
        if let Ok(sha) = std::env::var("GITHUB_SHA") {
            return sha;
        }
        Command::new("git")
            .args(["rev-parse", "HEAD"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_else(|| "uncommitted".into())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builder_produces_complete_record() {
        let rec = Evidence::new("selftest", "EVD-001").controls(&["SOC2-CC7.2"]).expected("a record").outcome(true, "a record");
        assert_eq!(rec.status, Status::Pass);
        assert_eq!(rec.controls, vec!["SOC2-CC7.2".to_string()]);
        assert!(!rec.git_commit.is_empty());
        assert!(!rec.timestamp.is_empty());
        let skipped = Evidence::new("selftest", "EVD-002").skipped("no emulator");
        assert_eq!(skipped.status, Status::Skipped);
        assert_eq!(skipped.limitations.as_deref(), Some("no emulator"));
    }
}
