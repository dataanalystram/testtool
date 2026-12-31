//! Axiom M9 continuous assurance.
//!
//! **Readiness evidence, not a certification.** This crate turns the evidence records that CI
//! test suites emit (`axiom_contracts::EvidenceRecord`, one JSON line per executed check) into:
//!
//! * a per-run **evidence ledger** ([`ledger`]): every record hashed and chained
//!   (`entry_hash = H(seq, prev, H(record))`), the chain head sealed with HMAC-SHA256 when a
//!   ledger key is configured. Any edit, insertion, deletion or reordering of a record breaks
//!   verification; with a key, so does recomputing the whole chain;
//! * a **control assessment** ([`status`]) of every control in `compliance/control_matrix.csv`,
//!   using a reviewed evidence map (suite / test id prefix -> control ids) and a declaration
//!   overlay (planned / implemented / not applicable / counsel decision). A control is
//!   `implemented_tested` only when this run's ledger holds a PASSING record mapped to it, from
//!   this commit, at or above the control's minimum environment, and no failing one. Nothing here
//!   has a "compliant", "certified" or "met" state;
//! * a **framework roll-up** (SOC 2 TSC, ISO/IEC 27001, ISO/IEC 42001, ISO/IEC 27701, GDPR, EU AI
//!   Act, AIUC-1, DORA, NIST AI RMF references from the matrix columns);
//! * a read-only **AI governance register** ([`ai_register`]): AI systems, tools, the platform
//!   prompt fingerprint, golden tasks and their evaluation evidence;
//! * a **readiness report** ([`report`]) in JSON and Markdown, headed
//!   "Readiness evidence — not a certification".
//!
//! Internal tests show readiness work only. SOC 2 reports, ISO certificates and AIUC-1
//! certificates come from independent auditors / certification bodies; legal questions (EU AI
//! Act, GDPR, Data Act, DORA) are counsel decisions.

pub mod ai_register;
pub mod csv;
pub mod ingest;
pub mod ledger;
pub mod mapping;
pub mod matrix;
pub mod report;
pub mod status;

pub use ledger::{Ledger, LedgerError, SigningKey};
pub use report::Report;
pub use status::{ControlAssessment, ControlStatus};

/// The heading every generated report carries, verbatim.
pub const REPORT_TITLE: &str = "Readiness evidence — not a certification";

/// The disclaimer every generated report carries, verbatim.
pub const DISCLAIMER: &str = "Internal readiness evidence generated from automated CI test records. It is not a SOC 2 report, \
not an ISO/IEC 27001, ISO/IEC 42001 or ISO 9001 certificate, not an AIUC-1 certificate and not a legal opinion. No control is \
claimed to be met or compliant; 'implemented_tested' means only that an internal automated test mapped to the control passed in \
this run. Policies remain DRAFT. EU AI Act, GDPR, EU Data Act and DORA questions marked 'counsel_decision' await legal counsel.";

/// Errors of the assurance pipeline.
#[derive(Debug, thiserror::Error)]
pub enum AssuranceError {
    #[error("csv: {0}")]
    Csv(#[from] csv::CsvError),
    #[error("{file}: {message}")]
    Invalid { file: String, message: String },
    #[error("io {path}: {message}")]
    Io { path: String, message: String },
    #[error("ledger: {0}")]
    Ledger(#[from] LedgerError),
    #[error("json: {0}")]
    Json(String),
    #[error("invariant violated: {0}")]
    Invariant(String),
}

impl AssuranceError {
    pub(crate) fn invalid(file: &str, message: impl Into<String>) -> Self {
        Self::Invalid { file: file.to_string(), message: message.into() }
    }
}
