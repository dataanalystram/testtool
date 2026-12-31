//! Axiom M7b on PostgreSQL. Every function takes a transaction that is ALREADY tenant-bound
//! (`TenantDb::begin_as`), so row-level security confines it to one tenant and the database
//! guards see the bound principal.
//!
//! * [`records`] - the records of one side of a rule AS ONE READER MAY SEE THEM (hidden records
//!   absent, redacted properties absent: hidden == missing), and the reader-coverage check that
//!   decides whether a stored run may be shown to someone other than its starter.
//! * [`rules`] / [`runs`] - append-only rule versions, runs and FACT findings.
//! * [`fix`] - a person's fix proposal for a finding: an M5 draft dry-run by the M5 governed
//!   executor for the rule's executor agent acting for that person (never a direct write).
//! * [`discovery`] - discovery sources, the scheduled read-only runner, snapshots, drift, the
//!   catalog `connector.schema_discovered` hand-off.
//! * [`migrations`] - dry-run migration plans (never executed).

pub mod discovery;
pub mod fix;
pub mod migrations;
pub mod records;
pub mod rules;
pub mod runs;

pub use axiom_agents_store_pg::StoreError;
use axiom_authorization::Classification;

/// Stable lower-case name of a classification.
pub fn class_str(c: Classification) -> &'static str {
    match c {
        Classification::Public => "public",
        Classification::Internal => "internal",
        Classification::Confidential => "confidential",
        Classification::Restricted => "restricted",
    }
}

/// Parse a stored classification (unknown = restricted: fail closed).
pub fn class_of(s: &str) -> Classification {
    Classification::parse(s).unwrap_or(Classification::Restricted)
}

pub(crate) fn json_err(e: serde_json::Error) -> StoreError {
    StoreError::Corrupt(format!("stored document: {e}"))
}
