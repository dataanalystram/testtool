//! Evidence record contract. Wire-compatible with `axiom_evidence::EvidenceRecord` (one JSON
//! line per executed check). A check that did not run is `skipped`, never `pass`.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum EvidenceStatus {
    Pass,
    Fail,
    Skipped,
}

/// Where the check ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum EvidenceTarget {
    Local,
    Emulator,
    Real,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EvidenceRecord {
    pub test_id: String,
    pub suite: String,
    pub controls: Vec<String>,
    pub environment: String,
    pub provider: String,
    pub target: EvidenceTarget,
    pub component_version: String,
    pub git_commit: String,
    /// RFC 3339 UTC with milliseconds.
    pub timestamp: String,
    pub expected: String,
    pub actual: String,
    pub status: EvidenceStatus,
    pub artifact: Option<String>,
    pub limitations: Option<String>,
}
