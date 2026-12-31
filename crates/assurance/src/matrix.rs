//! The compliance control matrix (`compliance/control_matrix.csv`): one row per AX control with
//! its framework references in one column per framework. Read-only here; this crate never writes
//! the matrix or its `test_result` column.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::AssuranceError;
use crate::csv::Table;

/// Framework columns of the matrix: (column, display name). Clause / criterion ids only; the
/// matrix holds no standard text.
pub const FRAMEWORKS: [(&str, &str); 9] = [
    ("soc2", "SOC 2 Trust Services Criteria"),
    ("iso27001", "ISO/IEC 27001:2022 (clauses + Annex A)"),
    ("iso42001", "ISO/IEC 42001:2023"),
    ("iso27701", "ISO/IEC 27701"),
    ("gdpr", "GDPR"),
    ("aiact", "EU AI Act"),
    ("aiuc1", "AIUC-1"),
    ("dora", "DORA"),
    ("nist", "NIST AI RMF"),
];

const REQUIRED: [&str; 6] = ["control_id", "domain", "title", "owner_role", "test_result", "gaps"];

/// One control of the matrix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Control {
    pub id: String,
    pub domain: String,
    pub title: String,
    pub owner_role: String,
    pub applicability: String,
    /// The matrix's own (manually maintained) test_result text, carried for reference only.
    pub matrix_test_result: String,
    pub gaps: String,
    /// framework column -> reference ids (split on `;`).
    pub refs: BTreeMap<String, Vec<String>>,
}

/// The parsed matrix, in file order.
#[derive(Debug, Clone, Default)]
pub struct Matrix {
    pub controls: Vec<Control>,
}

/// `AX-<DOMAIN>-<NNN>`.
pub fn valid_control_id(id: &str) -> bool {
    let parts: Vec<&str> = id.split('-').collect();
    parts.len() == 3
        && parts[0] == "AX"
        && !parts[1].is_empty()
        && parts[1].chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
        && parts[2].len() == 3
        && parts[2].chars().all(|c| c.is_ascii_digit())
}

/// Split a matrix reference cell (`CC6.1; CC6.3`) into ids.
pub fn split_refs(cell: &str) -> Vec<String> {
    cell.split(';').map(str::trim).filter(|s| !s.is_empty()).map(str::to_string).collect()
}

impl Matrix {
    pub fn parse(text: &str) -> Result<Self, AssuranceError> {
        const FILE: &str = "control_matrix.csv";
        let t = Table::parse(text)?;
        for c in REQUIRED {
            if !t.has_column(c) {
                return Err(AssuranceError::invalid(FILE, format!("missing column {c}")));
            }
        }
        let mut seen = BTreeSet::new();
        let mut controls = Vec::with_capacity(t.rows.len());
        for r in &t.rows {
            let get = |k: &str| r.get(k).map(|s| s.trim().to_string()).unwrap_or_default();
            let id = get("control_id");
            if !valid_control_id(&id) {
                return Err(AssuranceError::invalid(FILE, format!("invalid control id {id:?}")));
            }
            if !seen.insert(id.clone()) {
                return Err(AssuranceError::invalid(FILE, format!("duplicate control id {id}")));
            }
            let refs = FRAMEWORKS
                .iter()
                .filter(|(col, _)| t.has_column(col))
                .map(|(col, _)| (col.to_string(), split_refs(&get(col))))
                .filter(|(_, v)| !v.is_empty())
                .collect();
            controls.push(Control {
                id,
                domain: get("domain"),
                title: get("title"),
                owner_role: get("owner_role"),
                applicability: get("applicability"),
                matrix_test_result: get("test_result"),
                gaps: get("gaps"),
                refs,
            });
        }
        if controls.is_empty() {
            return Err(AssuranceError::invalid(FILE, "no controls"));
        }
        Ok(Self { controls })
    }

    pub fn get(&self, id: &str) -> Option<&Control> {
        self.controls.iter().find(|c| c.id == id)
    }

    pub fn ids(&self) -> BTreeSet<String> {
        self.controls.iter().map(|c| c.id.clone()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "control_id,domain,title,requirement,applicability,owner_role,technical_implementation,policy_requirement,evidence_collection,test_procedure,test_result,review_frequency,gaps,soc2,iso27001,iso42001,iso27701,gdpr,aiact,aiuc1,owasp,nist,dora\n\
AX-TEN-002,Tenancy,RLS,\"req, with comma\",All,Sec Lead,impl,pol,ev,proc,Not tested,Annual,none,CC6.1; CC6.6,A.8.3,,,,,,,,\n";

    #[test]
    fn parses_refs_and_validates_ids() {
        let m = Matrix::parse(SAMPLE).unwrap();
        let c = m.get("AX-TEN-002").unwrap();
        assert_eq!(c.refs["soc2"], vec!["CC6.1", "CC6.6"]);
        assert_eq!(c.refs["iso27001"], vec!["A.8.3"]);
        assert!(!c.refs.contains_key("gdpr"));
        assert!(valid_control_id("AX-AUTHZ-001"));
        assert!(!valid_control_id("AX-TEN-02"));
        assert!(!valid_control_id("SOC2-CC6.1"));
        let dup = format!("{SAMPLE}{}", SAMPLE.lines().nth(1).unwrap());
        assert!(Matrix::parse(&dup).is_err());
    }
}
