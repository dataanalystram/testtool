//! Reviewed inputs that connect evidence to controls:
//!
//! * the **evidence map** (`compliance/assurance/evidence_map.csv`): `suite,test_id_prefix,
//!   controls,rationale[,coverage]`. A record maps to the union of the controls of every row whose
//!   suite equals the record's suite and whose (possibly empty) prefix starts its test id.
//!   `coverage` is `full` (default when empty or absent) or `partial`: a row whose test exercises
//!   only part of a control. A passing record mapped to a control only through `partial` rows
//!   never makes it `implemented_tested` (it stays `implemented_untested`); a failure through any
//!   row still makes it `test_failing`. Framework tags
//!   inside records (`SOC2-CC6.1`) never map to AX controls by themselves: one test touching CC6.1
//!   does not exercise every control that cites CC6.1;
//! * the **declaration overlay** (`compliance/assurance/control_overlay.csv`):
//!   `control_id,declared,min_target,basis`. A control without a row is `planned` with minimum
//!   environment `local`.

use std::collections::{BTreeMap, BTreeSet};

use axiom_contracts::EvidenceTarget;
use serde::{Deserialize, Serialize};

use crate::AssuranceError;
use crate::csv::Table;
use crate::matrix::{Matrix, split_refs, valid_control_id};

/// What the control owner declares, independent of evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Declared {
    Planned,
    Implemented,
    NotApplicable,
    CounselDecision,
}

impl Declared {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "planned" => Self::Planned,
            "implemented" => Self::Implemented,
            "not_applicable" => Self::NotApplicable,
            "counsel_decision" => Self::CounselDecision,
            _ => return None,
        })
    }
}

/// Strength of the environment a check ran in: emulator < local < real (see
/// compliance/EVIDENCE_MODEL.md; emulators do not enforce IAM by default).
pub fn target_rank(t: EvidenceTarget) -> u8 {
    match t {
        EvidenceTarget::Emulator => 0,
        EvidenceTarget::Local => 1,
        EvidenceTarget::Real => 2,
    }
}

pub fn parse_target(s: &str) -> Option<EvidenceTarget> {
    Some(match s {
        "emulator" => EvidenceTarget::Emulator,
        "local" => EvidenceTarget::Local,
        "real" => EvidenceTarget::Real,
        _ => return None,
    })
}

pub fn target_str(t: EvidenceTarget) -> &'static str {
    match t {
        EvidenceTarget::Emulator => "emulator",
        EvidenceTarget::Local => "local",
        EvidenceTarget::Real => "real",
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Declaration {
    pub declared: Declared,
    pub min_target: EvidenceTarget,
    pub basis: String,
}

impl Default for Declaration {
    fn default() -> Self {
        Self { declared: Declared::Planned, min_target: EvidenceTarget::Local, basis: String::new() }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Overlay {
    pub by_control: BTreeMap<String, Declaration>,
}

impl Overlay {
    pub fn parse(text: &str, matrix: &Matrix) -> Result<Self, AssuranceError> {
        const FILE: &str = "control_overlay.csv";
        let t = Table::parse(text)?;
        for c in ["control_id", "declared", "min_target", "basis"] {
            if !t.has_column(c) {
                return Err(AssuranceError::invalid(FILE, format!("missing column {c}")));
            }
        }
        let ids = matrix.ids();
        let mut by_control = BTreeMap::new();
        for (i, r) in t.rows.iter().enumerate() {
            let line = i + 2;
            let id = r["control_id"].trim().to_string();
            if !ids.contains(&id) {
                return Err(AssuranceError::invalid(FILE, format!("line {line}: {id:?} is not a control in the matrix")));
            }
            let declared = Declared::parse(r["declared"].trim())
                .ok_or_else(|| AssuranceError::invalid(FILE, format!("line {line}: unknown declared value {:?}", r["declared"])))?;
            let mt = r["min_target"].trim();
            let min_target = if mt.is_empty() {
                EvidenceTarget::Local
            } else {
                parse_target(mt).ok_or_else(|| AssuranceError::invalid(FILE, format!("line {line}: unknown min_target {mt:?}")))?
            };
            let basis = r["basis"].trim().to_string();
            if matches!(declared, Declared::NotApplicable | Declared::CounselDecision) && basis.is_empty() {
                return Err(AssuranceError::invalid(FILE, format!("line {line}: {id} {declared:?} needs a basis")));
            }
            if by_control.insert(id.clone(), Declaration { declared, min_target, basis }).is_some() {
                return Err(AssuranceError::invalid(FILE, format!("line {line}: duplicate row for {id}")));
            }
        }
        Ok(Self { by_control })
    }

    pub fn get(&self, id: &str) -> Declaration {
        self.by_control.get(id).cloned().unwrap_or_default()
    }
}

/// How much of a control a mapped test exercises. `Full` sorts first, so the strongest coverage
/// of several rows is their minimum.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Coverage {
    #[default]
    Full,
    Partial,
}

impl Coverage {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "" | "full" => Self::Full,
            "partial" => Self::Partial,
            _ => return None,
        })
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Partial => "partial",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapRow {
    pub suite: String,
    pub test_id_prefix: String,
    pub controls: Vec<String>,
    pub rationale: String,
    pub coverage: Coverage,
}

#[derive(Debug, Clone, Default)]
pub struct EvidenceMap {
    pub rows: Vec<MapRow>,
}

impl EvidenceMap {
    pub fn parse(text: &str, matrix: &Matrix) -> Result<Self, AssuranceError> {
        const FILE: &str = "evidence_map.csv";
        let t = Table::parse(text)?;
        for c in ["suite", "test_id_prefix", "controls", "rationale"] {
            if !t.has_column(c) {
                return Err(AssuranceError::invalid(FILE, format!("missing column {c}")));
            }
        }
        let ids = matrix.ids();
        let mut rows = Vec::new();
        for (i, r) in t.rows.iter().enumerate() {
            let line = i + 2;
            let suite = r["suite"].trim().to_string();
            if suite.is_empty() {
                return Err(AssuranceError::invalid(FILE, format!("line {line}: empty suite")));
            }
            let controls = split_refs(&r["controls"]);
            if controls.is_empty() {
                return Err(AssuranceError::invalid(FILE, format!("line {line}: no controls")));
            }
            for c in &controls {
                if !valid_control_id(c) || !ids.contains(c) {
                    return Err(AssuranceError::invalid(FILE, format!("line {line}: {c:?} is not a control in the matrix")));
                }
            }
            let rationale = r["rationale"].trim().to_string();
            if rationale.is_empty() {
                return Err(AssuranceError::invalid(FILE, format!("line {line}: a mapping needs a rationale")));
            }
            let cov = if t.has_column("coverage") { r["coverage"].trim() } else { "" };
            let coverage = Coverage::parse(cov)
                .ok_or_else(|| AssuranceError::invalid(FILE, format!("line {line}: coverage must be full or partial, not {cov:?}")))?;
            rows.push(MapRow { suite, test_id_prefix: r["test_id_prefix"].trim().to_string(), controls, rationale, coverage });
        }
        Ok(Self { rows })
    }

    /// Controls a record (suite, test id) maps to.
    pub fn controls_for(&self, suite: &str, test_id: &str) -> BTreeSet<String> {
        self.rows
            .iter()
            .filter(|r| r.suite == suite && test_id.starts_with(r.test_id_prefix.as_str()))
            .flat_map(|r| r.controls.iter().cloned())
            .collect()
    }

    /// Controls a record maps to, each with the strongest coverage of the rows that map it.
    pub fn coverage_for(&self, suite: &str, test_id: &str) -> BTreeMap<String, Coverage> {
        let mut out: BTreeMap<String, Coverage> = BTreeMap::new();
        for r in self.rows.iter().filter(|r| r.suite == suite && test_id.starts_with(r.test_id_prefix.as_str())) {
            for c in &r.controls {
                let e = out.entry(c.clone()).or_insert(r.coverage);
                *e = (*e).min(r.coverage);
            }
        }
        out
    }

    /// The strongest coverage any row gives `control` (`None` when no row maps it).
    pub fn control_coverage(&self, control: &str) -> Option<Coverage> {
        self.rows.iter().filter(|r| r.controls.iter().any(|c| c == control)).map(|r| r.coverage).min()
    }

    pub fn suites(&self) -> BTreeSet<String> {
        self.rows.iter().map(|r| r.suite.clone()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn matrix() -> Matrix {
        Matrix::parse(
            "control_id,domain,title,owner_role,test_result,gaps\nAX-TEN-002,T,RLS,o,Not tested,\nAX-VUL-001,V,Deps,o,Not tested,\nAX-AIG-008,A,Class,o,Not tested,\n",
        )
        .unwrap()
    }

    #[test]
    fn map_prefix_union_and_validation() {
        let m = matrix();
        let map = EvidenceMap::parse(
            "suite,test_id_prefix,controls,rationale\ntenant-isolation,,AX-TEN-002,whole suite\ntenant-isolation,TI-007,AX-VUL-001,bypass attempts\n",
            &m,
        )
        .unwrap();
        assert_eq!(map.controls_for("tenant-isolation", "TI-001-x").len(), 1);
        assert_eq!(map.controls_for("tenant-isolation", "TI-007-bypass").len(), 2);
        assert!(map.controls_for("other", "TI-007").is_empty());
        assert!(EvidenceMap::parse("suite,test_id_prefix,controls,rationale\ns,,AX-NOPE-001,x\n", &m).is_err());
        assert!(EvidenceMap::parse("suite,test_id_prefix,controls,rationale\ns,,AX-TEN-002,\n", &m).is_err());
        assert!(map.rows.iter().all(|r| r.coverage == Coverage::Full), "no coverage column means full");
    }

    #[test]
    fn coverage_column_full_wins_over_partial() {
        let m = matrix();
        let map = EvidenceMap::parse(
            "suite,test_id_prefix,controls,rationale,coverage\ns,,AX-TEN-002;AX-VUL-001,broad,partial\ns,X-,AX-TEN-002,narrow but complete,\n",
            &m,
        )
        .unwrap();
        let c = map.coverage_for("s", "X-1");
        assert_eq!(c.get("AX-TEN-002"), Some(&Coverage::Full));
        assert_eq!(c.get("AX-VUL-001"), Some(&Coverage::Partial));
        assert_eq!(map.coverage_for("s", "Y-1").get("AX-TEN-002"), Some(&Coverage::Partial));
        assert_eq!(map.control_coverage("AX-TEN-002"), Some(Coverage::Full));
        assert_eq!(map.control_coverage("AX-VUL-001"), Some(Coverage::Partial));
        assert_eq!(map.control_coverage("AX-AIG-008"), None);
        assert!(EvidenceMap::parse("suite,test_id_prefix,controls,rationale,coverage\ns,,AX-TEN-002,x,most\n", &m).is_err());
    }

    #[test]
    fn overlay_defaults_and_basis_rule() {
        let m = matrix();
        let o = Overlay::parse(
            "control_id,declared,min_target,basis\nAX-AIG-008,counsel_decision,,AI Act classification is a legal question\nAX-TEN-002,implemented,local,RLS migrations\n",
            &m,
        )
        .unwrap();
        assert_eq!(o.get("AX-AIG-008").declared, Declared::CounselDecision);
        assert_eq!(o.get("AX-VUL-001"), Declaration::default());
        assert!(Overlay::parse("control_id,declared,min_target,basis\nAX-AIG-008,counsel_decision,,\n", &m).is_err());
        assert!(Overlay::parse("control_id,declared,min_target,basis\nAX-AIG-008,met,,x\n", &m).is_err());
        assert!(target_rank(EvidenceTarget::Emulator) < target_rank(EvidenceTarget::Local));
        assert!(target_rank(EvidenceTarget::Local) < target_rank(EvidenceTarget::Real));
    }
}
