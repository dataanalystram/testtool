//! Readiness report (JSON + Markdown), generated from one run's ledger. Headed
//! [`crate::REPORT_TITLE`] and carrying [`crate::DISCLAIMER`].

use std::collections::BTreeMap;
use std::fmt::Write as _;

use axiom_contracts::{EvidenceStatus, EvidenceTarget};
use serde::{Deserialize, Serialize};

use crate::ai_register::AiRegister;
use crate::ingest::{Ingested, InvalidLine, SourceFile};
use crate::ledger::{Ledger, LedgerHeader, SignatureCheck, SigningKey};
use crate::mapping::{EvidenceMap, Overlay, target_str};
use crate::matrix::{FRAMEWORKS, Matrix};
use crate::status::{ControlAssessment, ControlStatus, assess, check_invariants};
use crate::{AssuranceError, DISCLAIMER, REPORT_TITLE};

pub const REPORT_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerSummary {
    pub format: String,
    pub file: String,
    pub head: String,
    pub entries: u64,
    /// `hmac_sha256` (sealed with the CI ledger key) or `unsigned` (hash chain only).
    pub seal: String,
    pub key_id: Option<String>,
    pub note: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestSummary {
    pub sources: Vec<SourceFile>,
    pub records: u64,
    pub excluded_selftest: u64,
    pub invalid_lines: Vec<InvalidLine>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestCounts {
    pub pass: u64,
    pub fail: u64,
    pub skipped_local: u64,
    pub skipped_emulator: u64,
    pub skipped_real: u64,
    pub other_commit: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkipItem {
    pub suite: String,
    pub test_id: String,
    pub target: EvidenceTarget,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefRow {
    pub reference: String,
    pub controls: Vec<(String, ControlStatus)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameworkRollup {
    pub column: String,
    pub name: String,
    pub references: u64,
    /// References with at least one mapped control internally tested in this run (not "met").
    pub references_with_tested_control: u64,
    pub references_with_failing_control: u64,
    pub references_with_counsel_decision: u64,
    pub controls_by_status: BTreeMap<String, u64>,
    pub by_reference: Vec<RefRow>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub title: String,
    pub disclaimer: String,
    pub schema_version: u32,
    pub generated_at: String,
    pub run_id: String,
    pub git_commit: String,
    pub ledger: LedgerSummary,
    pub ingest: IngestSummary,
    pub tests: TestCounts,
    pub skip_accounting: Vec<SkipItem>,
    pub status_summary: BTreeMap<String, u64>,
    pub frameworks: Vec<FrameworkRollup>,
    /// Framework tags that test records declare about themselves (`SOC2-CC6.1`), counted.
    /// Informational: these tags never mark an AX control tested.
    pub test_declared_tags: BTreeMap<String, u64>,
    /// Suites with records but no row in the evidence map (their evidence counts for nothing yet).
    pub unmapped_suites: BTreeMap<String, u64>,
    pub controls: Vec<ControlAssessment>,
    pub ai_register: AiRegister,
}

/// Everything one report run reads.
#[derive(Debug)]
pub struct Inputs<'a> {
    pub matrix: &'a str,
    pub overlay: &'a str,
    pub evidence_map: &'a str,
    pub ai_register: &'a str,
    pub ingested: Ingested,
    pub run_id: String,
    pub git_commit: String,
    pub now: String,
    pub ledger_file: String,
    pub key: Option<&'a SigningKey>,
}

impl Report {
    /// Build the ledger and the report. Fails (emits nothing) when an input is invalid or the
    /// "no control tested without passing evidence" invariant does not hold.
    pub fn generate(inp: Inputs<'_>) -> Result<(Ledger, Report), AssuranceError> {
        let matrix = Matrix::parse(inp.matrix)?;
        let overlay = Overlay::parse(inp.overlay, &matrix)?;
        let map = EvidenceMap::parse(inp.evidence_map, &matrix)?;
        let Ingested { records, sources, invalid, excluded_selftest } = inp.ingested;
        let header = LedgerHeader {
            format: String::new(),
            run_id: inp.run_id.clone(),
            git_commit: inp.git_commit.clone(),
            created_at: inp.now.clone(),
            sources: sources.clone(),
        };
        let ledger = Ledger::build(header, records, inp.key)?;
        let check = ledger.verify(inp.key)?;
        let entries = &ledger.entries;
        let controls = assess(&matrix, &overlay, &map, entries, &inp.git_commit);
        check_invariants(&controls, &map, entries, &inp.git_commit)?;

        let mut tests = TestCounts::default();
        let mut skips = Vec::new();
        let mut tags: BTreeMap<String, u64> = BTreeMap::new();
        let mut unmapped: BTreeMap<String, u64> = BTreeMap::new();
        let suites = map.suites();
        for e in entries {
            let r = &e.record;
            for t in &r.controls {
                *tags.entry(t.clone()).or_default() += 1;
            }
            if !suites.contains(&r.suite) {
                *unmapped.entry(r.suite.clone()).or_default() += 1;
            }
            if !inp.git_commit.is_empty() && r.git_commit != inp.git_commit {
                tests.other_commit += 1;
                continue;
            }
            match (r.status, r.target) {
                (EvidenceStatus::Pass, _) => tests.pass += 1,
                (EvidenceStatus::Fail, _) => tests.fail += 1,
                (EvidenceStatus::Skipped, t) => {
                    match t {
                        EvidenceTarget::Local => tests.skipped_local += 1,
                        EvidenceTarget::Emulator => tests.skipped_emulator += 1,
                        EvidenceTarget::Real => tests.skipped_real += 1,
                    }
                    skips.push(SkipItem {
                        suite: r.suite.clone(),
                        test_id: r.test_id.clone(),
                        target: t,
                        reason: r.limitations.clone().unwrap_or_default(),
                    });
                }
            }
        }
        let mut status_summary: BTreeMap<String, u64> = ControlStatus::ALL.iter().map(|s| (s.as_str().to_string(), 0)).collect();
        for c in &controls {
            *status_summary.entry(c.status.as_str().to_string()).or_default() += 1;
        }
        let frameworks = rollups(&controls);
        let ai_register = AiRegister::build(inp.ai_register, &matrix, entries, &inp.git_commit)?;
        let (seal, key_id) = match check {
            SignatureCheck::Verified => ("hmac_sha256".to_string(), inp.key.map(|k| k.key_id().to_string())),
            _ => ("unsigned".to_string(), None),
        };
        let note = if seal == "unsigned" {
            "Hash chain only: detects edits, insertions, deletions, reordering and truncation, but not a full recomputation. \
             Anchor: the CI job summary of this run prints the head."
        } else {
            "Hash chain sealed with HMAC-SHA256 under the CI ledger key (key id shown); a recomputed chain fails verification."
        };
        let report = Report {
            title: REPORT_TITLE.to_string(),
            disclaimer: DISCLAIMER.to_string(),
            schema_version: REPORT_SCHEMA_VERSION,
            generated_at: inp.now,
            run_id: inp.run_id,
            git_commit: inp.git_commit,
            ledger: LedgerSummary {
                format: ledger.header.format.clone(),
                file: inp.ledger_file,
                head: ledger.seal.head.clone(),
                entries: ledger.seal.count,
                seal,
                key_id,
                note: note.to_string(),
            },
            ingest: IngestSummary { records: entries.len() as u64, sources, excluded_selftest, invalid_lines: invalid },
            tests,
            skip_accounting: skips,
            status_summary,
            frameworks,
            test_declared_tags: tags,
            unmapped_suites: unmapped,
            controls,
            ai_register,
        };
        Ok((ledger, report))
    }

    /// Load a report and its ledger; verify the ledger (MAC too when `key` is given) and that the
    /// report belongs to it (head, entry count, commit).
    pub fn load_verified(
        report_json: &str,
        ledger_jsonl: &str,
        key: Option<&SigningKey>,
    ) -> Result<(Report, SignatureCheck), AssuranceError> {
        let report: Report = serde_json::from_str(report_json).map_err(|e| AssuranceError::Json(e.to_string()))?;
        let ledger = Ledger::from_jsonl(ledger_jsonl)?;
        let check = ledger.verify(key)?;
        if report.title != REPORT_TITLE || report.schema_version != REPORT_SCHEMA_VERSION {
            return Err(AssuranceError::invalid("readiness.json", "not a readiness report of this schema"));
        }
        if report.ledger.head != ledger.seal.head
            || report.ledger.entries != ledger.seal.count
            || report.git_commit != ledger.header.git_commit
        {
            return Err(AssuranceError::invalid("readiness.json", "report does not belong to this ledger"));
        }
        Ok((report, check))
    }

    pub fn control(&self, id: &str) -> Option<&ControlAssessment> {
        self.controls.iter().find(|c| c.control_id == id)
    }

    /// Markdown rendering (CI artifact and job summary).
    pub fn to_markdown(&self) -> String {
        let mut m = String::new();
        let _ = writeln!(m, "# {}\n", self.title);
        let _ = writeln!(m, "> {}\n", self.disclaimer);
        let _ = writeln!(m, "- Commit: `{}`  \n- Run: `{}`  \n- Generated: {}", self.git_commit, self.run_id, self.generated_at);
        let _ = writeln!(
            m,
            "- Evidence ledger: `{}`, {} entries, head `{}`, seal **{}**{}  \n  {}\n",
            self.ledger.file,
            self.ledger.entries,
            self.ledger.head,
            self.ledger.seal,
            self.ledger.key_id.as_ref().map(|k| format!(" (key id `{k}`)")).unwrap_or_default(),
            self.ledger.note
        );
        let t = &self.tests;
        let _ = writeln!(m, "## Test evidence in this run (skips are never passes)\n");
        let _ = writeln!(m, "| passed | failed | skipped (local) | skipped (emulator) | skipped (real cloud) | other commit |");
        let _ = writeln!(m, "|---|---|---|---|---|---|");
        let _ = writeln!(
            m,
            "| {} | {} | {} | {} | {} | {} |\n",
            t.pass, t.fail, t.skipped_local, t.skipped_emulator, t.skipped_real, t.other_commit
        );
        let i = &self.ingest;
        let _ = writeln!(
            m,
            "Ingested {} records from {} files; {} harness self-test samples excluded; {} unparseable lines.\n",
            i.records,
            i.sources.len(),
            i.excluded_selftest,
            i.invalid_lines.len()
        );
        for l in &i.invalid_lines {
            let _ = writeln!(m, "- UNPARSEABLE `{}` line {}: {}", l.file, l.line, l.error);
        }
        let _ = writeln!(m, "## Control status ({} controls)\n", self.controls.len());
        let _ = writeln!(m, "| status | controls |\n|---|---|");
        for s in ControlStatus::ALL {
            let _ = writeln!(m, "| {} | {} |", s.as_str(), self.status_summary.get(s.as_str()).copied().unwrap_or(0));
        }
        let _ = writeln!(
            m,
            "\n`implemented_tested` = an internal automated test mapped to the control passed in this run at or above its minimum \
             environment. It is not an audit opinion.\n"
        );
        let _ = writeln!(m, "## Framework roll-up (references from the control matrix)\n");
        let _ = writeln!(
            m,
            "| framework | references | with an internally tested control | with a failing control | with a counsel decision |"
        );
        let _ = writeln!(m, "|---|---|---|---|---|");
        for f in &self.frameworks {
            let _ = writeln!(
                m,
                "| {} | {} | {} | {} | {} |",
                f.name,
                f.references,
                f.references_with_tested_control,
                f.references_with_failing_control,
                f.references_with_counsel_decision
            );
        }
        if !self.unmapped_suites.is_empty() {
            let _ = writeln!(m, "\n## Evidence suites not yet mapped to controls\n");
            for (s, n) in &self.unmapped_suites {
                let _ = writeln!(m, "- `{s}`: {n} records");
            }
        }
        let _ = writeln!(m, "\n## Skip accounting ({} skipped checks)\n", self.skip_accounting.len());
        for s in &self.skip_accounting {
            let _ = writeln!(m, "- SKIPPED `{}/{}` [{}]: {}", s.suite, s.test_id, target_str(s.target), s.reason);
        }
        let _ = writeln!(m, "\n## Controls\n");
        let _ = writeln!(m, "| control | status | title | pass | fail | skipped | below min env | reason |");
        let _ = writeln!(m, "|---|---|---|---|---|---|---|---|");
        for c in &self.controls {
            let _ = writeln!(
                m,
                "| {} | {} | {} | {} | {} | {} | {} | {} |",
                c.control_id,
                c.status.as_str(),
                c.title.replace('|', "/"),
                c.counts.pass,
                c.counts.fail,
                c.counts.skipped,
                c.counts.below_min_target,
                c.reason.replace('|', "/")
            );
        }
        let a = &self.ai_register;
        let _ = writeln!(m, "\n## AI governance register (read-only)\n\n{}\n", a.note);
        let _ = writeln!(m, "| system | kind | internal risk | AI Act classification | oversight controls | evals pass/fail/skip |");
        let _ = writeln!(m, "|---|---|---|---|---|---|");
        for s in &a.systems {
            let d = &s.system;
            let _ = writeln!(
                m,
                "| {} | {} | {} | {} | {} | {}/{}/{} |",
                d.name,
                d.kind,
                d.internal_risk_class,
                d.ai_act_classification,
                d.human_oversight.len(),
                s.eval_summary.pass,
                s.eval_summary.fail,
                s.eval_summary.skipped
            );
        }
        let _ =
            writeln!(m, "\nTools: {}", a.tools.iter().map(|t| format!("`{}` ({})", t.name, t.capability)).collect::<Vec<_>>().join(", "));
        for p in &a.prompts {
            let _ = writeln!(m, "\nPrompt `{}` template sha256 `{}`", p.id, p.template_sha256);
        }
        let _ = writeln!(m, "\nGolden tasks: {}", a.golden_tasks.iter().map(|g| format!("`{}`", g.id)).collect::<Vec<_>>().join(", "));
        m
    }
}

fn rollups(controls: &[ControlAssessment]) -> Vec<FrameworkRollup> {
    FRAMEWORKS
        .iter()
        .map(|(col, name)| {
            let mut by_ref: BTreeMap<String, Vec<(String, ControlStatus)>> = BTreeMap::new();
            let mut controls_by_status: BTreeMap<String, u64> = BTreeMap::new();
            for c in controls {
                if let Some(refs) = c.refs.get(*col) {
                    *controls_by_status.entry(c.status.as_str().to_string()).or_default() += 1;
                    for r in refs {
                        by_ref.entry(r.clone()).or_default().push((c.control_id.clone(), c.status));
                    }
                }
            }
            let has = |v: &Vec<(String, ControlStatus)>, s: ControlStatus| v.iter().any(|(_, x)| *x == s);
            FrameworkRollup {
                column: col.to_string(),
                name: name.to_string(),
                references: by_ref.len() as u64,
                references_with_tested_control: by_ref.values().filter(|v| has(v, ControlStatus::ImplementedTested)).count() as u64,
                references_with_failing_control: by_ref.values().filter(|v| has(v, ControlStatus::TestFailing)).count() as u64,
                references_with_counsel_decision: by_ref.values().filter(|v| has(v, ControlStatus::CounselDecision)).count() as u64,
                controls_by_status,
                by_reference: by_ref.into_iter().map(|(reference, controls)| RefRow { reference, controls }).collect(),
            }
        })
        .collect()
}
