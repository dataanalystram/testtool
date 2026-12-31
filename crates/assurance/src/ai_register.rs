//! Read-only AI governance register: the curated register file
//! (`compliance/assurance/ai_register.json`: AI systems, purpose, internal risk class, AI Act
//! classification status, human-oversight controls) enriched with facts read from code (the
//! built-in agent tools and their capabilities, the platform system-prompt fingerprint, the golden
//! task set) and with this run's evaluation evidence from the ledger.
//!
//! Tenant-defined agents live per tenant in the database (tenant data); this provider register
//! does not enumerate them.

use std::collections::BTreeSet;

use axiom_agents::eval::golden_tasks;
use axiom_agents::injection::system_prompt;
use axiom_agents::tools::builtin_tools;
use axiom_contracts::{EvidenceStatus, EvidenceTarget};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::AssuranceError;
use crate::ledger::LedgerEntry;
use crate::matrix::Matrix;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvalSelector {
    pub suite: String,
    #[serde(default)]
    pub test_id_prefix: String,
}

/// One AI system as curated in the register file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiSystemDecl {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub purpose: String,
    #[serde(default)]
    pub code_paths: Vec<String>,
    /// Internal engineering risk class (`high` / `medium` / `low`); not a legal classification.
    pub internal_risk_class: String,
    pub risk_rationale: String,
    /// EU AI Act classification status. Free text, but anything other than a counsel decision must
    /// cite who decided; this tooling never derives it.
    pub ai_act_classification: String,
    pub human_oversight: Vec<String>,
    #[serde(default)]
    pub controls: Vec<String>,
    #[serde(default)]
    pub eval_evidence: Vec<EvalSelector>,
    #[serde(default)]
    pub models: String,
    #[serde(default)]
    pub data_handling: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiRegisterFile {
    pub version: u32,
    #[serde(default)]
    pub note: String,
    pub systems: Vec<AiSystemDecl>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolRow {
    pub name: String,
    pub capability: String,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptRow {
    pub id: String,
    pub source: String,
    /// SHA-256 of the template rendered with fixed placeholders: changes whenever the template does
    /// (a change-triggered evaluation cue, AX-EVAL-002).
    pub template_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldenTaskRow {
    pub id: String,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvalRecordRow {
    pub suite: String,
    pub test_id: String,
    pub status: EvidenceStatus,
    pub target: EvidenceTarget,
    pub git_commit: String,
    pub entry_hash: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvalSummary {
    pub pass: u64,
    pub fail: u64,
    pub skipped: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiSystem {
    #[serde(flatten)]
    pub decl: AiSystemDecl,
    pub eval_summary: EvalSummary,
    pub eval_records: Vec<EvalRecordRow>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiRegister {
    pub note: String,
    pub systems: Vec<AiSystem>,
    pub tools: Vec<ToolRow>,
    pub prompts: Vec<PromptRow>,
    pub golden_tasks: Vec<GoldenTaskRow>,
}

fn json_str<T: Serialize>(v: &T) -> String {
    serde_json::to_value(v).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default()
}

/// Fingerprint of the platform agent system prompt template.
pub fn agent_prompt_fingerprint() -> String {
    let rendered = system_prompt("{objective}", &["{action_type}".to_string()]);
    hex::encode(Sha256::digest(rendered.as_bytes()))
}

impl AiRegister {
    pub fn build(text: &str, matrix: &Matrix, entries: &[LedgerEntry], run_commit: &str) -> Result<Self, AssuranceError> {
        const FILE: &str = "ai_register.json";
        let f: AiRegisterFile = serde_json::from_str(text).map_err(|e| AssuranceError::invalid(FILE, e.to_string()))?;
        if f.version != 1 {
            return Err(AssuranceError::invalid(FILE, format!("unsupported version {}", f.version)));
        }
        let ids = matrix.ids();
        let mut seen = BTreeSet::new();
        let mut systems = Vec::new();
        for s in f.systems {
            if !seen.insert(s.id.clone()) {
                return Err(AssuranceError::invalid(FILE, format!("duplicate system {}", s.id)));
            }
            if !matches!(s.internal_risk_class.as_str(), "high" | "medium" | "low") {
                return Err(AssuranceError::invalid(FILE, format!("{}: internal_risk_class must be high|medium|low", s.id)));
            }
            if s.human_oversight.is_empty() {
                return Err(AssuranceError::invalid(FILE, format!("{}: human_oversight must list at least one control", s.id)));
            }
            if let Some(c) = s.controls.iter().find(|c| !ids.contains(*c)) {
                return Err(AssuranceError::invalid(FILE, format!("{}: {c} is not a control in the matrix", s.id)));
            }
            let mut summary = EvalSummary::default();
            let mut rows = Vec::new();
            for e in entries {
                let r = &e.record;
                if !run_commit.is_empty() && r.git_commit != run_commit {
                    continue;
                }
                if !s.eval_evidence.iter().any(|sel| sel.suite == r.suite && r.test_id.starts_with(sel.test_id_prefix.as_str())) {
                    continue;
                }
                match r.status {
                    EvidenceStatus::Pass => summary.pass += 1,
                    EvidenceStatus::Fail => summary.fail += 1,
                    EvidenceStatus::Skipped => summary.skipped += 1,
                }
                rows.push(EvalRecordRow {
                    suite: r.suite.clone(),
                    test_id: r.test_id.clone(),
                    status: r.status,
                    target: r.target,
                    git_commit: r.git_commit.clone(),
                    entry_hash: e.entry_hash.clone(),
                });
            }
            systems.push(AiSystem { decl: s, eval_summary: summary, eval_records: rows });
        }
        let tools = builtin_tools()
            .into_iter()
            .map(|t| ToolRow { capability: json_str(&t.capability), name: t.name, description: t.description })
            .collect();
        let prompts = vec![PromptRow {
            id: "agent-system-prompt".into(),
            source: "crates/agents/src/injection.rs (system_prompt)".into(),
            template_sha256: agent_prompt_fingerprint(),
        }];
        let golden_tasks = golden_tasks().into_iter().map(|g| GoldenTaskRow { id: g.id, description: g.description }).collect();
        Ok(Self { note: f.note, systems, tools, prompts, golden_tasks })
    }
}
