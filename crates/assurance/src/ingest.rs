//! Read CI evidence JSON Lines (`*.jsonl`, recursively) into typed records. Nothing is dropped
//! silently: unparseable lines are counted with their file and line, and the evidence harness's
//! deliberate self-test samples (suite `selftest`) are counted as excluded.

use std::path::{Path, PathBuf};

use axiom_contracts::EvidenceRecord;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::AssuranceError;

/// Suite whose records are deliberate samples of the evidence harness itself, not checks.
pub const SELFTEST_SUITE: &str = "selftest";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceFile {
    /// Path relative to the evidence directory it was found in.
    pub path: String,
    pub sha256: String,
    pub records: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvalidLine {
    pub file: String,
    pub line: u64,
    pub error: String,
}

#[derive(Debug, Clone, Default)]
pub struct Ingested {
    pub records: Vec<EvidenceRecord>,
    pub sources: Vec<SourceFile>,
    pub invalid: Vec<InvalidLine>,
    pub excluded_selftest: u64,
}

/// Parse one JSONL text (named `name` for error messages) into `out`.
pub fn ingest_text(name: &str, text: &str, out: &mut Ingested) {
    let mut n = 0u64;
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        match serde_json::from_str::<EvidenceRecord>(line) {
            Ok(r) if r.suite == SELFTEST_SUITE => out.excluded_selftest += 1,
            Ok(r) => {
                n += 1;
                out.records.push(r);
            }
            Err(e) => out.invalid.push(InvalidLine { file: name.to_string(), line: i as u64 + 1, error: e.to_string() }),
        }
    }
    out.sources.push(SourceFile { path: name.to_string(), sha256: hex::encode(Sha256::digest(text.as_bytes())), records: n });
}

fn walk(dir: &Path, acc: &mut Vec<PathBuf>) -> Result<(), AssuranceError> {
    let rd = std::fs::read_dir(dir).map_err(|e| AssuranceError::Io { path: dir.display().to_string(), message: e.to_string() })?;
    let mut entries: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            walk(&p, acc)?;
        } else if p.extension().is_some_and(|x| x == "jsonl") {
            acc.push(p);
        }
    }
    Ok(())
}

/// Ingest every `*.jsonl` under each directory, in sorted path order (deterministic ledgers).
pub fn ingest_dirs(dirs: &[PathBuf]) -> Result<Ingested, AssuranceError> {
    let mut out = Ingested::default();
    for d in dirs {
        let mut files = Vec::new();
        walk(d, &mut files)?;
        for f in files {
            let text =
                std::fs::read_to_string(&f).map_err(|e| AssuranceError::Io { path: f.display().to_string(), message: e.to_string() })?;
            let rel = f.strip_prefix(d).unwrap_or(&f);
            let label = format!("{}/{}", d.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default(), rel.display());
            ingest_text(&label, &text, &mut out);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_lines_and_selftest_are_accounted() {
        let good = r#"{"test_id":"T-1","suite":"s","controls":[],"environment":"ci","provider":"local","target":"local","component_version":"0.1.0","git_commit":"abc","timestamp":"2026-12-31T00:00:00.000Z","expected":"e","actual":"a","status":"pass","artifact":null,"limitations":null}"#;
        let selftest = good.replace("\"suite\":\"s\"", "\"suite\":\"selftest\"");
        let text = format!("{good}\n\n{{not json}}\n{selftest}\n{}\n", good.replace("\"pass\"", "\"met\""));
        let mut out = Ingested::default();
        ingest_text("x.jsonl", &text, &mut out);
        assert_eq!(out.records.len(), 1);
        assert_eq!(out.excluded_selftest, 1);
        // an unknown status ("met") is rejected, not coerced
        assert_eq!(out.invalid.len(), 2);
        assert_eq!(out.invalid[0].line, 3);
        assert_eq!(out.sources[0].records, 1);
    }
}
