//! `axiom-assurance`: CI evidence -> evidence ledger -> readiness report.
//!
//! ```text
//! axiom-assurance report --matrix compliance/control_matrix.csv \
//!     --overlay compliance/assurance/control_overlay.csv --map compliance/assurance/evidence_map.csv \
//!     --ai-register compliance/assurance/ai_register.json \
//!     --evidence <dir> [--evidence <dir> ...] --commit <sha> --run-id <id> --out <dir>
//! axiom-assurance verify --ledger <dir>/evidence-ledger.jsonl [--report <dir>/readiness.json]
//! ```
//!
//! The optional ledger key comes from `AXIOM_ASSURANCE_LEDGER_KEY` (>= 32 bytes); without it the
//! ledger is an unsigned hash chain and the report says so.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::ExitCode;

use axiom_assurance::ingest::ingest_dirs;
use axiom_assurance::ledger::Ledger;
use axiom_assurance::report::{Inputs, Report};
use axiom_assurance::{AssuranceError, SigningKey};
use chrono::{SecondsFormat, Utc};

const USAGE: &str = "usage: axiom-assurance report --matrix P --overlay P --map P --ai-register P --evidence DIR... --commit SHA --run-id ID --out DIR\n       axiom-assurance verify --ledger P [--report P]";

fn args() -> Result<(String, BTreeMap<String, Vec<String>>), String> {
    let mut it = std::env::args().skip(1);
    let cmd = it.next().ok_or_else(|| USAGE.to_string())?;
    let mut opts: BTreeMap<String, Vec<String>> = BTreeMap::new();
    while let Some(k) = it.next() {
        let Some(name) = k.strip_prefix("--") else { return Err(format!("unexpected argument {k}\n{USAGE}")) };
        let v = it.next().ok_or_else(|| format!("--{name} needs a value"))?;
        opts.entry(name.to_string()).or_default().push(v);
    }
    Ok((cmd, opts))
}

fn one(opts: &BTreeMap<String, Vec<String>>, k: &str) -> Result<String, String> {
    match opts.get(k).map(Vec::as_slice) {
        Some([v]) => Ok(v.clone()),
        Some(_) => Err(format!("--{k} given more than once")),
        None => Err(format!("--{k} is required\n{USAGE}")),
    }
}

fn read(path: &str) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))
}

fn write(path: &PathBuf, text: &str) -> Result<(), String> {
    std::fs::write(path, text).map_err(|e| format!("write {}: {e}", path.display()))
}

fn err(e: AssuranceError) -> String {
    e.to_string()
}

fn key() -> Result<Option<SigningKey>, String> {
    SigningKey::from_env().map_err(|e| format!("AXIOM_ASSURANCE_LEDGER_KEY: {e}"))
}

fn report(opts: &BTreeMap<String, Vec<String>>) -> Result<(), String> {
    let matrix = read(&one(opts, "matrix")?)?;
    let overlay = read(&one(opts, "overlay")?)?;
    let map = read(&one(opts, "map")?)?;
    let ai = read(&one(opts, "ai-register")?)?;
    let dirs: Vec<PathBuf> = opts.get("evidence").cloned().unwrap_or_default().into_iter().map(PathBuf::from).collect();
    if dirs.is_empty() {
        return Err(format!("--evidence is required\n{USAGE}"));
    }
    let out = PathBuf::from(one(opts, "out")?);
    std::fs::create_dir_all(&out).map_err(|e| format!("create {}: {e}", out.display()))?;
    let commit = one(opts, "commit")?;
    if commit.trim().is_empty() {
        // an empty commit would disable the "evidence from this commit only" filter
        return Err("--commit must name the commit under test (empty is refused)".into());
    }
    let key = key()?;
    let ingested = ingest_dirs(&dirs).map_err(err)?;
    let (ledger, report) = Report::generate(Inputs {
        matrix: &matrix,
        overlay: &overlay,
        evidence_map: &map,
        ai_register: &ai,
        ingested,
        run_id: one(opts, "run-id")?,
        git_commit: commit,
        now: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
        ledger_file: "evidence-ledger.jsonl".into(),
        key: key.as_ref(),
    })
    .map_err(err)?;
    write(&out.join("evidence-ledger.jsonl"), &ledger.to_jsonl().map_err(|e| e.to_string())?)?;
    write(&out.join("readiness.json"), &serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?)?;
    write(&out.join("READINESS.md"), &report.to_markdown())?;
    println!("{}", report.title);
    println!("ledger head {} ({} entries, seal {})", report.ledger.head, report.ledger.entries, report.ledger.seal);
    for (s, n) in &report.status_summary {
        println!("{s}: {n}");
    }
    Ok(())
}

fn verify(opts: &BTreeMap<String, Vec<String>>) -> Result<(), String> {
    let ledger_text = read(&one(opts, "ledger")?)?;
    let key = key()?;
    if let Some(r) = opts.get("report") {
        let report_text = read(r.first().map(String::as_str).unwrap_or_default())?;
        let (report, check) = Report::load_verified(&report_text, &ledger_text, key.as_ref()).map_err(err)?;
        println!("report + ledger verified ({check:?}); head {}", report.ledger.head);
    } else {
        let ledger = Ledger::from_jsonl(&ledger_text).map_err(|e| e.to_string())?;
        let check = ledger.verify(key.as_ref()).map_err(|e| e.to_string())?;
        println!("ledger verified ({check:?}); {} entries; head {}", ledger.seal.count, ledger.seal.head);
    }
    Ok(())
}

fn main() -> ExitCode {
    let run = || -> Result<(), String> {
        let (cmd, opts) = args()?;
        match cmd.as_str() {
            "report" => report(&opts),
            "verify" => verify(&opts),
            _ => Err(USAGE.to_string()),
        }
    };
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("axiom-assurance: {e}");
            ExitCode::FAILURE
        }
    }
}
