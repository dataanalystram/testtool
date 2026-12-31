//! Runs and their FACT findings (append-only).

use axiom_authorization::Classification;
use axiom_reconcile::engine::{Counts, Outcome};
use axiom_tenancy::TenantTx;
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use sqlx::Row;
use uuid::Uuid;

use crate::rules::RuleRow;
use crate::{StoreError, class_of, class_str, json_err};

/// A stored run (`counts` are what its STARTER saw; never shown to another reader unless the
/// reader covers the run's inputs).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RunRow {
    pub id: Uuid,
    pub rule_id: String,
    pub rule_version: i32,
    pub started_by: String,
    pub classification: Classification,
    pub markings: Vec<String>,
    pub counts: Value,
    #[serde(skip)]
    pub input_entities: Vec<Uuid>,
    pub started_at: DateTime<Utc>,
}

/// A stored finding.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FindingRow {
    pub id: Uuid,
    pub run_id: Uuid,
    pub finding_key: String,
    pub kind: String,
    pub match_key: String,
    pub label: String,
    pub diffs: Value,
    pub evidence: Value,
    pub entity_ids: Vec<Uuid>,
    pub classification: Classification,
    pub markings: Vec<String>,
    pub created_at: DateTime<Utc>,
}

const RUN_COLS: &str = "id, rule_id, rule_version, started_by, classification, markings, counts, input_entities, started_at";
const FINDING_COLS: &str = "id, run_id, finding_key, kind, match_key, label, diffs, evidence, entity_ids, classification, markings, created_at";

fn run_row(r: &sqlx::postgres::PgRow) -> Result<RunRow, StoreError> {
    let class: String = r.try_get("classification")?;
    Ok(RunRow {
        id: r.try_get("id")?,
        rule_id: r.try_get("rule_id")?,
        rule_version: r.try_get("rule_version")?,
        started_by: r.try_get("started_by")?,
        classification: class_of(&class),
        markings: r.try_get("markings")?,
        counts: r.try_get("counts")?,
        input_entities: r.try_get("input_entities")?,
        started_at: r.try_get("started_at")?,
    })
}

fn finding_row(r: &sqlx::postgres::PgRow) -> Result<FindingRow, StoreError> {
    let class: String = r.try_get("classification")?;
    Ok(FindingRow {
        id: r.try_get("id")?,
        run_id: r.try_get("run_id")?,
        finding_key: r.try_get("finding_key")?,
        kind: r.try_get("kind")?,
        match_key: r.try_get("match_key")?,
        label: r.try_get("label")?,
        diffs: r.try_get("diffs")?,
        evidence: r.try_get("evidence")?,
        entity_ids: r.try_get("entity_ids")?,
        classification: class_of(&class),
        markings: r.try_get("markings")?,
        created_at: r.try_get("created_at")?,
    })
}

/// Store a run (the bound principal is its starter) with its findings and inputs.
pub async fn create(tx: &mut TenantTx, rule: &RuleRow, starter: &str, outcome: &Outcome, inputs: &[Uuid]) -> Result<RunRow, StoreError> {
    let counts = serde_json::to_value(outcome.counts).map_err(json_err)?;
    let sql = format!(
        "INSERT INTO axiom.reconcile_runs (rule_id, rule_version, started_by, classification, markings, counts, input_entities)
         VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING {RUN_COLS}"
    );
    let r = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(&rule.rule_id)
        .bind(rule.version)
        .bind(starter)
        .bind(class_str(rule.classification))
        .bind(&rule.markings)
        .bind(&counts)
        .bind(inputs.to_vec())
        .fetch_one(tx.conn())
        .await?;
    let run = run_row(&r)?;
    for f in &outcome.findings {
        sqlx::query(
            "INSERT INTO axiom.reconcile_findings (run_id, finding_key, kind, match_key, label, diffs, evidence, entity_ids, classification, markings)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        )
        .bind(run.id)
        .bind(&f.finding_key)
        .bind(f.kind.as_str())
        .bind(&f.match_key)
        .bind(f.label)
        .bind(serde_json::to_value(&f.diffs).map_err(json_err)?)
        .bind(serde_json::to_value(&f.evidence).map_err(json_err)?)
        .bind(f.entities().into_iter().collect::<Vec<Uuid>>())
        .bind(class_str(f.classification))
        .bind(f.markings.iter().cloned().collect::<Vec<String>>())
        .execute(tx.conn())
        .await?;
    }
    Ok(run)
}

pub async fn get(tx: &mut TenantTx, id: Uuid) -> Result<Option<RunRow>, StoreError> {
    let sql = format!("SELECT {RUN_COLS} FROM axiom.reconcile_runs WHERE id = $1");
    let r = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(id).fetch_optional(tx.conn()).await?;
    r.as_ref().map(run_row).transpose()
}

/// Runs of a rule, newest first (callers filter by visibility).
pub async fn for_rule(tx: &mut TenantTx, rule_id: &str, limit: i64) -> Result<Vec<RunRow>, StoreError> {
    let sql = format!("SELECT {RUN_COLS} FROM axiom.reconcile_runs WHERE rule_id = $1 ORDER BY started_at DESC, id DESC LIMIT $2");
    let rows = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(rule_id).bind(limit.clamp(1, 200)).fetch_all(tx.conn()).await?;
    rows.iter().map(run_row).collect()
}

pub async fn findings(tx: &mut TenantTx, run: Uuid) -> Result<Vec<FindingRow>, StoreError> {
    let sql = format!("SELECT {FINDING_COLS} FROM axiom.reconcile_findings WHERE run_id = $1 ORDER BY match_key, kind, finding_key");
    let rows = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(run).fetch_all(tx.conn()).await?;
    rows.iter().map(finding_row).collect()
}

pub async fn finding(tx: &mut TenantTx, id: Uuid) -> Result<Option<FindingRow>, StoreError> {
    let sql = format!("SELECT {FINDING_COLS} FROM axiom.reconcile_findings WHERE id = $1");
    let r = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(id).fetch_optional(tx.conn()).await?;
    r.as_ref().map(finding_row).transpose()
}

/// Counts recomputed from findings (used for a reader that covers the run; equal to the
/// starter's counts except `matched`, `left_records` and `right_records`, copied from the run).
pub fn counts_of(run: &RunRow) -> Counts {
    serde_json::from_value::<CountsDe>(run.counts.clone()).map(Counts::from).unwrap_or_default()
}

#[derive(Debug, serde::Deserialize, Default)]
#[serde(default)]
struct CountsDe {
    left_records: u64,
    right_records: u64,
    matched: u64,
    field_mismatch: u64,
    missing_in_left: u64,
    missing_in_right: u64,
    duplicate_key: u64,
    missing_key: u64,
}

impl From<CountsDe> for Counts {
    fn from(c: CountsDe) -> Self {
        Counts {
            left_records: c.left_records,
            right_records: c.right_records,
            matched: c.matched,
            field_mismatch: c.field_mismatch,
            missing_in_left: c.missing_in_left,
            missing_in_right: c.missing_in_right,
            duplicate_key: c.duplicate_key,
            missing_key: c.missing_key,
        }
    }
}
