//! Append-only rule versions.

use axiom_authorization::Classification;
use axiom_reconcile::rule::ReconcileRule;
use axiom_tenancy::TenantTx;
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use sqlx::Row;

use crate::{StoreError, class_of, class_str, json_err};

/// A stored rule version.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RuleRow {
    pub rule_id: String,
    pub version: i32,
    pub definition: ReconcileRule,
    pub definition_sha256: String,
    pub classification: Classification,
    pub markings: Vec<String>,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
}

const COLS: &str = "rule_id, version, definition, definition_sha256, classification, markings, created_by, created_at";

fn row(r: &sqlx::postgres::PgRow) -> Result<RuleRow, StoreError> {
    let def: Value = r.try_get("definition")?;
    let class: String = r.try_get("classification")?;
    Ok(RuleRow {
        rule_id: r.try_get("rule_id")?,
        version: r.try_get("version")?,
        definition: serde_json::from_value(def).map_err(json_err)?,
        definition_sha256: r.try_get("definition_sha256")?,
        classification: class_of(&class),
        markings: r.try_get("markings")?,
        created_by: r.try_get("created_by")?,
        created_at: r.try_get("created_at")?,
    })
}

fn insert_sql(version_expr: &str) -> String {
    format!(
        "INSERT INTO axiom.reconcile_rules (rule_id, version, definition, definition_sha256, object_type, classification, markings, created_by)
         VALUES ($1, {version_expr}, $2, $3, $4, $5, $6, $7)
         RETURNING {COLS}"
    )
}

async fn insert(tx: &mut TenantTx, rule: &ReconcileRule, author: &str, version_expr: &str) -> Result<RuleRow, StoreError> {
    let def = serde_json::to_value(rule).map_err(json_err)?;
    let sha = axiom_reconcile::sha256_hex(def.to_string().as_bytes());
    let markings: Vec<String> = rule.markings().into_iter().collect();
    let r = sqlx::query(sqlx::AssertSqlSafe(insert_sql(version_expr)))
        .bind(&rule.id)
        .bind(&def)
        .bind(&sha)
        .bind(&rule.object_type)
        .bind(class_str(rule.classification()))
        .bind(&markings)
        .bind(author)
        .fetch_one(tx.conn())
        .await?;
    row(&r)
}

/// Store a validated rule as version 1 of a NEW id (the bound human is the author). The API
/// assigns the id ([`new_rule_id`]); an id that is already taken is a `Conflict` (the database
/// refuses a first version for an existing id).
pub async fn create(tx: &mut TenantTx, rule: &ReconcileRule, author: &str) -> Result<RuleRow, StoreError> {
    insert(tx, rule, author, "1").await
}

/// Store a validated rule as the next version of its existing id. The database refuses it
/// (`Forbidden`) unless the bound principal authored the latest version or holds that author's
/// edit grant on it; a concurrent version with the same number is a `Conflict`.
pub async fn create_version(tx: &mut TenantTx, rule: &ReconcileRule, author: &str) -> Result<RuleRow, StoreError> {
    insert(tx, rule, author, "COALESCE((SELECT max(version) FROM axiom.reconcile_rules WHERE rule_id = $1), 0) + 1").await
}

/// A server-generated id for a new rule: the author's id prefix (readable) plus 64 random bits,
/// so a caller can neither choose nor probe an id someone else holds.
pub fn new_rule_id(requested: &str) -> String {
    let prefix: String = requested.chars().take(47).collect();
    let rand = uuid::Uuid::new_v4().simple().to_string();
    format!("{prefix}_{}", &rand[..16])
}

/// Grant `editor` the right to add the next version of `rule_id` on top of `version` (the bound
/// human must be that version's author and it must be the latest; enforced by the database).
pub async fn grant_editor(tx: &mut TenantTx, rule_id: &str, version: i32, editor: &str, granted_by: &str) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO axiom.reconcile_rule_editors (rule_id, rule_version, principal_id, granted_by) VALUES ($1, $2, $3, $4)
         ON CONFLICT DO NOTHING",
    )
    .bind(rule_id)
    .bind(version)
    .bind(editor)
    .bind(granted_by)
    .execute(tx.conn())
    .await?;
    Ok(())
}

/// Whether `principal` holds an edit grant on `version` of `rule_id`.
pub async fn is_editor(tx: &mut TenantTx, rule_id: &str, version: i32, principal: &str) -> Result<bool, StoreError> {
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM axiom.reconcile_rule_editors WHERE rule_id = $1 AND rule_version = $2 AND principal_id = $3",
    )
    .bind(rule_id)
    .bind(version)
    .bind(principal)
    .fetch_one(tx.conn())
    .await?;
    Ok(n > 0)
}

/// The latest version of a rule.
pub async fn latest(tx: &mut TenantTx, rule_id: &str) -> Result<Option<RuleRow>, StoreError> {
    let sql = format!("SELECT {COLS} FROM axiom.reconcile_rules WHERE rule_id = $1 ORDER BY version DESC LIMIT 1");
    let r = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(rule_id).fetch_optional(tx.conn()).await?;
    r.as_ref().map(row).transpose()
}

/// One version of a rule.
pub async fn version(tx: &mut TenantTx, rule_id: &str, version: i32) -> Result<Option<RuleRow>, StoreError> {
    let sql = format!("SELECT {COLS} FROM axiom.reconcile_rules WHERE rule_id = $1 AND version = $2");
    let r = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(rule_id).bind(version).fetch_optional(tx.conn()).await?;
    r.as_ref().map(row).transpose()
}

/// The latest version of every rule (callers filter by visibility).
pub async fn list(tx: &mut TenantTx) -> Result<Vec<RuleRow>, StoreError> {
    let sql = format!("SELECT DISTINCT ON (rule_id) {COLS} FROM axiom.reconcile_rules ORDER BY rule_id, version DESC LIMIT 1000");
    let rows = sqlx::query(sqlx::AssertSqlSafe(sql)).fetch_all(tx.conn()).await?;
    rows.iter().map(row).collect()
}
