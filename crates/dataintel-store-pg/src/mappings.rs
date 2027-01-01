//! Mapping versions and the approval workflow. Content of a version is immutable; a change is a
//! new version (a new draft). Status moves draft -> in_review -> approved / rejected, and
//! approved -> blocked when breaking schema drift affects it (re-submission and re-approval by a
//! steward clear the block). The workflow is checked here ([`axiom_dataintel::workflow`]) and
//! again by the database trigger; only the highest APPROVED version of a key materialises, and a
//! source object has at most one mapping key with an approved version.

use axiom_dataintel::mapping::{MappingSpec, SpecIssue};
use axiom_dataintel::workflow::{Actor, MappingAction, MappingStatus, transition};
use axiom_ontology_store_pg::store as ostore;
use axiom_tenancy::TenantTx;
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::Row;
use uuid::Uuid;

use crate::{StoreError, discovery, json_err};

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MappingRow {
    pub id: Uuid,
    pub mapping_key: String,
    pub version: i32,
    pub connector_id: String,
    pub connection: String,
    pub source_object: String,
    pub target_type: String,
    pub spec: MappingSpec,
    pub spec_sha256: String,
    pub classification: String,
    pub markings: Vec<String>,
    pub status: MappingStatus,
    pub snapshot_version: Option<i32>,
    pub author: String,
    pub submitted_at: Option<DateTime<Utc>>,
    pub decided_by: Option<String>,
    pub decided_at: Option<DateTime<Utc>>,
    pub decision_note: Option<String>,
    pub blocked_reason: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

const COLS: &str =
    "id, mapping_key, version, connector_id, connection, source_object, target_type, spec, spec_sha256, classification, markings, status,
    snapshot_version, author, submitted_at, decided_by, decided_at, decision_note, blocked_reason, created_at, updated_at";

fn row(r: &sqlx::postgres::PgRow) -> Result<MappingRow, StoreError> {
    let status: String = r.try_get("status")?;
    Ok(MappingRow {
        id: r.try_get("id")?,
        mapping_key: r.try_get("mapping_key")?,
        version: r.try_get("version")?,
        connector_id: r.try_get("connector_id")?,
        connection: r.try_get("connection")?,
        source_object: r.try_get("source_object")?,
        target_type: r.try_get("target_type")?,
        spec: serde_json::from_value(r.try_get("spec")?).map_err(json_err)?,
        spec_sha256: r.try_get("spec_sha256")?,
        classification: r.try_get("classification")?,
        markings: r.try_get("markings")?,
        status: MappingStatus::parse(&status).ok_or_else(|| StoreError::Corrupt(format!("status {status}")))?,
        snapshot_version: r.try_get("snapshot_version")?,
        author: r.try_get("author")?,
        submitted_at: r.try_get("submitted_at")?,
        decided_by: r.try_get("decided_by")?,
        decided_at: r.try_get("decided_at")?,
        decision_note: r.try_get("decision_note")?,
        blocked_reason: r.try_get("blocked_reason")?,
        created_at: r.try_get("created_at")?,
        updated_at: r.try_get("updated_at")?,
    })
}

/// Validation of a spec against the connection's latest snapshot and the published ontology.
#[derive(Debug, Clone, Serialize)]
pub struct Validation {
    pub issues: Vec<SpecIssue>,
    pub snapshot_version: Option<i32>,
    pub classification: String,
    pub markings: Vec<String>,
}

pub async fn validate(tx: &mut TenantTx, spec: &MappingSpec) -> Result<Validation, StoreError> {
    let shape = spec.check_shape();
    if !shape.is_empty() {
        return Ok(Validation { issues: shape, snapshot_version: None, classification: "internal".into(), markings: vec![] });
    }
    let snap = discovery::latest(tx, &spec.connector, &spec.connection).await?;
    let schema = match &snap {
        Some(s) => discovery::schema(tx, s.id).await?,
        None => None,
    };
    let def = ostore::published(tx.conn()).await?.map(|(_, d)| d);
    let obj = schema.as_ref().and_then(|s| s.object(&spec.source_object));
    let issues = spec.validate(obj, def.as_ref());
    let (classification, markings) = def
        .as_ref()
        .and_then(|d| d.object_type(&spec.target_type))
        .map(|t| (t.classification.clone(), t.markings.clone()))
        .unwrap_or_else(|| ("internal".into(), vec![]));
    Ok(Validation { issues, snapshot_version: snap.map(|s| s.version), classification, markings })
}

fn issues_text(i: &[SpecIssue]) -> String {
    i.iter().map(|x| format!("{} {}", x.path, x.message)).collect::<Vec<_>>().join("; ")
}

/// Create the next version (1 for a new key) of a mapping as a draft authored by `author`.
pub async fn create_version(tx: &mut TenantTx, key: &str, spec: &MappingSpec, author: &str) -> Result<MappingRow, StoreError> {
    if !axiom_dataintel::ident::mapping_key_ok(key) {
        return Err(StoreError::Invalid("mapping key must match ^[a-z][a-z0-9_]{2,63}$".into()));
    }
    let v = validate(tx, spec).await?;
    if !v.issues.is_empty() {
        return Err(StoreError::Invalid(issues_text(&v.issues)));
    }
    let next: i32 = sqlx::query_scalar("SELECT coalesce(max(version), 0) + 1 FROM axiom.di_mappings WHERE mapping_key = $1")
        .bind(key)
        .fetch_one(tx.conn())
        .await?;
    let sql = format!(
        "INSERT INTO axiom.di_mappings (mapping_key, version, connector_id, connection, source_object, target_type, spec, spec_sha256,
             classification, markings, status, snapshot_version, author)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 'draft', $11, $12) RETURNING {COLS}"
    );
    let r = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(key)
        .bind(next)
        .bind(&spec.connector)
        .bind(&spec.connection)
        .bind(&spec.source_object)
        .bind(&spec.target_type)
        .bind(serde_json::to_value(spec).map_err(json_err)?)
        .bind(spec.sha256())
        .bind(&v.classification)
        .bind(&v.markings)
        .bind(v.snapshot_version)
        .bind(author)
        .fetch_one(tx.conn())
        .await?;
    let m = row(&r)?;
    decision_row(tx, m.id, "create", None, "draft", author, None).await?;
    Ok(m)
}

async fn decision_row(
    tx: &mut TenantTx,
    id: Uuid,
    action: &str,
    from: Option<&str>,
    to: &str,
    actor: &str,
    note: Option<&str>,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO axiom.di_mapping_decisions (mapping_id, action, from_status, to_status, actor, note) VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(id)
    .bind(action)
    .bind(from)
    .bind(to)
    .bind(actor)
    .bind(note)
    .execute(tx.conn())
    .await?;
    Ok(())
}

pub async fn get(tx: &mut TenantTx, id: Uuid) -> Result<Option<MappingRow>, StoreError> {
    let sql = format!("SELECT {COLS} FROM axiom.di_mappings WHERE id = $1");
    let r = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(id).fetch_optional(tx.conn()).await?;
    r.as_ref().map(row).transpose()
}

/// The latest version of every mapping key.
pub async fn list_latest(tx: &mut TenantTx) -> Result<Vec<MappingRow>, StoreError> {
    let sql = format!("SELECT DISTINCT ON (mapping_key) {COLS} FROM axiom.di_mappings ORDER BY mapping_key, version DESC");
    let rows = sqlx::query(sqlx::AssertSqlSafe(sql)).fetch_all(tx.conn()).await?;
    rows.iter().map(row).collect()
}

pub async fn versions(tx: &mut TenantTx, key: &str) -> Result<Vec<MappingRow>, StoreError> {
    let sql = format!("SELECT {COLS} FROM axiom.di_mappings WHERE mapping_key = $1 ORDER BY version DESC");
    let rows = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(key).fetch_all(tx.conn()).await?;
    rows.iter().map(row).collect()
}

/// The version that materialises: the highest approved version of the key (None when the key's
/// latest decided version is blocked or nothing is approved).
pub async fn active(tx: &mut TenantTx, key: &str) -> Result<Option<MappingRow>, StoreError> {
    let sql = format!("SELECT {COLS} FROM axiom.di_mappings WHERE mapping_key = $1 AND status = 'approved' ORDER BY version DESC LIMIT 1");
    let r = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(key).fetch_optional(tx.conn()).await?;
    r.as_ref().map(row).transpose()
}

/// The workflow history of a mapping version.
pub async fn history(tx: &mut TenantTx, id: Uuid) -> Result<Vec<serde_json::Value>, StoreError> {
    let rows = sqlx::query(
        "SELECT action, from_status, to_status, actor, note, decided_at FROM axiom.di_mapping_decisions WHERE mapping_id = $1 ORDER BY decided_at, id",
    )
    .bind(id)
    .fetch_all(tx.conn())
    .await?;
    rows.iter()
        .map(|r| -> Result<serde_json::Value, StoreError> {
            Ok(serde_json::json!({"action": r.try_get::<String, _>("action")?, "from": r.try_get::<Option<String>, _>("from_status")?,
                "to": r.try_get::<String, _>("to_status")?, "actor": r.try_get::<String, _>("actor")?,
                "note": r.try_get::<Option<String>, _>("note")?, "at": r.try_get::<DateTime<Utc>, _>("decided_at")?}))
        })
        .collect()
}

/// Apply a workflow action. Approval re-validates the spec against the LATEST snapshot and the
/// published ontology, and refuses when another mapping key already has an approved version for
/// the same source object.
pub async fn decide(
    tx: &mut TenantTx,
    id: Uuid,
    action: MappingAction,
    actor: Actor<'_>,
    note: Option<&str>,
) -> Result<MappingRow, StoreError> {
    let m = get(tx, id).await?.ok_or(StoreError::NotFound)?;
    let to = transition(m.status, action, actor, &m.author).map_err(|e| StoreError::Forbidden(e.to_string()))?;
    if note.is_some_and(|n| n.chars().count() > 2000) {
        return Err(StoreError::Invalid("note longer than 2000 characters".into()));
    }
    if action == MappingAction::Approve {
        let v = validate(tx, &m.spec).await?;
        if !v.issues.is_empty() {
            return Err(StoreError::Conflict(format!("spec no longer valid against the latest schema: {}", issues_text(&v.issues))));
        }
        let other: Option<String> = sqlx::query_scalar(
            "SELECT mapping_key FROM axiom.di_mappings WHERE connector_id = $1 AND connection = $2 AND source_object = $3
               AND status = 'approved' AND mapping_key <> $4 LIMIT 1",
        )
        .bind(&m.connector_id)
        .bind(&m.connection)
        .bind(&m.source_object)
        .bind(&m.mapping_key)
        .fetch_optional(tx.conn())
        .await?;
        if let Some(o) = other {
            return Err(StoreError::Conflict(format!("source object already materialised by mapping {o}")));
        }
    }
    let sql =
        format!("UPDATE axiom.di_mappings SET status = $2, decision_note = coalesce($3, decision_note) WHERE id = $1 RETURNING {COLS}");
    let r = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(id).bind(to.as_str()).bind(note).fetch_one(tx.conn()).await?;
    let updated = row(&r)?;
    decision_row(tx, id, action.as_str(), Some(m.status.as_str()), to.as_str(), actor.id, note).await?;
    Ok(updated)
}
