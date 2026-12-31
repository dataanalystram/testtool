//! Workflow definitions: one row per workflow (immutable owner) and append-only-ish versions
//! (`draft` -> `submitted` -> `published` -> `superseded` / `retired`). The database guard
//! (`axiom.automation_version_guard`) enforces, independently of this code: versions are created
//! by the bound human, content is frozen after submit, and publication is done only by an
//! MFA-authenticated human who is NOT the author and holds `automation.certify`.

use axiom_agents::definition::HumanSnapshot;
use axiom_automation::definition::WorkflowDefinition;
use axiom_tenancy::TenantTx;
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::Row;

use crate::{StoreError, class_str, sha256_hex};

/// A stored version.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct StoredVersion {
    pub workflow_id: String,
    pub version: i32,
    pub definition: WorkflowDefinition,
    pub definition_sha256: String,
    pub owner_id: String,
    #[serde(skip)]
    pub owner: HumanSnapshot,
    pub executor_agent: String,
    pub agent_version: Option<i32>,
    pub classification: String,
    pub markings: Vec<String>,
    pub status: String,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub submitted_at: Option<DateTime<Utc>>,
    pub certified_by: Option<String>,
    pub certified_at: Option<DateTime<Utc>>,
}

const COLS: &str =
    "v.workflow_id, v.version, v.definition, v.definition_sha256, w.owner_id, v.owner_snapshot, v.executor_agent, v.agent_version,
    v.classification, v.markings, v.status, v.created_by, v.created_at, v.submitted_at, v.certified_by, v.certified_at";
const FROM: &str = "FROM axiom.automation_workflow_versions v JOIN axiom.automation_workflows w ON w.tenant_id = v.tenant_id AND w.workflow_id = v.workflow_id";

fn row(r: &sqlx::postgres::PgRow) -> Result<StoredVersion, StoreError> {
    Ok(StoredVersion {
        workflow_id: r.try_get("workflow_id")?,
        version: r.try_get("version")?,
        definition: serde_json::from_value(r.try_get("definition")?)?,
        definition_sha256: r.try_get("definition_sha256")?,
        owner_id: r.try_get("owner_id")?,
        owner: serde_json::from_value(r.try_get("owner_snapshot")?)?,
        executor_agent: r.try_get("executor_agent")?,
        agent_version: r.try_get("agent_version")?,
        classification: r.try_get("classification")?,
        markings: r.try_get("markings")?,
        status: r.try_get("status")?,
        created_by: r.try_get("created_by")?,
        created_at: r.try_get("created_at")?,
        submitted_at: r.try_get("submitted_at")?,
        certified_by: r.try_get("certified_by")?,
        certified_at: r.try_get("certified_at")?,
    })
}

/// The owner of a workflow (`None` = no such workflow).
pub async fn owner(tx: &mut TenantTx, workflow_id: &str) -> Result<Option<String>, StoreError> {
    Ok(sqlx::query_scalar("SELECT owner_id FROM axiom.automation_workflows WHERE workflow_id = $1")
        .bind(workflow_id)
        .fetch_optional(tx.conn())
        .await?)
}

/// Store a new draft version of `def`, authored by `author` (who becomes the owner of a new
/// workflow; for an existing workflow the author must be its owner). Returns the version.
pub async fn create_version(tx: &mut TenantTx, def: &WorkflowDefinition, author: &HumanSnapshot) -> Result<StoredVersion, StoreError> {
    match owner(tx, &def.id).await? {
        None => {
            sqlx::query("INSERT INTO axiom.automation_workflows (workflow_id, owner_id) VALUES ($1, $2)")
                .bind(&def.id)
                .bind(&author.id)
                .execute(tx.conn())
                .await?;
        }
        Some(o) if o == author.id => {}
        Some(_) => return Err(StoreError::Forbidden("only the workflow owner authors new versions".into())),
    }
    let version: i32 =
        sqlx::query_scalar("SELECT coalesce(max(version), 0) + 1 FROM axiom.automation_workflow_versions WHERE workflow_id = $1")
            .bind(&def.id)
            .fetch_one(tx.conn())
            .await?;
    let body = serde_json::to_value(def)?;
    sqlx::query(
        "INSERT INTO axiom.automation_workflow_versions (workflow_id, version, definition, definition_sha256, owner_snapshot, executor_agent,
             classification, markings, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(&def.id)
    .bind(version)
    .bind(&body)
    .bind(sha256_hex(&body.to_string()))
    .bind(serde_json::to_value(author)?)
    .bind(&def.executor_agent)
    .bind(class_str(def.max_classification))
    .bind(def.markings_ceiling.iter().cloned().collect::<Vec<String>>())
    .bind(&author.id)
    .execute(tx.conn())
    .await?;
    // The owner's first attestation is the creating token (later refreshes: [`attest`], MFA).
    sqlx::query(
        "INSERT INTO axiom.automation_owner_attestations (workflow_id, owner_id, snapshot) VALUES ($1, $2, $3)
         ON CONFLICT (tenant_id, workflow_id) DO NOTHING",
    )
    .bind(&def.id)
    .bind(&author.id)
    .bind(serde_json::to_value(author)?)
    .execute(tx.conn())
    .await?;
    get(tx, &def.id, version).await?.ok_or(StoreError::NotFound)
}

/// The owner re-attests their authority from a fresh token (`tx` bound to the owner; the
/// database guard requires the bound human to be the owner and, for a refresh, MFA). Returns
/// the new attestation time.
pub async fn attest(tx: &mut TenantTx, workflow_id: &str, owner: &HumanSnapshot) -> Result<DateTime<Utc>, StoreError> {
    match self::owner(tx, workflow_id).await? {
        None => return Err(StoreError::NotFound),
        Some(o) if o != owner.id => return Err(StoreError::Forbidden("only the workflow owner attests".into())),
        Some(_) => {}
    }
    let at: DateTime<Utc> = sqlx::query_scalar(
        "INSERT INTO axiom.automation_owner_attestations (workflow_id, owner_id, snapshot) VALUES ($1, $2, $3)
         ON CONFLICT (tenant_id, workflow_id) DO UPDATE SET owner_id = EXCLUDED.owner_id, snapshot = EXCLUDED.snapshot,
             attested_at = clock_timestamp()
         RETURNING attested_at",
    )
    .bind(workflow_id)
    .bind(&owner.id)
    .bind(serde_json::to_value(owner)?)
    .fetch_one(tx.conn())
    .await?;
    Ok(at)
}

/// Replace a draft's content (author only; the guard refuses anything else).
pub async fn update_draft(
    tx: &mut TenantTx,
    workflow_id: &str,
    version: i32,
    def: &WorkflowDefinition,
    author: &HumanSnapshot,
) -> Result<(), StoreError> {
    if def.id != workflow_id {
        return Err(StoreError::Invalid("the definition id cannot change".into()));
    }
    let body = serde_json::to_value(def)?;
    let n = sqlx::query(
        "UPDATE axiom.automation_workflow_versions SET definition = $3, definition_sha256 = $4, owner_snapshot = $5, executor_agent = $6,
                classification = $7, markings = $8
         WHERE workflow_id = $1 AND version = $2 AND status = 'draft'",
    )
    .bind(workflow_id)
    .bind(version)
    .bind(&body)
    .bind(sha256_hex(&body.to_string()))
    .bind(serde_json::to_value(author)?)
    .bind(&def.executor_agent)
    .bind(class_str(def.max_classification))
    .bind(def.markings_ceiling.iter().cloned().collect::<Vec<String>>())
    .execute(tx.conn())
    .await?
    .rows_affected();
    if n == 1 { Ok(()) } else { Err(StoreError::Conflict("the version is not an editable draft".into())) }
}

/// Author submits a draft for certification.
pub async fn submit(tx: &mut TenantTx, workflow_id: &str, version: i32) -> Result<(), StoreError> {
    let n = sqlx::query(
        "UPDATE axiom.automation_workflow_versions SET status = 'submitted', submitted_at = now()
         WHERE workflow_id = $1 AND version = $2 AND status = 'draft'",
    )
    .bind(workflow_id)
    .bind(version)
    .execute(tx.conn())
    .await?
    .rows_affected();
    if n == 1 { Ok(()) } else { Err(StoreError::Conflict("only a draft can be submitted".into())) }
}

/// A reviewer returns a submitted version to its author.
pub async fn return_to_draft(tx: &mut TenantTx, workflow_id: &str, version: i32) -> Result<(), StoreError> {
    let n = sqlx::query(
        "UPDATE axiom.automation_workflow_versions SET status = 'draft', submitted_at = NULL
         WHERE workflow_id = $1 AND version = $2 AND status = 'submitted'",
    )
    .bind(workflow_id)
    .bind(version)
    .execute(tx.conn())
    .await?
    .rows_affected();
    if n == 1 { Ok(()) } else { Err(StoreError::Conflict("only a submitted version can be returned".into())) }
}

/// Certify and publish a submitted version (the previously published one is superseded), pinning
/// the executor agent's current registry version. `tx` must be bound to the certifier with the
/// `automation.certify` capability.
pub async fn publish(tx: &mut TenantTx, workflow_id: &str, version: i32, certifier: &str, agent_version: i32) -> Result<(), StoreError> {
    let v = get(tx, workflow_id, version).await?.ok_or(StoreError::NotFound)?;
    if v.status != "submitted" {
        return Err(StoreError::Conflict("only a submitted version can be published".into()));
    }
    if v.created_by == certifier {
        return Err(StoreError::Forbidden("separation of duties: the author cannot certify their own workflow".into()));
    }
    sqlx::query("UPDATE axiom.automation_workflow_versions SET status = 'superseded' WHERE workflow_id = $1 AND status = 'published'")
        .bind(workflow_id)
        .execute(tx.conn())
        .await?;
    let n = sqlx::query(
        "UPDATE axiom.automation_workflow_versions SET status = 'published', certified_by = $3, certified_at = now(), agent_version = $4
         WHERE workflow_id = $1 AND version = $2 AND status = 'submitted'",
    )
    .bind(workflow_id)
    .bind(version)
    .bind(certifier)
    .bind(agent_version)
    .execute(tx.conn())
    .await?
    .rows_affected();
    if n == 1 { Ok(()) } else { Err(StoreError::Conflict("the version changed".into())) }
}

/// Retire the published version (no new runs start; running ones continue).
pub async fn retire(tx: &mut TenantTx, workflow_id: &str) -> Result<(), StoreError> {
    let n = sqlx::query("UPDATE axiom.automation_workflow_versions SET status = 'retired' WHERE workflow_id = $1 AND status = 'published'")
        .bind(workflow_id)
        .execute(tx.conn())
        .await?
        .rows_affected();
    if n == 1 { Ok(()) } else { Err(StoreError::Conflict("no published version".into())) }
}

pub async fn get(tx: &mut TenantTx, workflow_id: &str, version: i32) -> Result<Option<StoredVersion>, StoreError> {
    let sql = format!("SELECT {COLS} {FROM} WHERE v.workflow_id = $1 AND v.version = $2");
    let r = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(workflow_id).bind(version).fetch_optional(tx.conn()).await?;
    r.as_ref().map(row).transpose()
}

pub async fn latest(tx: &mut TenantTx, workflow_id: &str) -> Result<Option<StoredVersion>, StoreError> {
    let sql = format!("SELECT {COLS} {FROM} WHERE v.workflow_id = $1 ORDER BY v.version DESC LIMIT 1");
    let r = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(workflow_id).fetch_optional(tx.conn()).await?;
    r.as_ref().map(row).transpose()
}

pub async fn published(tx: &mut TenantTx, workflow_id: &str) -> Result<Option<StoredVersion>, StoreError> {
    let sql = format!("SELECT {COLS} {FROM} WHERE v.workflow_id = $1 AND v.status = 'published'");
    let r = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(workflow_id).fetch_optional(tx.conn()).await?;
    r.as_ref().map(row).transpose()
}

pub async fn versions(tx: &mut TenantTx, workflow_id: &str) -> Result<Vec<StoredVersion>, StoreError> {
    let sql = format!("SELECT {COLS} {FROM} WHERE v.workflow_id = $1 ORDER BY v.version");
    let rows = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(workflow_id).fetch_all(tx.conn()).await?;
    rows.iter().map(row).collect()
}

/// Latest version of every workflow (callers filter by visibility).
pub async fn list(tx: &mut TenantTx) -> Result<Vec<StoredVersion>, StoreError> {
    let sql = format!("SELECT DISTINCT ON (v.workflow_id) {COLS} {FROM} ORDER BY v.workflow_id, v.version DESC");
    let rows = sqlx::query(sqlx::AssertSqlSafe(sql)).fetch_all(tx.conn()).await?;
    rows.iter().map(row).collect()
}

/// Every published version (trigger matching).
pub async fn all_published(tx: &mut TenantTx) -> Result<Vec<StoredVersion>, StoreError> {
    let sql = format!("SELECT {COLS} {FROM} WHERE v.status = 'published' ORDER BY v.workflow_id");
    let rows = sqlx::query(sqlx::AssertSqlSafe(sql)).fetch_all(tx.conn()).await?;
    rows.iter().map(row).collect()
}
