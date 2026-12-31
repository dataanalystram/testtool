//! Sources, assets and their immutable version history.

use axiom_catalog::CatalogError;
use axiom_catalog::model::{AssetPatch, AssetSnapshot, AssetStatus, AssetType, Certification, NewAsset, NewSource, class_str};
use axiom_catalog::security::AssetSec;
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use crate::{ASSET_COLS, AssetRow, asset_row, class_of, corrupt, db};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SourceRow {
    pub id: Uuid,
    pub name: String,
    pub source_system: String,
    pub description: Option<String>,
    pub connector_id: Option<String>,
    pub classification: axiom_authorization::Classification,
    pub created_by: String,
}

pub async fn create_source(conn: &mut PgConnection, s: &NewSource, actor: &str) -> Result<Uuid, CatalogError> {
    s.validate()?;
    sqlx::query_scalar(
        "INSERT INTO axiom.catalog_sources (name, source_system, description, connector_id, classification, created_by)
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING id",
    )
    .bind(&s.name)
    .bind(&s.source_system)
    .bind(&s.description)
    .bind(&s.connector_id)
    .bind(class_str(s.classification))
    .bind(actor)
    .fetch_one(&mut *conn)
    .await
    .map_err(db)
}

pub async fn list_sources(conn: &mut PgConnection) -> Result<Vec<SourceRow>, CatalogError> {
    let rows = sqlx::query(
        "SELECT id, name, source_system, description, connector_id, classification, created_by FROM axiom.catalog_sources ORDER BY name",
    )
    .fetch_all(&mut *conn)
    .await
    .map_err(db)?;
    rows.iter()
        .map(|r| {
            let c: String = r.try_get("classification").map_err(db)?;
            Ok(SourceRow {
                id: r.try_get("id").map_err(db)?,
                name: r.try_get("name").map_err(db)?,
                source_system: r.try_get("source_system").map_err(db)?,
                description: r.try_get("description").map_err(db)?,
                connector_id: r.try_get("connector_id").map_err(db)?,
                classification: class_of(&c)?,
                created_by: r.try_get("created_by").map_err(db)?,
            })
        })
        .collect()
}

pub async fn source_by_name(conn: &mut PgConnection, name: &str) -> Result<Option<SourceRow>, CatalogError> {
    Ok(list_sources(conn).await?.into_iter().find(|s| s.name == name))
}

/// Create an asset (version 1). The parent must exist and be of an allowed type.
pub async fn create_asset(conn: &mut PgConnection, a: &NewAsset, actor: &str) -> Result<Uuid, CatalogError> {
    create_asset_from(conn, a, actor, None).await
}

pub(crate) async fn create_asset_from(
    conn: &mut PgConnection,
    a: &NewAsset,
    actor: &str,
    discovered_from: Option<Uuid>,
) -> Result<Uuid, CatalogError> {
    a.validate()?;
    if let Some(p) = a.parent_id {
        let pt: Option<String> = sqlx::query_scalar("SELECT asset_type FROM axiom.catalog_assets WHERE id = $1")
            .bind(p)
            .fetch_optional(&mut *conn)
            .await
            .map_err(db)?;
        let pt = pt.ok_or(CatalogError::NotFound)?;
        let pt = AssetType::parse(&pt).ok_or_else(|| corrupt("asset_type"))?;
        if !a.asset_type.allowed_parents().contains(&pt) {
            return Err(CatalogError::Invalid(format!("a {} cannot hang under a {}", a.asset_type.as_str(), pt.as_str())));
        }
    }
    let snap = AssetSnapshot::from_new(a);
    let (canon, sha) = snap.canonical();
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO axiom.catalog_assets (asset_type, qualified_name, name, description, parent_id, source_id, attributes,
             classification, effective_classification, domain, content_sha256, discovered_from, created_by, markings, effective_markings)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8, $9, $10, $11, $12, $13, $13) RETURNING id",
    )
    .bind(a.asset_type.as_str())
    .bind(&a.qualified_name)
    .bind(&a.name)
    .bind(&a.description)
    .bind(a.parent_id)
    .bind(a.source_id)
    .bind(&a.attributes)
    .bind(class_str(a.classification))
    .bind(&a.domain)
    .bind(&sha)
    .bind(discovered_from)
    .bind(actor)
    .bind(a.markings.iter().cloned().collect::<Vec<String>>())
    .fetch_one(&mut *conn)
    .await
    .map_err(db)?;
    let kind = if discovered_from.is_some() { "discovered" } else { "created" };
    insert_version(conn, id, 1, &canon, &sha, kind, actor).await?;
    Ok(id)
}

async fn insert_version(
    conn: &mut PgConnection,
    id: Uuid,
    version: i32,
    snapshot: &Value,
    sha: &str,
    kind: &str,
    actor: &str,
) -> Result<(), CatalogError> {
    sqlx::query(
        "INSERT INTO axiom.catalog_asset_versions (asset_id, version, snapshot, content_sha256, change_kind, changed_by)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(id)
    .bind(version)
    .bind(snapshot)
    .bind(sha)
    .bind(kind)
    .bind(actor)
    .execute(&mut *conn)
    .await
    .map_err(db)?;
    Ok(())
}

pub async fn get_asset(conn: &mut PgConnection, id: Uuid) -> Result<Option<AssetRow>, CatalogError> {
    let r = sqlx::query(sqlf!("SELECT {ASSET_COLS} FROM axiom.catalog_assets a WHERE a.id = $1"))
        .bind(id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(db)?;
    r.as_ref().map(asset_row).transpose()
}

pub async fn asset_by_qualified_name(conn: &mut PgConnection, q: &str) -> Result<Option<AssetRow>, CatalogError> {
    let r = sqlx::query(sqlf!("SELECT {ASSET_COLS} FROM axiom.catalog_assets a WHERE a.qualified_name = $1"))
        .bind(q)
        .fetch_optional(&mut *conn)
        .await
        .map_err(db)?;
    r.as_ref().map(asset_row).transpose()
}

/// Security records for many assets (missing ids absent).
pub async fn assets_sec(conn: &mut PgConnection, ids: &[Uuid]) -> Result<Vec<AssetSec>, CatalogError> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let rows = sqlx::query(sqlf!("SELECT {ASSET_COLS} FROM axiom.catalog_assets a WHERE a.id = ANY($1)"))
        .bind(ids.to_vec())
        .fetch_all(&mut *conn)
        .await
        .map_err(db)?;
    rows.iter().map(|r| asset_row(r).map(|a| a.sec())).collect()
}

/// Direct children of an asset (columns of a table, ...), unfiltered.
pub async fn children(conn: &mut PgConnection, id: Uuid) -> Result<Vec<AssetRow>, CatalogError> {
    let rows = sqlx::query(sqlf!(
        "SELECT {ASSET_COLS} FROM axiom.catalog_assets a WHERE a.parent_id = $1 AND a.status <> 'removed' ORDER BY a.qualified_name LIMIT 5000"
    ))
    .bind(id)
    .fetch_all(&mut *conn)
    .await
    .map_err(db)?;
    rows.iter().map(asset_row).collect()
}

fn snapshot_of(a: &AssetRow) -> AssetSnapshot {
    AssetSnapshot {
        asset_type: a.asset_type,
        qualified_name: a.qualified_name.clone(),
        name: a.name.clone(),
        description: a.description.clone(),
        parent_id: a.parent_id,
        source_id: a.source_id,
        attributes: a.attributes.clone(),
        classification: a.classification,
        domain: a.domain.clone(),
        status: a.status,
        markings: a.markings.clone(),
    }
}

/// Outcome of an update.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Updated {
    pub version: i32,
    pub changed: bool,
}

/// Apply a patch. A real change bumps the version and appends a version row; an identical
/// patch changes nothing. `None` when the asset does not exist.
pub async fn update_asset(conn: &mut PgConnection, id: Uuid, p: &AssetPatch, actor: &str) -> Result<Option<Updated>, CatalogError> {
    let Some(cur) = lock_asset(conn, id).await? else { return Ok(None) };
    p.validate(cur.asset_type)?;
    apply_snapshot(conn, &cur, snapshot_of(&cur).patched(p), actor, "updated").await.map(Some)
}

pub(crate) async fn lock_asset(conn: &mut PgConnection, id: Uuid) -> Result<Option<AssetRow>, CatalogError> {
    let r = sqlx::query(sqlf!("SELECT {ASSET_COLS} FROM axiom.catalog_assets a WHERE a.id = $1 FOR UPDATE"))
        .bind(id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(db)?;
    r.as_ref().map(asset_row).transpose()
}

pub(crate) async fn apply_snapshot(
    conn: &mut PgConnection,
    cur: &AssetRow,
    next: AssetSnapshot,
    actor: &str,
    kind: &str,
) -> Result<Updated, CatalogError> {
    let (canon, sha) = next.canonical();
    let (_, cur_sha) = snapshot_of(cur).canonical();
    if sha == cur_sha {
        return Ok(Updated { version: cur.version, changed: false });
    }
    let version = cur.version + 1;
    sqlx::query(
        "UPDATE axiom.catalog_assets SET name = $2, description = $3, attributes = $4, classification = $5, domain = $6, status = $7,
             version = $8, content_sha256 = $9, markings = $10, updated_at = now()
         WHERE id = $1",
    )
    .bind(cur.id)
    .bind(&next.name)
    .bind(&next.description)
    .bind(&next.attributes)
    .bind(class_str(next.classification))
    .bind(&next.domain)
    .bind(next.status.as_str())
    .bind(version)
    .bind(&sha)
    .bind(next.markings.iter().cloned().collect::<Vec<String>>())
    .execute(&mut *conn)
    .await
    .map_err(db)?;
    insert_version(conn, cur.id, version, &canon, &sha, kind, actor).await?;
    if next.markings != cur.markings {
        crate::governance::recompute_propagation(conn, actor).await?;
    } else if next.classification != cur.classification {
        crate::governance::recompute_effective(conn).await?;
    }
    Ok(Updated { version, changed: true })
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct VersionRow {
    pub version: i32,
    pub snapshot: Value,
    pub content_sha256: String,
    pub change_kind: String,
    pub changed_by: String,
    pub changed_at: DateTime<Utc>,
}

pub async fn versions(conn: &mut PgConnection, id: Uuid) -> Result<Vec<VersionRow>, CatalogError> {
    let rows = sqlx::query(
        "SELECT version, snapshot, content_sha256, change_kind, changed_by, changed_at FROM axiom.catalog_asset_versions
         WHERE asset_id = $1 ORDER BY version",
    )
    .bind(id)
    .fetch_all(&mut *conn)
    .await
    .map_err(db)?;
    rows.iter()
        .map(|r| {
            Ok(VersionRow {
                version: r.try_get("version").map_err(db)?,
                snapshot: r.try_get("snapshot").map_err(db)?,
                content_sha256: r.try_get("content_sha256").map_err(db)?,
                change_kind: r.try_get("change_kind").map_err(db)?,
                changed_by: r.try_get("changed_by").map_err(db)?,
                changed_at: r.try_get("changed_at").map_err(db)?,
            })
        })
        .collect()
}

/// Set the certification status. Certifying records who and when; other states clear it.
pub async fn certify(conn: &mut PgConnection, id: Uuid, c: Certification, note: Option<&str>, actor: &str) -> Result<bool, CatalogError> {
    if let Some(n) = note
        && !axiom_catalog::is_text(n, 2_000)
    {
        return Err(CatalogError::Invalid("note must be 1..=2000 bytes without control characters".into()));
    }
    let certified = c == Certification::Certified;
    let n = sqlx::query(
        "UPDATE axiom.catalog_assets SET certification = $2, certification_note = $3,
             certified_by = CASE WHEN $4 THEN $5 ELSE NULL END, certified_at = CASE WHEN $4 THEN now() ELSE NULL END, updated_at = now()
         WHERE id = $1 AND status <> 'removed'",
    )
    .bind(id)
    .bind(c.as_str())
    .bind(note)
    .bind(certified)
    .bind(actor)
    .execute(&mut *conn)
    .await
    .map_err(db)?
    .rows_affected();
    Ok(n == 1)
}

/// Soft-remove an asset (status `removed`, new version).
pub async fn remove_asset(conn: &mut PgConnection, id: Uuid, actor: &str) -> Result<Option<Updated>, CatalogError> {
    let Some(cur) = lock_asset(conn, id).await? else { return Ok(None) };
    let next = AssetSnapshot { status: AssetStatus::Removed, ..snapshot_of(&cur) };
    apply_snapshot(conn, &cur, next, actor, "removed").await.map(Some)
}
