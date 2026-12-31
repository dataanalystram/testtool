//! Lineage storage and the PostgreSQL [`LineageBackend`].

use async_trait::async_trait;
use axiom_catalog::CatalogError;
use axiom_catalog::lineage::{EdgeRecord, LineageBackend, LineageLevel, validate_edge};
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use crate::{assets, corrupt, db};

/// Lineage over one tenant-bound connection (raw; the traversal applies security).
#[derive(Debug)]
pub struct PgLineage<'c> {
    conn: &'c mut PgConnection,
}

impl<'c> PgLineage<'c> {
    pub fn new(conn: &'c mut PgConnection) -> Self {
        Self { conn }
    }
}

#[async_trait]
impl LineageBackend for PgLineage<'_> {
    async fn assets(&mut self, ids: &[Uuid]) -> Result<Vec<axiom_catalog::security::AssetSec>, CatalogError> {
        assets::assets_sec(self.conn, ids).await
    }

    async fn edges_around(&mut self, ids: &[Uuid], level: Option<LineageLevel>) -> Result<Vec<EdgeRecord>, CatalogError> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let rows = sqlx::query(
            "SELECT id, source_asset, target_asset, level, process_asset, transformation FROM axiom.catalog_lineage_edges
             WHERE (source_asset = ANY($1) OR target_asset = ANY($1)) AND ($2::text IS NULL OR level = $2)
             ORDER BY id LIMIT 50000",
        )
        .bind(ids.to_vec())
        .bind(level.map(LineageLevel::as_str))
        .fetch_all(&mut *self.conn)
        .await
        .map_err(db)?;
        rows.iter()
            .map(|r| {
                let l: String = r.try_get("level").map_err(db)?;
                Ok(EdgeRecord {
                    id: r.try_get("id").map_err(db)?,
                    source: r.try_get("source_asset").map_err(db)?,
                    target: r.try_get("target_asset").map_err(db)?,
                    level: LineageLevel::parse(&l).ok_or_else(|| corrupt("lineage level"))?,
                    process: r.try_get("process_asset").map_err(db)?,
                    transformation: r.try_get("transformation").map_err(db)?,
                })
            })
            .collect()
    }
}

/// Record an edge (idempotent on source, target, level), validate endpoint types, and re-run
/// label propagation so derived data inherits upstream sensitivity in the same transaction.
pub async fn add_edge(
    conn: &mut PgConnection,
    source: Uuid,
    target: Uuid,
    level: LineageLevel,
    process: Option<Uuid>,
    transformation: Option<&str>,
    actor: &str,
) -> Result<Uuid, CatalogError> {
    let mut ids = vec![source, target];
    ids.extend(process);
    let found = assets::assets_sec(conn, &ids).await?;
    let ty = |id: Uuid| found.iter().find(|a| a.id == id).map(|a| a.asset_type);
    let (Some(st), Some(tt)) = (ty(source), ty(target)) else { return Err(CatalogError::NotFound) };
    let pt = match process {
        Some(p) => Some(ty(p).ok_or(CatalogError::NotFound)?),
        None => None,
    };
    validate_edge(level, (source, st), (target, tt), pt, transformation)?;
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO axiom.catalog_lineage_edges (source_asset, target_asset, level, process_asset, transformation, created_by)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (tenant_id, source_asset, target_asset, level)
         DO UPDATE SET process_asset = EXCLUDED.process_asset, transformation = EXCLUDED.transformation
         RETURNING id",
    )
    .bind(source)
    .bind(target)
    .bind(level.as_str())
    .bind(process)
    .bind(transformation)
    .bind(actor)
    .fetch_one(&mut *conn)
    .await
    .map_err(db)?;
    crate::governance::recompute_propagation(conn, actor).await?;
    Ok(id)
}

/// Endpoints of an edge (for authorisation before removal).
pub async fn edge_endpoints(conn: &mut PgConnection, id: Uuid) -> Result<Option<(Uuid, Uuid)>, CatalogError> {
    sqlx::query_as("SELECT source_asset, target_asset FROM axiom.catalog_lineage_edges WHERE id = $1")
        .bind(id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(db)
}

pub async fn remove_edge(conn: &mut PgConnection, id: Uuid, actor: &str) -> Result<bool, CatalogError> {
    let n = sqlx::query("DELETE FROM axiom.catalog_lineage_edges WHERE id = $1")
        .bind(id)
        .execute(&mut *conn)
        .await
        .map_err(db)?
        .rows_affected();
    crate::governance::recompute_propagation(conn, actor).await?;
    Ok(n == 1)
}
