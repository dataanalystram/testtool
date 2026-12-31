//! Consumer of connector schema-discovery events (see `axiom_catalog::discovery`).

use std::collections::{BTreeMap, BTreeSet};

use axiom_catalog::CatalogError;
use axiom_catalog::classification::label_level;
use axiom_catalog::discovery::{SchemaDiscoveredV1, plan};
use axiom_catalog::model::{AssetSnapshot, AssetStatus, NewAsset, canonicalize, class_str};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::assets::{apply_snapshot, asset_by_qualified_name, create_asset_from, source_by_name};
use crate::{ASSET_COLS, asset_row, db};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
pub struct IngestReport {
    /// The event was consumed before; nothing changed.
    pub duplicate: bool,
    pub created: i32,
    pub updated: i32,
    pub removed: i32,
}

fn merge_attributes(cur: &Value, discovered: &Value) -> Value {
    let mut m = cur.as_object().cloned().unwrap_or_default();
    if let Some(d) = discovered.as_object() {
        for (k, v) in d {
            m.insert(k.clone(), v.clone());
        }
    }
    Value::Object(m)
}

/// Consume one event idempotently inside the caller's tenant-bound transaction.
pub async fn ingest(conn: &mut PgConnection, event_id: Uuid, p: &SchemaDiscoveredV1, actor: &str) -> Result<IngestReport, CatalogError> {
    let planned = plan(p)?;
    let source = source_by_name(conn, &p.source_name).await?.ok_or(CatalogError::NotFound)?;
    let seen: Option<(i32, i32, i32)> =
        sqlx::query_as("SELECT assets_created, assets_updated, assets_removed FROM axiom.catalog_discovery_events WHERE event_id = $1")
            .bind(event_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(db)?;
    if let Some((created, updated, removed)) = seen {
        return Ok(IngestReport { duplicate: true, created, updated, removed });
    }
    let custom = crate::governance::custom_labels(conn).await?;
    let mut report = IngestReport::default();
    let mut ids: BTreeMap<String, Uuid> = BTreeMap::new();
    let mut hints: Vec<(Uuid, String)> = Vec::new();
    for a in &planned {
        let parent_id = match &a.parent_qualified_name {
            Some(q) => Some(*ids.get(q).ok_or_else(|| CatalogError::Storage("discovery plan out of order".into()))?),
            None => None,
        };
        let id = match asset_by_qualified_name(conn, &a.qualified_name).await? {
            None => {
                let new = NewAsset {
                    asset_type: a.asset_type,
                    qualified_name: a.qualified_name.clone(),
                    name: a.name.clone(),
                    description: None,
                    parent_id,
                    source_id: Some(source.id),
                    attributes: a.attributes.clone(),
                    classification: source.classification,
                    domain: None,
                    markings: BTreeSet::new(),
                };
                let id = create_asset_from(conn, &new, actor, Some(source.id)).await?;
                report.created += 1;
                id
            }
            Some(cur) => {
                if cur.source_id != Some(source.id) || cur.asset_type != a.asset_type {
                    return Err(CatalogError::Conflict(format!("{} is owned by another source or is curated by hand", a.qualified_name)));
                }
                let next = AssetSnapshot {
                    asset_type: cur.asset_type,
                    qualified_name: cur.qualified_name.clone(),
                    name: a.name.clone(),
                    description: cur.description.clone(),
                    parent_id: cur.parent_id,
                    source_id: cur.source_id,
                    attributes: merge_attributes(&cur.attributes, &a.attributes),
                    classification: cur.classification,
                    domain: cur.domain.clone(),
                    status: if cur.status == AssetStatus::Removed { AssetStatus::Active } else { cur.status },
                    markings: cur.markings.clone(),
                };
                axiom_catalog::model::validate_attributes(cur.asset_type, &next.attributes)?;
                let locked = crate::assets::lock_asset(conn, cur.id).await?.ok_or(CatalogError::NotFound)?;
                if apply_snapshot(conn, &locked, next, actor, "discovered").await?.changed {
                    report.updated += 1;
                }
                cur.id
            }
        };
        ids.insert(a.qualified_name.clone(), id);
        for h in &a.label_hints {
            if label_level(h, &custom).is_some() {
                hints.push((id, h.clone()));
            }
        }
    }
    for (asset, label) in &hints {
        let Some(level) = label_level(label, &custom) else { continue };
        sqlx::query(
            "INSERT INTO axiom.catalog_asset_labels (asset_id, label, level, source, propagate, assigned_by)
             VALUES ($1, $2, $3, 'discovered', true, $4)
             ON CONFLICT (tenant_id, asset_id, label) WHERE source <> 'propagated' DO NOTHING",
        )
        .bind(asset)
        .bind(label)
        .bind(class_str(level))
        .bind(actor)
        .execute(&mut *conn)
        .await
        .map_err(db)?;
    }
    if p.complete {
        let keep: BTreeSet<&str> = planned.iter().map(|a| a.qualified_name.as_str()).collect();
        let rows = sqlx::query(sqlf!(
            "SELECT {ASSET_COLS} FROM axiom.catalog_assets a WHERE a.discovered_from = $1 AND a.status <> 'removed' ORDER BY a.qualified_name"
        ))
        .bind(source.id)
        .fetch_all(&mut *conn)
        .await
        .map_err(db)?;
        for r in &rows {
            let cur = asset_row(r)?;
            if keep.contains(cur.qualified_name.as_str()) {
                continue;
            }
            let locked = crate::assets::lock_asset(conn, cur.id).await?.ok_or(CatalogError::NotFound)?;
            let next = AssetSnapshot {
                asset_type: locked.asset_type,
                qualified_name: locked.qualified_name.clone(),
                name: locked.name.clone(),
                description: locked.description.clone(),
                parent_id: locked.parent_id,
                source_id: locked.source_id,
                attributes: locked.attributes.clone(),
                classification: locked.classification,
                domain: locked.domain.clone(),
                status: AssetStatus::Removed,
                markings: locked.markings.clone(),
            };
            if apply_snapshot(conn, &locked, next, actor, "removed").await?.changed {
                report.removed += 1;
            }
        }
    }
    let payload = serde_json::to_vec(&canonicalize(&serde_json::to_value(p).unwrap_or(Value::Null))).unwrap_or_default();
    sqlx::query(
        "INSERT INTO axiom.catalog_discovery_events (event_id, source_id, snapshot_id, payload_sha256, assets_created, assets_updated,
             assets_removed, consumed_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(event_id)
    .bind(source.id)
    .bind(&p.snapshot_id)
    .bind(hex::encode(Sha256::digest(&payload)))
    .bind(report.created)
    .bind(report.updated)
    .bind(report.removed)
    .bind(actor)
    .execute(&mut *conn)
    .await
    .map_err(db)?;
    crate::governance::recompute_propagation(conn, actor).await?;
    Ok(report)
}
