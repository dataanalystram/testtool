//! Ownership and stewardship, tags and tag policies, sensitivity labels with lineage
//! propagation and the effective classification they drive.

use std::collections::{BTreeMap, BTreeSet};

use axiom_authorization::Classification;
use axiom_catalog::CatalogError;
use axiom_catalog::classification::{LabelSource, label_level, propagate, validate_label};
use axiom_catalog::model::{OwnerRole, class_str};
use axiom_catalog::tags::{TagPolicy, check_assignment};
use serde::Serialize;
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use crate::{class_of, corrupt, db};

// ---------- owners ----------

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OwnerRow {
    pub principal_id: String,
    pub role: OwnerRole,
    pub assigned_by: String,
}

pub async fn set_owner(conn: &mut PgConnection, asset: Uuid, principal: &str, role: OwnerRole, actor: &str) -> Result<(), CatalogError> {
    if principal.is_empty() || principal.len() > 256 || principal.chars().any(char::is_control) {
        return Err(CatalogError::Invalid("principal must be 1..=256 bytes".into()));
    }
    if role == OwnerRole::TechnicalOwner {
        sqlx::query("DELETE FROM axiom.catalog_owners WHERE asset_id = $1 AND role = 'technical_owner'")
            .bind(asset)
            .execute(&mut *conn)
            .await
            .map_err(db)?;
    }
    sqlx::query(
        "INSERT INTO axiom.catalog_owners (asset_id, principal_id, role, assigned_by) VALUES ($1, $2, $3, $4)
         ON CONFLICT (tenant_id, asset_id, principal_id, role) DO NOTHING",
    )
    .bind(asset)
    .bind(principal)
    .bind(role.as_str())
    .bind(actor)
    .execute(&mut *conn)
    .await
    .map_err(db)?;
    Ok(())
}

pub async fn remove_owner(conn: &mut PgConnection, asset: Uuid, principal: &str, role: OwnerRole) -> Result<bool, CatalogError> {
    let n = sqlx::query("DELETE FROM axiom.catalog_owners WHERE asset_id = $1 AND principal_id = $2 AND role = $3")
        .bind(asset)
        .bind(principal)
        .bind(role.as_str())
        .execute(&mut *conn)
        .await
        .map_err(db)?
        .rows_affected();
    Ok(n > 0)
}

pub async fn owners(conn: &mut PgConnection, asset: Uuid) -> Result<Vec<OwnerRow>, CatalogError> {
    let rows =
        sqlx::query("SELECT principal_id, role, assigned_by FROM axiom.catalog_owners WHERE asset_id = $1 ORDER BY role, principal_id")
            .bind(asset)
            .fetch_all(&mut *conn)
            .await
            .map_err(db)?;
    rows.iter()
        .map(|r| {
            let role: String = r.try_get("role").map_err(db)?;
            Ok(OwnerRow {
                principal_id: r.try_get("principal_id").map_err(db)?,
                role: OwnerRole::parse(&role).ok_or_else(|| corrupt("owner role"))?,
                assigned_by: r.try_get("assigned_by").map_err(db)?,
            })
        })
        .collect()
}

/// Is `principal` a steward or owner of the asset?
pub async fn is_owner_or_steward(conn: &mut PgConnection, asset: Uuid, principal: &str) -> Result<bool, CatalogError> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM axiom.catalog_owners WHERE asset_id = $1 AND principal_id = $2)")
        .bind(asset)
        .bind(principal)
        .fetch_one(&mut *conn)
        .await
        .map_err(db)
}

// ---------- tag policies and tags ----------

pub async fn put_tag_policy(conn: &mut PgConnection, p: &TagPolicy, actor: &str) -> Result<(), CatalogError> {
    p.validate()?;
    if let Some(d) = &p.description
        && !axiom_catalog::is_text(d, 2_000)
    {
        return Err(CatalogError::Invalid("description must be 1..=2000 bytes".into()));
    }
    let allowed: Vec<String> = p.allowed_values.iter().cloned().collect();
    let roles: Vec<String> = p.assign_roles.iter().cloned().collect();
    sqlx::query(
        "INSERT INTO axiom.catalog_tag_policies (key, description, allowed_values, assign_roles, created_by) VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (tenant_id, key) DO UPDATE SET description = EXCLUDED.description, allowed_values = EXCLUDED.allowed_values,
             assign_roles = EXCLUDED.assign_roles, updated_at = now()",
    )
    .bind(&p.key)
    .bind(&p.description)
    .bind(allowed)
    .bind(roles)
    .bind(actor)
    .execute(&mut *conn)
    .await
    .map_err(db)?;
    Ok(())
}

pub async fn tag_policy(conn: &mut PgConnection, key: &str) -> Result<Option<TagPolicy>, CatalogError> {
    Ok(tag_policies(conn).await?.into_iter().find(|p| p.key == key))
}

pub async fn tag_policies(conn: &mut PgConnection) -> Result<Vec<TagPolicy>, CatalogError> {
    let rows = sqlx::query("SELECT key, description, allowed_values, assign_roles FROM axiom.catalog_tag_policies ORDER BY key")
        .fetch_all(&mut *conn)
        .await
        .map_err(db)?;
    rows.iter()
        .map(|r| {
            let allowed: Vec<String> = r.try_get("allowed_values").map_err(db)?;
            let roles: Vec<String> = r.try_get("assign_roles").map_err(db)?;
            Ok(TagPolicy {
                key: r.try_get("key").map_err(db)?,
                description: r.try_get("description").map_err(db)?,
                allowed_values: allowed.into_iter().collect(),
                assign_roles: roles.into_iter().collect(),
            })
        })
        .collect()
}

/// Assign a tag, enforcing the key's policy against the caller's policy roles.
pub async fn add_tag(
    conn: &mut PgConnection,
    asset: Uuid,
    key: &str,
    value: &str,
    caller_roles: &BTreeSet<String>,
    actor: &str,
) -> Result<(), CatalogError> {
    let policy = tag_policy(conn, key).await?;
    check_assignment(policy.as_ref(), key, value, caller_roles)?;
    sqlx::query(
        "INSERT INTO axiom.catalog_asset_tags (asset_id, key, value, assigned_by) VALUES ($1, $2, $3, $4)
         ON CONFLICT (tenant_id, asset_id, key, value) DO NOTHING",
    )
    .bind(asset)
    .bind(key)
    .bind(value)
    .bind(actor)
    .execute(&mut *conn)
    .await
    .map_err(db)?;
    Ok(())
}

/// Remove a tag; governed keys need an assigner role here too.
pub async fn remove_tag(
    conn: &mut PgConnection,
    asset: Uuid,
    key: &str,
    value: &str,
    caller_roles: &BTreeSet<String>,
) -> Result<bool, CatalogError> {
    if let Some(p) = tag_policy(conn, key).await?
        && !p.assign_roles.iter().any(|r| caller_roles.contains(r))
    {
        return Err(CatalogError::Forbidden(format!("tag {key} is governed; removing it needs an assigner role")));
    }
    let n = sqlx::query("DELETE FROM axiom.catalog_asset_tags WHERE asset_id = $1 AND key = $2 AND value = $3")
        .bind(asset)
        .bind(key)
        .bind(value)
        .execute(&mut *conn)
        .await
        .map_err(db)?
        .rows_affected();
    Ok(n > 0)
}

pub async fn tags(conn: &mut PgConnection, asset: Uuid) -> Result<Vec<(String, String)>, CatalogError> {
    sqlx::query_as("SELECT key, value FROM axiom.catalog_asset_tags WHERE asset_id = $1 ORDER BY key, value")
        .bind(asset)
        .fetch_all(&mut *conn)
        .await
        .map_err(db)
}

// ---------- labels and propagation ----------

pub async fn put_label(
    conn: &mut PgConnection,
    name: &str,
    level: Classification,
    description: Option<&str>,
    actor: &str,
) -> Result<(), CatalogError> {
    validate_label(name)?;
    if label_level(name, &BTreeMap::new()).is_some() {
        return Err(CatalogError::Conflict(format!("{name} is a built-in label")));
    }
    sqlx::query(
        "INSERT INTO axiom.catalog_labels (name, level, description, created_by) VALUES ($1, $2, $3, $4)
         ON CONFLICT (tenant_id, name) DO UPDATE SET level = EXCLUDED.level, description = EXCLUDED.description",
    )
    .bind(name)
    .bind(class_str(level))
    .bind(description)
    .bind(actor)
    .execute(&mut *conn)
    .await
    .map_err(db)?;
    // A level change re-levels every asset that carries the label.
    sqlx::query("UPDATE axiom.catalog_asset_labels SET level = $2 WHERE label = $1 AND level <> $2")
        .bind(name)
        .bind(class_str(level))
        .execute(&mut *conn)
        .await
        .map_err(db)?;
    recompute_effective(conn).await
}

pub async fn custom_labels(conn: &mut PgConnection) -> Result<BTreeMap<String, Classification>, CatalogError> {
    let rows: Vec<(String, String)> =
        sqlx::query_as("SELECT name, level FROM axiom.catalog_labels").fetch_all(&mut *conn).await.map_err(db)?;
    rows.into_iter().map(|(n, l)| Ok((n, class_of(&l)?))).collect()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LabelRow {
    pub label: String,
    pub level: Classification,
    pub source: String,
    /// Origin of a propagated label (shown only when the caller may see that asset).
    pub origin_asset: Option<Uuid>,
    pub propagate: bool,
}

/// Attach a label directly (manual or discovered), then re-run propagation.
pub async fn assign_label(
    conn: &mut PgConnection,
    asset: Uuid,
    label: &str,
    propagate_down: bool,
    source: LabelSource,
    actor: &str,
) -> Result<(), CatalogError> {
    validate_label(label)?;
    if source == LabelSource::Propagated {
        return Err(CatalogError::Invalid("propagated labels are computed, not assigned".into()));
    }
    let custom = custom_labels(conn).await?;
    let level = label_level(label, &custom).ok_or_else(|| CatalogError::Invalid(format!("unknown label {label}")))?;
    sqlx::query(
        "INSERT INTO axiom.catalog_asset_labels (asset_id, label, level, source, propagate, assigned_by) VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (tenant_id, asset_id, label) WHERE source <> 'propagated'
         DO UPDATE SET propagate = EXCLUDED.propagate, source = EXCLUDED.source, assigned_by = EXCLUDED.assigned_by, assigned_at = now()",
    )
    .bind(asset)
    .bind(label)
    .bind(class_str(level))
    .bind(source.as_str())
    .bind(propagate_down)
    .bind(actor)
    .execute(&mut *conn)
    .await
    .map_err(db)?;
    recompute_propagation(conn, actor).await
}

pub async fn remove_label(conn: &mut PgConnection, asset: Uuid, label: &str, actor: &str) -> Result<bool, CatalogError> {
    let n = sqlx::query("DELETE FROM axiom.catalog_asset_labels WHERE asset_id = $1 AND label = $2 AND source <> 'propagated'")
        .bind(asset)
        .bind(label)
        .execute(&mut *conn)
        .await
        .map_err(db)?
        .rows_affected();
    recompute_propagation(conn, actor).await?;
    Ok(n > 0)
}

pub async fn labels(conn: &mut PgConnection, asset: Uuid) -> Result<Vec<LabelRow>, CatalogError> {
    let rows = sqlx::query(
        "SELECT label, level, source, origin_asset, propagate FROM axiom.catalog_asset_labels WHERE asset_id = $1 ORDER BY label, source",
    )
    .bind(asset)
    .fetch_all(&mut *conn)
    .await
    .map_err(db)?;
    rows.iter()
        .map(|r| {
            let level: String = r.try_get("level").map_err(db)?;
            Ok(LabelRow {
                label: r.try_get("label").map_err(db)?,
                level: class_of(&level)?,
                source: r.try_get("source").map_err(db)?,
                origin_asset: r.try_get("origin_asset").map_err(db)?,
                propagate: r.try_get("propagate").map_err(db)?,
            })
        })
        .collect()
}

/// Recompute every propagated label of the tenant from the direct labels marked `propagate`
/// and the whole lineage graph, then every asset's effective classification. Runs inside the
/// caller's transaction, so readers never see a half-propagated state.
pub async fn recompute_propagation(conn: &mut PgConnection, actor: &str) -> Result<(), CatalogError> {
    let edges: Vec<(Uuid, Uuid)> =
        sqlx::query_as("SELECT source_asset, target_asset FROM axiom.catalog_lineage_edges").fetch_all(&mut *conn).await.map_err(db)?;
    let seeds: Vec<(Uuid, String, String)> =
        sqlx::query_as("SELECT asset_id, label, level FROM axiom.catalog_asset_labels WHERE propagate AND source <> 'propagated'")
            .fetch_all(&mut *conn)
            .await
            .map_err(db)?;
    let levels: BTreeMap<String, String> = seeds.iter().map(|(_, l, v)| (l.clone(), v.clone())).collect();
    let seed_pairs: Vec<(Uuid, String)> = seeds.into_iter().map(|(a, l, _)| (a, l)).collect();
    let out = propagate(&edges, &seed_pairs);
    sqlx::query("DELETE FROM axiom.catalog_asset_labels WHERE source = 'propagated'").execute(&mut *conn).await.map_err(db)?;
    let (mut assets, mut labels, mut lvls, mut origins) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for (asset, m) in out {
        for (label, origin) in m {
            let Some(level) = levels.get(&label) else { continue };
            assets.push(asset);
            labels.push(label);
            lvls.push(level.clone());
            origins.push(origin);
        }
    }
    if !assets.is_empty() {
        sqlx::query(
            "INSERT INTO axiom.catalog_asset_labels (asset_id, label, level, source, origin_asset, propagate, assigned_by)
             SELECT a, l, v, 'propagated', o, false, $5 FROM unnest($1::uuid[], $2::text[], $3::text[], $4::uuid[]) AS x(a, l, v, o)",
        )
        .bind(assets)
        .bind(labels)
        .bind(lvls)
        .bind(origins)
        .bind(actor)
        .execute(&mut *conn)
        .await
        .map_err(db)?;
    }
    recompute_markings(conn, &edges).await?;
    recompute_effective(conn).await
}

/// effective_markings = own markings + every marking of upstream data (downstream propagation
/// through lineage, like labels), so derived assets are never visible to principals who could
/// not see their sources.
async fn recompute_markings(conn: &mut PgConnection, edges: &[(Uuid, Uuid)]) -> Result<(), CatalogError> {
    let own: Vec<(Uuid, Vec<String>)> = sqlx::query_as("SELECT id, markings FROM axiom.catalog_assets WHERE cardinality(markings) > 0")
        .fetch_all(&mut *conn)
        .await
        .map_err(db)?;
    let seeds: Vec<(Uuid, String)> = own.iter().flat_map(|(a, ms)| ms.iter().map(move |m| (*a, m.clone()))).collect();
    let mut eff: BTreeMap<Uuid, BTreeSet<String>> = own.into_iter().map(|(a, ms)| (a, ms.into_iter().collect())).collect();
    for (asset, m) in propagate(edges, &seeds) {
        eff.entry(asset).or_default().extend(m.into_keys());
    }
    sqlx::query("UPDATE axiom.catalog_assets SET effective_markings = markings WHERE effective_markings IS DISTINCT FROM markings")
        .execute(&mut *conn)
        .await
        .map_err(db)?;
    let (ids, joined): (Vec<Uuid>, Vec<String>) = eff.into_iter().map(|(a, ms)| (a, ms.into_iter().collect::<Vec<_>>().join(","))).unzip();
    if !ids.is_empty() {
        sqlx::query(
            "UPDATE axiom.catalog_assets a SET effective_markings = string_to_array(x.m, ',')
             FROM unnest($1::uuid[], $2::text[]) AS x(id, m)
             WHERE a.id = x.id AND a.effective_markings IS DISTINCT FROM string_to_array(x.m, ',')",
        )
        .bind(ids)
        .bind(joined)
        .execute(&mut *conn)
        .await
        .map_err(db)?;
    }
    Ok(())
}

/// effective_classification = max(declared classification, every carried label's level).
pub async fn recompute_effective(conn: &mut PgConnection) -> Result<(), CatalogError> {
    sqlx::query(
        "WITH lv AS (
             SELECT asset_id, max(CASE level WHEN 'public' THEN 1 WHEN 'internal' THEN 2 WHEN 'confidential' THEN 3 ELSE 4 END) AS r
             FROM axiom.catalog_asset_labels GROUP BY asset_id),
         calc AS (
             SELECT a.id, (ARRAY['public', 'internal', 'confidential', 'restricted'])[greatest(
                 CASE a.classification WHEN 'public' THEN 1 WHEN 'internal' THEN 2 WHEN 'confidential' THEN 3 ELSE 4 END,
                 coalesce(lv.r, 1))] AS eff
             FROM axiom.catalog_assets a LEFT JOIN lv ON lv.asset_id = a.id)
         UPDATE axiom.catalog_assets a SET effective_classification = calc.eff
         FROM calc WHERE calc.id = a.id AND a.effective_classification IS DISTINCT FROM calc.eff",
    )
    .execute(&mut *conn)
    .await
    .map_err(db)?;
    Ok(())
}
