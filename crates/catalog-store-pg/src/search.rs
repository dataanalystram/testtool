//! Search over the assets the caller may see. Hidden assets are skipped before anything is
//! counted, and a hit that matched only on a field the caller may not see (description, tags,
//! labels) is skipped too, so search never reveals redacted metadata by inference.

use std::collections::BTreeSet;

use axiom_catalog::CatalogError;
use axiom_catalog::model::AssetType;
use axiom_catalog::security::Viewer;
use serde::Serialize;
use sqlx::{PgConnection, Row};

use crate::{ASSET_COLS, AssetRow, asset_row, db};

/// Candidate rows read per round trip, and the most a single search examines.
const BATCH: i64 = 200;
const MAX_SCAN: i64 = 5_000;
pub const MAX_LIMIT: usize = 100;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SearchQuery {
    pub q: Option<String>,
    pub asset_type: Option<AssetType>,
    pub domain: Option<String>,
    pub tag_key: Option<String>,
    pub tag_value: Option<String>,
    pub label: Option<String>,
    pub certified_only: bool,
    pub limit: usize,
}

impl SearchQuery {
    pub fn validate(&self) -> Result<(), CatalogError> {
        if let Some(q) = &self.q
            && (q.trim().is_empty() || q.len() > 200 || q.chars().any(char::is_control))
        {
            return Err(CatalogError::Invalid("q must be 1..=200 bytes without control characters".into()));
        }
        if !(1..=MAX_LIMIT).contains(&self.limit) {
            return Err(CatalogError::Invalid(format!("limit must be 1..={MAX_LIMIT}")));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SearchHit {
    pub asset: AssetRow,
    /// Redactable fields the caller may see on this asset.
    pub fields: BTreeSet<String>,
}

fn like_pattern(q: &str) -> String {
    let mut s = String::with_capacity(q.len() + 2);
    s.push('%');
    for c in q.chars() {
        if matches!(c, '%' | '_' | '\\') {
            s.push('\\');
        }
        s.push(c);
    }
    s.push('%');
    s
}

/// Visible hits in rank order (certified first), at most `limit`; `has_more` is computed over
/// visible hits only.
pub async fn search(conn: &mut PgConnection, viewer: &Viewer, q: &SearchQuery) -> Result<(Vec<SearchHit>, bool), CatalogError> {
    q.validate()?;
    let text = q.q.as_ref().map(|s| s.trim().to_string());
    let pattern = text.as_deref().map(like_pattern);
    let mut hits = Vec::new();
    let mut offset = 0i64;
    while offset < MAX_SCAN && hits.len() <= q.limit {
        let rows = sqlx::query(sqlf!(
            "SELECT {ASSET_COLS},
                 ($1::text IS NULL
                  OR to_tsvector('simple', a.name || ' ' || replace(replace(a.qualified_name, '.', ' '), '/', ' ')) @@ plainto_tsquery('simple', $1)
                  OR a.name ILIKE $2 ESCAPE '\\' OR a.qualified_name ILIKE $2 ESCAPE '\\') AS name_hit,
                 CASE WHEN $1::text IS NULL THEN 0 ELSE ts_rank(a.search_tsv, plainto_tsquery('simple', $1)) END AS rank
             FROM axiom.catalog_assets a
             WHERE a.status <> 'removed'
               AND ($1::text IS NULL OR a.search_tsv @@ plainto_tsquery('simple', $1)
                    OR a.name ILIKE $2 ESCAPE '\\' OR a.qualified_name ILIKE $2 ESCAPE '\\')
               AND ($3::text IS NULL OR a.asset_type = $3)
               AND ($4::text IS NULL OR a.domain = $4)
               AND (NOT $5 OR a.certification = 'certified')
               AND ($6::text IS NULL OR EXISTS (SELECT 1 FROM axiom.catalog_asset_tags t
                    WHERE t.tenant_id = a.tenant_id AND t.asset_id = a.id AND t.key = $6 AND ($7::text IS NULL OR t.value = $7)))
               AND ($8::text IS NULL OR EXISTS (SELECT 1 FROM axiom.catalog_asset_labels l
                    WHERE l.tenant_id = a.tenant_id AND l.asset_id = a.id AND l.label = $8))
             ORDER BY (a.certification = 'certified') DESC, rank DESC, a.qualified_name, a.id
             LIMIT $9 OFFSET $10"
        ))
        .bind(text.as_deref())
        .bind(pattern.as_deref())
        .bind(q.asset_type.map(AssetType::as_str))
        .bind(q.domain.as_deref())
        .bind(q.certified_only)
        .bind(q.tag_key.as_deref())
        .bind(q.tag_value.as_deref())
        .bind(q.label.as_deref())
        .bind(BATCH)
        .bind(offset)
        .fetch_all(&mut *conn)
        .await
        .map_err(db)?;
        let n = rows.len() as i64;
        for r in &rows {
            let asset = asset_row(r)?;
            let Some(fields) = viewer.visible_fields(&asset.sec()) else { continue };
            let name_hit: bool = r.try_get("name_hit").map_err(db)?;
            if text.is_some() && !name_hit && !fields.contains("description") {
                continue;
            }
            if q.tag_key.is_some() && !fields.contains("tags") {
                continue;
            }
            if q.label.is_some() && !fields.contains("classifications") {
                continue;
            }
            hits.push(SearchHit { asset, fields });
            if hits.len() > q.limit {
                break;
            }
        }
        if n < BATCH {
            break;
        }
        offset += BATCH;
    }
    let has_more = hits.len() > q.limit;
    hits.truncate(q.limit);
    Ok((hits, has_more))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn like_patterns_escape_wildcards() {
        assert_eq!(like_pattern("a_b%c\\"), "%a\\_b\\%c\\\\%");
    }
}
