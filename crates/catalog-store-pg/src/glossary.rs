//! Business glossary storage: glossaries, nested categories, terms, typed relations and
//! term-to-asset links.

use axiom_catalog::CatalogError;
use axiom_catalog::glossary::{TermRelation, TermStatus, canonical_pair, child_depth, validate_definition, validate_name};
use serde::Serialize;
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use crate::db;

pub async fn create_glossary(conn: &mut PgConnection, name: &str, description: Option<&str>, actor: &str) -> Result<Uuid, CatalogError> {
    validate_name(name)?;
    if let Some(d) = description {
        validate_definition(d)?;
    }
    sqlx::query_scalar("INSERT INTO axiom.catalog_glossaries (name, description, created_by) VALUES ($1, $2, $3) RETURNING id")
        .bind(name)
        .bind(description)
        .bind(actor)
        .fetch_one(&mut *conn)
        .await
        .map_err(db)
}

pub async fn glossary_exists(conn: &mut PgConnection, id: Uuid) -> Result<bool, CatalogError> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM axiom.catalog_glossaries WHERE id = $1)")
        .bind(id)
        .fetch_one(&mut *conn)
        .await
        .map_err(db)
}

/// Create a category; `parent` must be a category of the same glossary. Depth is capped.
pub async fn create_category(
    conn: &mut PgConnection,
    glossary: Uuid,
    parent: Option<Uuid>,
    name: &str,
    actor: &str,
) -> Result<Uuid, CatalogError> {
    validate_name(name)?;
    let parent_depth = match parent {
        None => None,
        Some(p) => {
            let d: Option<i32> =
                sqlx::query_scalar("SELECT depth FROM axiom.catalog_glossary_categories WHERE id = $1 AND glossary_id = $2")
                    .bind(p)
                    .bind(glossary)
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(db)?;
            Some(d.ok_or(CatalogError::NotFound)?)
        }
    };
    let depth = child_depth(parent_depth)?;
    sqlx::query_scalar(
        "INSERT INTO axiom.catalog_glossary_categories (glossary_id, parent_id, name, depth, created_by) VALUES ($1, $2, $3, $4, $5)
         RETURNING id",
    )
    .bind(glossary)
    .bind(parent)
    .bind(name)
    .bind(depth)
    .bind(actor)
    .fetch_one(&mut *conn)
    .await
    .map_err(db)
}

pub async fn create_term(
    conn: &mut PgConnection,
    glossary: Uuid,
    category: Option<Uuid>,
    name: &str,
    definition: &str,
    actor: &str,
) -> Result<Uuid, CatalogError> {
    validate_name(name)?;
    validate_definition(definition)?;
    if let Some(c) = category {
        let ok: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM axiom.catalog_glossary_categories WHERE id = $1 AND glossary_id = $2)")
                .bind(c)
                .bind(glossary)
                .fetch_one(&mut *conn)
                .await
                .map_err(db)?;
        if !ok {
            return Err(CatalogError::NotFound);
        }
    }
    sqlx::query_scalar(
        "INSERT INTO axiom.catalog_glossary_terms (glossary_id, category_id, name, definition, created_by) VALUES ($1, $2, $3, $4, $5)
         RETURNING id",
    )
    .bind(glossary)
    .bind(category)
    .bind(name)
    .bind(definition)
    .bind(actor)
    .fetch_one(&mut *conn)
    .await
    .map_err(db)
}

pub async fn set_term_status(conn: &mut PgConnection, term: Uuid, status: TermStatus) -> Result<bool, CatalogError> {
    let n = sqlx::query("UPDATE axiom.catalog_glossary_terms SET status = $2 WHERE id = $1")
        .bind(term)
        .bind(status.as_str())
        .execute(&mut *conn)
        .await
        .map_err(db)?
        .rows_affected();
    Ok(n == 1)
}

pub async fn relate_terms(conn: &mut PgConnection, a: Uuid, rel: TermRelation, b: Uuid, actor: &str) -> Result<(), CatalogError> {
    let (s, t) = canonical_pair(rel, a, b)?;
    sqlx::query(
        "INSERT INTO axiom.catalog_term_relations (source_term, relation, target_term, created_by) VALUES ($1, $2, $3, $4)
         ON CONFLICT (tenant_id, source_term, relation, target_term) DO NOTHING",
    )
    .bind(s)
    .bind(rel.as_str())
    .bind(t)
    .bind(actor)
    .execute(&mut *conn)
    .await
    .map_err(db)?;
    Ok(())
}

pub async fn link_term_asset(conn: &mut PgConnection, term: Uuid, asset: Uuid, actor: &str) -> Result<(), CatalogError> {
    sqlx::query(
        "INSERT INTO axiom.catalog_term_assets (term_id, asset_id, linked_by) VALUES ($1, $2, $3)
         ON CONFLICT (tenant_id, term_id, asset_id) DO NOTHING",
    )
    .bind(term)
    .bind(asset)
    .bind(actor)
    .execute(&mut *conn)
    .await
    .map_err(db)?;
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CategoryRow {
    pub id: Uuid,
    pub parent_id: Option<Uuid>,
    pub name: String,
    pub depth: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TermRow {
    pub id: Uuid,
    pub category_id: Option<Uuid>,
    pub name: String,
    pub definition: String,
    pub status: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RelationRow {
    pub source_term: Uuid,
    pub relation: String,
    pub target_term: Uuid,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GlossaryTree {
    pub id: Uuid,
    pub name: String,
    pub description: Option<String>,
    pub categories: Vec<CategoryRow>,
    pub terms: Vec<TermRow>,
    pub relations: Vec<RelationRow>,
}

pub async fn glossary(conn: &mut PgConnection, id: Uuid) -> Result<Option<GlossaryTree>, CatalogError> {
    let g: Option<(String, Option<String>)> = sqlx::query_as("SELECT name, description FROM axiom.catalog_glossaries WHERE id = $1")
        .bind(id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(db)?;
    let Some((name, description)) = g else { return Ok(None) };
    let categories =
        sqlx::query("SELECT id, parent_id, name, depth FROM axiom.catalog_glossary_categories WHERE glossary_id = $1 ORDER BY depth, name")
            .bind(id)
            .fetch_all(&mut *conn)
            .await
            .map_err(db)?
            .iter()
            .map(|r| {
                Ok(CategoryRow {
                    id: r.try_get("id").map_err(db)?,
                    parent_id: r.try_get("parent_id").map_err(db)?,
                    name: r.try_get("name").map_err(db)?,
                    depth: r.try_get("depth").map_err(db)?,
                })
            })
            .collect::<Result<Vec<_>, CatalogError>>()?;
    let terms = sqlx::query(
        "SELECT id, category_id, name, definition, status FROM axiom.catalog_glossary_terms WHERE glossary_id = $1 ORDER BY name",
    )
    .bind(id)
    .fetch_all(&mut *conn)
    .await
    .map_err(db)?
    .iter()
    .map(|r| {
        Ok(TermRow {
            id: r.try_get("id").map_err(db)?,
            category_id: r.try_get("category_id").map_err(db)?,
            name: r.try_get("name").map_err(db)?,
            definition: r.try_get("definition").map_err(db)?,
            status: r.try_get("status").map_err(db)?,
        })
    })
    .collect::<Result<Vec<_>, CatalogError>>()?;
    let relations: Vec<(Uuid, String, Uuid)> = sqlx::query_as(
        "SELECT r.source_term, r.relation, r.target_term FROM axiom.catalog_term_relations r
         JOIN axiom.catalog_glossary_terms t ON t.tenant_id = r.tenant_id AND t.id = r.source_term
         WHERE t.glossary_id = $1 ORDER BY 1, 2, 3",
    )
    .bind(id)
    .fetch_all(&mut *conn)
    .await
    .map_err(db)?;
    Ok(Some(GlossaryTree {
        id,
        name,
        description,
        categories,
        terms,
        relations: relations.into_iter().map(|(s, r, t)| RelationRow { source_term: s, relation: r, target_term: t }).collect(),
    }))
}

/// Terms linked to an asset: (term id, term name, glossary id).
pub async fn asset_terms(conn: &mut PgConnection, asset: Uuid) -> Result<Vec<(Uuid, String, Uuid)>, CatalogError> {
    sqlx::query_as(
        "SELECT t.id, t.name, t.glossary_id FROM axiom.catalog_term_assets x
         JOIN axiom.catalog_glossary_terms t ON t.tenant_id = x.tenant_id AND t.id = x.term_id
         WHERE x.asset_id = $1 ORDER BY t.name",
    )
    .bind(asset)
    .fetch_all(&mut *conn)
    .await
    .map_err(db)
}

/// Assets linked to a term (unfiltered; callers filter by visibility).
pub async fn term_assets(conn: &mut PgConnection, term: Uuid) -> Result<Vec<Uuid>, CatalogError> {
    sqlx::query_scalar("SELECT asset_id FROM axiom.catalog_term_assets WHERE term_id = $1 ORDER BY asset_id")
        .bind(term)
        .fetch_all(&mut *conn)
        .await
        .map_err(db)
}

pub async fn term_exists(conn: &mut PgConnection, term: Uuid) -> Result<bool, CatalogError> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM axiom.catalog_glossary_terms WHERE id = $1)")
        .bind(term)
        .fetch_one(&mut *conn)
        .await
        .map_err(db)
}
