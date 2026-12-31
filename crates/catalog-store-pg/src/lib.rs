//! PostgreSQL storage of the Axiom catalog.
//!
//! Every function takes a connection that is ALREADY inside a tenant-bound transaction
//! (`TenantTx::conn()`), so row-level security confines every statement to one tenant; the
//! access-request functions additionally need a principal bound to that transaction
//! (`TenantDb::begin_as`), which database triggers check. Security filtering of reads
//! (visibility, field redaction) is applied by the callers through `axiom_catalog::security`,
//! identically for every backend; [`search`] and [`lineage::PgLineage`] take the caller's
//! [`axiom_catalog::security::Viewer`] and never return hidden assets.

/// `format!` for SQL built only from constants of this crate (never from input).
macro_rules! sqlf {
    ($($t:tt)*) => {
        sqlx::AssertSqlSafe(format!($($t)*))
    };
}

pub mod assets;
pub mod discovery;
pub mod glossary;
pub mod governance;
pub mod lineage;
pub mod requests;
pub mod search;

use std::collections::BTreeSet;

use axiom_authorization::Classification;
use axiom_catalog::CatalogError;
use axiom_catalog::model::{AssetStatus, AssetType, Certification};
use axiom_catalog::security::AssetSec;
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use sqlx::Row;
use sqlx::postgres::PgRow;
use uuid::Uuid;

/// Map a database error onto the catalog error model without leaking SQL details.
pub fn db(e: sqlx::Error) -> CatalogError {
    if let sqlx::Error::Database(d) = &e {
        match d.code().as_deref() {
            Some("23505") => return CatalogError::Conflict("already exists".into()),
            // A reference to a missing (or other-tenant, invisible under RLS) row.
            Some("23503") => return CatalogError::NotFound,
            Some("23514") | Some("22001") | Some("22P02") => return CatalogError::Invalid("value rejected by a constraint".into()),
            Some("42501") => return CatalogError::Forbidden(d.message().to_string()),
            _ => {}
        }
    }
    CatalogError::Storage(e.to_string())
}

pub(crate) fn corrupt(what: &str) -> CatalogError {
    CatalogError::Storage(format!("corrupt catalog row: {what}"))
}

pub(crate) fn class_of(s: &str) -> Result<Classification, CatalogError> {
    Classification::parse(s).ok_or_else(|| corrupt("classification"))
}

/// An asset as stored (unfiltered; callers redact through the viewer).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AssetRow {
    pub id: Uuid,
    pub asset_type: AssetType,
    pub qualified_name: String,
    pub name: String,
    pub description: Option<String>,
    pub parent_id: Option<Uuid>,
    pub source_id: Option<Uuid>,
    pub attributes: Value,
    pub classification: Classification,
    pub effective_classification: Classification,
    pub domain: Option<String>,
    pub certification: Certification,
    pub certification_note: Option<String>,
    pub certified_by: Option<String>,
    pub status: AssetStatus,
    pub version: i32,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// Technical owner (used by owner-only policy conditions).
    pub owner: Option<String>,
    pub markings: BTreeSet<String>,
    /// Own markings plus every marking of upstream data (lineage).
    pub effective_markings: BTreeSet<String>,
}

impl AssetRow {
    pub fn sec(&self) -> AssetSec {
        AssetSec {
            id: self.id,
            asset_type: self.asset_type,
            owner: self.owner.clone(),
            effective_classification: self.effective_classification,
            domain: self.domain.clone(),
            status: self.status,
            markings: self.effective_markings.clone(),
        }
    }
}

pub(crate) const ASSET_COLS: &str = "a.id, a.asset_type, a.qualified_name, a.name, a.description, a.parent_id, a.source_id, a.attributes, \
     a.classification, a.effective_classification, a.domain, a.markings, a.effective_markings, a.certification, a.certification_note, a.certified_by, a.status, a.version, \
     a.created_by, a.created_at, a.updated_at, \
     (SELECT o.principal_id FROM axiom.catalog_owners o WHERE o.tenant_id = a.tenant_id AND o.asset_id = a.id AND o.role = 'technical_owner') AS owner";

pub(crate) fn asset_row(r: &PgRow) -> Result<AssetRow, CatalogError> {
    let t: String = r.try_get("asset_type").map_err(db)?;
    let c: String = r.try_get("classification").map_err(db)?;
    let e: String = r.try_get("effective_classification").map_err(db)?;
    let cert: String = r.try_get("certification").map_err(db)?;
    let st: String = r.try_get("status").map_err(db)?;
    let markings: Vec<String> = r.try_get("markings").map_err(db)?;
    let effective_markings: Vec<String> = r.try_get("effective_markings").map_err(db)?;
    Ok(AssetRow {
        markings: markings.into_iter().collect(),
        effective_markings: effective_markings.into_iter().collect(),
        id: r.try_get("id").map_err(db)?,
        asset_type: AssetType::parse(&t).ok_or_else(|| corrupt("asset_type"))?,
        qualified_name: r.try_get("qualified_name").map_err(db)?,
        name: r.try_get("name").map_err(db)?,
        description: r.try_get("description").map_err(db)?,
        parent_id: r.try_get("parent_id").map_err(db)?,
        source_id: r.try_get("source_id").map_err(db)?,
        attributes: r.try_get("attributes").map_err(db)?,
        classification: class_of(&c)?,
        effective_classification: class_of(&e)?,
        domain: r.try_get("domain").map_err(db)?,
        certification: Certification::parse(&cert).ok_or_else(|| corrupt("certification"))?,
        certification_note: r.try_get("certification_note").map_err(db)?,
        certified_by: r.try_get("certified_by").map_err(db)?,
        status: AssetStatus::parse(&st).ok_or_else(|| corrupt("status"))?,
        version: r.try_get("version").map_err(db)?,
        created_by: r.try_get("created_by").map_err(db)?,
        created_at: r.try_get("created_at").map_err(db)?,
        updated_at: r.try_get("updated_at").map_err(db)?,
        owner: r.try_get("owner").map_err(db)?,
    })
}
