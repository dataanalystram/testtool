//! Outcome contracts (`axiom.outcome_contracts`): commercial outcome-based pricing terms.
//!
//! * Each save is a new immutable version of a contract that pins one outcome version; the
//!   outcome version must exist and be visible to the author (otherwise the same "no such
//!   outcome version" issue is reported, hidden == missing).
//! * A version becomes binding only by ONE approval, by a human other than its author, with
//!   MFA. The application refuses first (403 / 409); the database trigger refuses again against
//!   the bound principal, so a bypass of this code still cannot approve.
//! * A contract is visible exactly when the outcome version it pins is visible.

use std::collections::BTreeSet;

use axiom_ontology::SecurityContext;
use axiom_outcomes::Issue;
use axiom_outcomes::contract::OutcomeContractSpec;
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use crate::{Error, definitions, set_of, to_json};

/// One stored contract version.
#[derive(Debug, Clone, Serialize)]
pub struct ContractVersion {
    pub id: Uuid,
    pub name: String,
    pub version: i32,
    pub spec: OutcomeContractSpec,
    pub spec_sha256: String,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub approved: bool,
    pub approved_by: Option<String>,
    pub approved_at: Option<DateTime<Utc>>,
    /// Markings of the pinned outcome version (who may see this contract).
    pub markings: BTreeSet<String>,
}

const SELECT: &str = "SELECT c.id, c.name, c.version, c.spec, c.spec_sha256, c.created_by, c.created_at, c.approved, c.approved_by,
        c.approved_at, d.markings AS outcome_markings
    FROM axiom.outcome_contracts c
    JOIN axiom.outcome_definitions d ON d.tenant_id = c.tenant_id AND d.name = c.outcome_name AND d.version = c.outcome_version";

fn from_row(r: &PgRow) -> Result<ContractVersion, Error> {
    let spec: Value = r.try_get("spec")?;
    let spec: OutcomeContractSpec = serde_json::from_value(spec).map_err(|e| Error::Corrupt(format!("stored contract spec: {e}")))?;
    let markings: Vec<String> = r.try_get("outcome_markings")?;
    Ok(ContractVersion {
        id: r.try_get("id")?,
        name: r.try_get("name")?,
        version: r.try_get("version")?,
        spec,
        spec_sha256: r.try_get("spec_sha256")?,
        created_by: r.try_get("created_by")?,
        created_at: r.try_get("created_at")?,
        approved: r.try_get("approved")?,
        approved_by: r.try_get("approved_by")?,
        approved_at: r.try_get("approved_at")?,
        markings: set_of(markings),
    })
}

fn visible(sec: &SecurityContext, c: &ContractVersion) -> bool {
    c.markings.is_subset(&sec.markings)
}

/// Validate and save a new version of the contract the document names, authored by the caller.
pub async fn save(conn: &mut PgConnection, sec: &SecurityContext, body: &[u8]) -> Result<ContractVersion, Error> {
    let spec = OutcomeContractSpec::parse_json(body).map_err(Error::Invalid)?;
    let Some(ov) = definitions::get(conn, sec, &spec.outcome, Some(spec.outcome_version)).await? else {
        return Err(Error::Invalid(vec![Issue::new("outcome", "no such outcome version")]));
    };
    // Currency / unit reconciliation: no implicit exchange rate.
    spec.check_outcome(&ov.spec, ov.version).map_err(Error::Invalid)?;
    // A name whose newest version is hidden from the caller cannot be extended.
    if get(conn, sec, &spec.name, None).await?.is_none() {
        let taken: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM axiom.outcome_contracts WHERE name = $1)")
            .bind(&spec.name)
            .fetch_one(&mut *conn)
            .await?;
        if taken {
            return Err(Error::Conflict("this contract name is not available".into()));
        }
    }
    let next: i32 = sqlx::query_scalar("SELECT coalesce(max(version), 0) + 1 FROM axiom.outcome_contracts WHERE name = $1")
        .bind(&spec.name)
        .fetch_one(&mut *conn)
        .await?;
    sqlx::query(
        "INSERT INTO axiom.outcome_contracts (name, version, spec, spec_sha256, outcome_name, outcome_version, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(&spec.name)
    .bind(next)
    .bind(to_json(&spec)?)
    .bind(spec.sha256())
    .bind(&spec.outcome)
    .bind(spec.outcome_version)
    .bind(&sec.subject.id)
    .execute(&mut *conn)
    .await?;
    get(conn, sec, &spec.name, Some(next)).await?.ok_or(Error::NotFound)
}

/// One version (`None` = newest). `None` when missing or hidden.
pub async fn get(
    conn: &mut PgConnection,
    sec: &SecurityContext,
    name: &str,
    version: Option<i32>,
) -> Result<Option<ContractVersion>, Error> {
    let row = sqlx::query(sql!("{SELECT} WHERE c.name = $1 AND ($2::integer IS NULL OR c.version = $2) ORDER BY c.version DESC LIMIT 1"))
        .bind(name)
        .bind(version)
        .fetch_optional(&mut *conn)
        .await?;
    let Some(row) = row else { return Ok(None) };
    let c = from_row(&row)?;
    Ok(visible(sec, &c).then_some(c))
}

/// The newest version of every contract whose newest version the caller may see.
pub async fn list(conn: &mut PgConnection, sec: &SecurityContext) -> Result<Vec<ContractVersion>, Error> {
    let rows = sqlx::query(sql!("SELECT DISTINCT ON (x.name) x.* FROM ({SELECT}) x ORDER BY x.name, x.version DESC LIMIT 1000"))
        .fetch_all(&mut *conn)
        .await?;
    let mut out = Vec::new();
    for r in &rows {
        let c = from_row(r)?;
        if visible(sec, &c) {
            out.push(c);
        }
    }
    Ok(out)
}

/// Approve `name`@`version` as the caller. `NotFound` when missing or hidden; `Forbidden` without
/// MFA or for the author; `Conflict` when already approved.
pub async fn approve(conn: &mut PgConnection, sec: &SecurityContext, name: &str, version: i32) -> Result<ContractVersion, Error> {
    let c = get(conn, sec, name, Some(version)).await?.ok_or(Error::NotFound)?;
    if !sec.subject.mfa {
        return Err(Error::Forbidden("approving a contract requires multi-factor authentication".into()));
    }
    if c.created_by == sec.subject.id {
        return Err(Error::Forbidden("separation of duties: the author cannot approve their own contract".into()));
    }
    if c.approved {
        return Err(Error::Conflict("this contract version is already approved".into()));
    }
    sqlx::query(
        "UPDATE axiom.outcome_contracts SET approved = true, approved_by = $3, approved_at = now(), approved_mfa = true
         WHERE name = $1 AND version = $2",
    )
    .bind(name)
    .bind(version)
    .bind(&sec.subject.id)
    .execute(&mut *conn)
    .await?;
    get(conn, sec, name, Some(version)).await?.ok_or(Error::NotFound)
}
