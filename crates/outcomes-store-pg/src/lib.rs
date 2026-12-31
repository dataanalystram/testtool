//! PostgreSQL side of Axiom outcomes (M6).
//!
//! Every function takes a connection that is ALREADY inside a tenant-bound transaction with the
//! authenticated principal bound (`TenantDb::begin_as`), so row-level security confines each
//! statement to one tenant and the block-H triggers can check authorship, separation of duties
//! and MFA against the bound principal. The caller is described by a
//! [`SecurityContext`](axiom_ontology::SecurityContext); its subject id is the actor written to
//! every row and its MFA flag is the one approvals and certifications check (the database checks
//! the bound principal's flag again).
//!
//! Visibility: every record carries markings (and, where it holds measured values, a
//! clearance). A record the caller may not see is treated exactly as a missing one
//! (hidden == missing): `get` returns `None`, writes that need it answer `NotFound`.
//!
//! * [`definitions`] - outcome definitions: validated, pinned to an existing metric version.
//! * [`contracts`] - outcome contracts: immutable versions, MFA approval, no self-approval.
//! * [`observations`] - measure a KPI through the M4 metric evaluation and store it.
//! * [`recommendations`] - insight -> proposed action (the insight must be visible).
//! * [`actions`] - `axiom.action_taken/v1` ingestion (idempotent).
//! * [`analysis`] - progress (status) and deterministic attribution for one reader.
//! * [`ledger`] - value ledger: append, certify (MFA, SoD), reverse, totals.
//! * [`feed`] - Home feed: insights + outcome breaches + per-user state.

/// A statement assembled ONLY from this crate's constant column lists / clauses (never from
/// input; every value is a bind parameter), marked as such for sqlx.
macro_rules! sql {
    ($($t:tt)*) => {
        sqlx::AssertSqlSafe(format!($($t)*))
    };
}

pub mod actions;
pub mod analysis;
pub mod contracts;
pub mod definitions;
pub mod feed;
pub mod ledger;
pub mod observations;
pub mod recommendations;

use std::collections::BTreeSet;

use axiom_authorization::Classification;
use axiom_intelligence::Label;
use axiom_ontology::{OntologyError, SecurityContext};
use axiom_outcomes::ledger::LedgerError;
use axiom_outcomes::{Decimal, Issue, MoneyError, Reader};
use serde::Serialize;
use serde_json::Value;

/// Errors of the outcomes store.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The document or request failed validation (422).
    #[error("validation failed")]
    Invalid(Vec<Issue>),
    /// Missing OR not visible to the caller (indistinguishable, 404).
    #[error("not found")]
    NotFound,
    /// Refused by a rule (separation of duties, MFA, markings; 403).
    #[error("forbidden: {0}")]
    Forbidden(String),
    /// Conflicts with stored state (already approved, key reused; 409).
    #[error("conflict: {0}")]
    Conflict(String),
    /// Well-formed but cannot be computed or recorded (nothing to record, overflow; 422).
    #[error("unprocessable: {0}")]
    Unprocessable(String),
    /// From the intelligence store (metric evaluation, insights).
    #[error(transparent)]
    Intel(Box<axiom_intelligence_store_pg::Error>),
    #[error("database error: {0}")]
    Db(Box<sqlx::Error>),
    #[error("corrupt stored record: {0}")]
    Corrupt(String),
}

impl From<axiom_intelligence_store_pg::Error> for Error {
    fn from(e: axiom_intelligence_store_pg::Error) -> Self {
        Error::Intel(Box::new(e))
    }
}

impl From<OntologyError> for Error {
    fn from(e: OntologyError) -> Self {
        Error::Intel(Box::new(e.into()))
    }
}

impl From<sqlx::Error> for Error {
    fn from(e: sqlx::Error) -> Self {
        let code = e.as_database_error().and_then(|d| d.code()).map(|c| c.into_owned());
        match code.as_deref() {
            Some("23505") => Error::Conflict("a record with this key already exists".into()),
            Some("42501") => Error::Forbidden("refused by the database guard".into()),
            _ => Error::Db(Box::new(e)),
        }
    }
}

impl From<MoneyError> for Error {
    fn from(e: MoneyError) -> Self {
        Error::Unprocessable(e.to_string())
    }
}

impl From<LedgerError> for Error {
    fn from(e: LedgerError) -> Self {
        Error::Unprocessable(e.to_string())
    }
}

/// The reader a security context describes: the subject's clearance and held markings.
pub fn reader(sec: &SecurityContext) -> Reader {
    Reader { clearance: sec.subject.clearance, markings: sec.markings.clone() }
}

pub(crate) fn label_of(s: &str) -> Result<Label, Error> {
    serde_json::from_value(Value::String(s.to_string())).map_err(|e| Error::Corrupt(format!("label {s}: {e}")))
}

pub(crate) fn class_of(s: &str) -> Result<Classification, Error> {
    serde_json::from_value(Value::String(s.to_string())).map_err(|e| Error::Corrupt(format!("classification {s}: {e}")))
}

pub(crate) fn dec(s: &str) -> Result<Decimal, Error> {
    Decimal::parse(s).map_err(|e| Error::Corrupt(e.to_string()))
}

pub(crate) fn set_of(v: Vec<String>) -> BTreeSet<String> {
    v.into_iter().collect()
}

pub(crate) fn vec_of(s: &BTreeSet<String>) -> Vec<String> {
    s.iter().cloned().collect()
}

pub(crate) fn to_json<T: Serialize>(v: &T) -> Result<Value, Error> {
    serde_json::to_value(v).map_err(|e| Error::Corrupt(e.to_string()))
}

pub(crate) fn printable(s: &str, min: usize, max: usize) -> bool {
    let n = s.chars().count();
    n >= min && n <= max && !s.chars().any(|c| c.is_control() && c != '\n')
}

/// Hard cap on rows read for one outcome (observations, actions, recommendations, entries).
/// Reading more fails instead of computing over a partial history. The cap counts only rows the
/// reader may see: the visibility rule (markings held, clearance at most the reader's) is applied
/// in SQL before the LIMIT (and again in Rust), so a refusal reveals nothing about hidden rows.
pub const MAX_ROWS: i64 = 10_000;

/// The SQL form of the reader visibility rule: `markings <@ $held AND clearance = ANY($levels)`.
pub(crate) fn visibility(r: &Reader) -> (Vec<String>, Vec<String>) {
    use axiom_outcomes::observe::classification_str;
    let levels = [Classification::Public, Classification::Internal, Classification::Confidential, Classification::Restricted]
        .into_iter()
        .filter(|c| *c <= r.clearance)
        .map(|c| classification_str(c).to_string())
        .collect();
    (r.markings.iter().cloned().collect(), levels)
}

pub(crate) fn bounded<T>(rows: Vec<T>, what: &str) -> Result<Vec<T>, Error> {
    if i64::try_from(rows.len()).unwrap_or(i64::MAX) > MAX_ROWS {
        return Err(Error::Unprocessable(format!("more than {MAX_ROWS} {what}; narrow the request")));
    }
    Ok(rows)
}
