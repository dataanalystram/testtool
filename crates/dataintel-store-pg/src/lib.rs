//! Axiom M10 on PostgreSQL. Every function takes a transaction that is ALREADY tenant-bound
//! (`TenantDb::begin_as`), so forced row-level security confines it to one tenant and the
//! database guards see the bound principal (actor columns, workflow, separation of duties).
//!
//! * [`discovery`] - versioned snapshots, drift, relationship proposals, drift-blocked mappings,
//!   capability versions, connection tests / health, credential references.
//! * [`mappings`] - mapping versions and the approval workflow.
//! * [`sync`] - resumable, page-by-page incremental sync into the ontology with provenance,
//!   idempotent upserts and deletion propagation.
//! * [`identity`] - identity matching runs and the review queue; relationship decisions.
//! * [`quality`] - DQ metrics, reconciliation reports, provenance reads and the feed.

pub mod discovery;
pub mod identity;
pub mod mappings;
pub mod quality;
pub mod sync;

use axiom_ontology::OntologyError;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("not found")]
    NotFound,
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("invalid: {0}")]
    Invalid(String),
    #[error("connector: {0}")]
    Connector(String),
    #[error("stored data is corrupt: {0}")]
    Corrupt(String),
    #[error("database error: {0}")]
    Database(String),
}

impl From<sqlx::Error> for StoreError {
    fn from(e: sqlx::Error) -> Self {
        match e.as_database_error().and_then(|d| d.code()).as_deref() {
            Some("42501") => StoreError::Forbidden(e.as_database_error().map(|d| d.message().to_string()).unwrap_or_default()),
            Some("23505") => StoreError::Conflict("duplicate".into()),
            Some("23514") => StoreError::Invalid("constraint violated".into()),
            Some("40001") | Some("40P01") => StoreError::Conflict("concurrent update; retry".into()),
            _ => StoreError::Database(e.to_string()),
        }
    }
}

impl From<OntologyError> for StoreError {
    fn from(e: OntologyError) -> Self {
        match e {
            OntologyError::NotFound => StoreError::NotFound,
            OntologyError::Forbidden(m) => StoreError::Forbidden(m),
            OntologyError::Conflict(m) => StoreError::Conflict(m),
            OntologyError::Invalid(i) => StoreError::Invalid(format!("{i:?}")),
            other => StoreError::Database(other.to_string()),
        }
    }
}

impl From<axiom_events::EventError> for StoreError {
    fn from(e: axiom_events::EventError) -> Self {
        StoreError::Database(format!("outbox: {e}"))
    }
}

pub(crate) fn json_err(e: serde_json::Error) -> StoreError {
    StoreError::Corrupt(format!("stored document: {e}"))
}
