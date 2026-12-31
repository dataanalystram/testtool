//! PostgreSQL side of the Axiom agent runtime (M5). Every function runs inside a tenant-bound
//! transaction ([`axiom_tenancy::TenantTx`]); RLS confines it to one tenant and the database
//! functions see the bound principal.
//!
//! * [`queue`] - durable job queue (SKIP LOCKED leases, retries, dead letter).
//! * [`registry`] - agent definitions (append-only versions) published as catalog AI assets.
//! * [`kill`] - per-tenant / per-agent kill switches (MFA humans only).
//! * [`store`] - runs, steps, model-call audit, drafts and their review decisions.
//! * [`tools`] - the read tools, executed with the agent session's security context.
//! * [`exec`] - the governed action-rule executor (permit + approval + revalidation + outbox +
//!   audit + compensation record, one transaction).
//! * [`worker`] - the job worker (plan and execute jobs).

pub mod exec;
pub mod kill;
pub mod queue;
pub mod registry;
pub mod store;
pub mod tools;
pub mod worker;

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
    #[error("stored data is corrupt: {0}")]
    Corrupt(String),
    #[error("database error: {0}")]
    Database(String),
}

impl From<sqlx::Error> for StoreError {
    fn from(e: sqlx::Error) -> Self {
        match e.as_database_error().and_then(|d| d.code()).as_deref() {
            Some("42501") => StoreError::Forbidden("refused by the database".into()),
            Some("23505") => StoreError::Conflict("duplicate".into()),
            Some("40001") | Some("40P01") => StoreError::Conflict("concurrent update; retry".into()),
            _ => StoreError::Database(e.to_string()),
        }
    }
}

impl From<axiom_agents::AgentError> for StoreError {
    fn from(e: axiom_agents::AgentError) -> Self {
        use axiom_agents::AgentError as A;
        match e {
            A::Invalid(m) | A::NotExecutable(m) => StoreError::Invalid(m),
            A::NotFound => StoreError::NotFound,
            A::Forbidden(m) => StoreError::Forbidden(m),
            A::Conflict(m) => StoreError::Conflict(m),
            A::Killed => StoreError::Forbidden("kill switch engaged".into()),
            A::Storage(m) => StoreError::Database(m),
        }
    }
}

impl From<axiom_ontology::OntologyError> for StoreError {
    fn from(e: axiom_ontology::OntologyError) -> Self {
        use axiom_ontology::OntologyError as O;
        match e {
            O::NotFound => StoreError::NotFound,
            O::Invalid(i) => StoreError::Invalid(i.iter().map(|x| format!("{}: {}", x.path, x.message)).collect::<Vec<_>>().join("; ")),
            O::Cardinality(m) | O::Conflict(m) => StoreError::Conflict(m),
            O::Forbidden(m) => StoreError::Forbidden(m),
            O::TooLarge(m) => StoreError::Invalid(m),
            O::Corrupt(m) => StoreError::Corrupt(m),
            O::Database(m) => StoreError::Database(m),
        }
    }
}

impl From<axiom_audit::AuditError> for StoreError {
    fn from(e: axiom_audit::AuditError) -> Self {
        StoreError::Database(e.to_string())
    }
}

impl From<axiom_events::EventError> for StoreError {
    fn from(e: axiom_events::EventError) -> Self {
        StoreError::Database(e.to_string())
    }
}

impl From<axiom_tenancy::TenancyError> for StoreError {
    fn from(e: axiom_tenancy::TenancyError) -> Self {
        StoreError::Database(e.to_string())
    }
}

impl From<axiom_catalog::CatalogError> for StoreError {
    fn from(e: axiom_catalog::CatalogError) -> Self {
        StoreError::Database(e.to_string())
    }
}

impl From<serde_json::Error> for StoreError {
    fn from(e: serde_json::Error) -> Self {
        StoreError::Corrupt(e.to_string())
    }
}

/// SHA-256 hex of a string.
pub fn sha256_hex(s: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(s.as_bytes()))
}

/// The worker's service principal id (queue bookkeeping transactions).
pub const WORKER_PRINCIPAL: &str = "axiom-agent-worker";
