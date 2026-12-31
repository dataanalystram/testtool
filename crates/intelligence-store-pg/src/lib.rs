//! PostgreSQL side of Axiom intelligence (M4).
//!
//! Every function takes a connection that is ALREADY inside a tenant-bound transaction
//! (`TenantTx::conn()`), so row-level security confines each statement to one tenant, and a
//! [`SecurityContext`](axiom_ontology::SecurityContext) for the caller. Raw rows never leave this
//! crate: they go straight into [`Snapshot::secure`](axiom_intelligence::Snapshot::secure), the
//! single visibility gate the engine reads through.
//!
//! * [`snapshot`] - load the caller's secure snapshot (bounded; over-large reads fail).
//! * [`metrics`] - per-tenant metric definitions: immutable versions, certification.
//! * [`service`] - analysis, the five answers, insights, one customer, metric evaluation.

pub mod metrics;
pub mod service;
pub mod snapshot;

use axiom_intelligence::IntelError;
use axiom_ontology::OntologyError;

/// Errors of the intelligence store.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Ontology(#[from] OntologyError),
    #[error(transparent)]
    Intel(#[from] IntelError),
}

impl From<sqlx::Error> for Error {
    fn from(e: sqlx::Error) -> Self {
        Error::Ontology(OntologyError::from(e))
    }
}
