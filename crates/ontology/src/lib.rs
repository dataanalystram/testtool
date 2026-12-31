//! Axiom ontology engine (M1) — storage-independent core.
//!
//! * [`model`] - technology-neutral definitions: object types, properties, shared properties,
//!   interfaces, link types with cardinality and assertion levels, action types, function
//!   contracts and business event types.
//! * [`validate`] - schema validation of definitions, instances and events.
//! * [`impact`] - dependency tracking and change impact analysis between versions.
//! * [`security`] - the security context every read passes through.
//! * [`traverse`] - security-aware, bounded, cycle-safe graph traversal over any
//!   [`traverse::GraphBackend`] (PostgreSQL today, a graph engine projection later).
//! * [`api`] - the storage-independent store interfaces ([`api::OntologyStore`],
//!   [`api::GraphQuery`]) and the [`api::Caller`].
//! * [`io`] - ontology import / export (JSON and YAML).
//! * [`contract`] - mapping to the shared `axiom-contracts` ontology types.
//!
//! The PostgreSQL implementation lives in `axiom-ontology-store-pg`; nothing in this crate knows
//! SQL (the optional `sqlx` feature only adds an error conversion).

pub mod api;
pub mod contract;
pub mod impact;
pub mod io;
pub mod model;
pub mod security;
pub mod traverse;
pub mod validate;
pub mod values;

#[cfg(test)]
mod model_rules_tests;
#[cfg(test)]
mod traverse_tests;

pub use api::{Caller, EventInput, EventRecord, GraphQuery, OntologyStore, SearchRequest, SearchResult};
pub use model::*;
pub use security::{EvidenceRecord, LinkRecord, MarkingRemoval, ObjectRecord, SecurityContext, VisibleObject};
pub use traverse::{Direction, GraphBackend, GraphPath, Subgraph, TraversalRequest};
pub use validate::Issue;

#[derive(Debug, thiserror::Error)]
pub enum OntologyError {
    #[error("validation failed: {0:?}")]
    Invalid(Vec<Issue>),
    #[error("cardinality violated: {0}")]
    Cardinality(String),
    /// The object does not exist or the caller may not see it (deliberately indistinguishable).
    #[error("not found")]
    NotFound,
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("conflict: {0}")]
    Conflict(String),
    /// The read would examine more rows than the engine allows; it fails instead of returning a
    /// partial (and therefore wrong) total. Narrow the query.
    #[error("query too large: {0}")]
    TooLarge(String),
    #[error("stored ontology is corrupt: {0}")]
    Corrupt(String),
    #[error("database error: {0}")]
    Database(String),
}

impl OntologyError {
    pub fn invalid(path: impl Into<String>, message: impl Into<String>) -> Self {
        OntologyError::Invalid(vec![Issue { path: path.into(), message: message.into() }])
    }
}

#[cfg(feature = "sqlx")]
impl From<sqlx::Error> for OntologyError {
    fn from(e: sqlx::Error) -> Self {
        OntologyError::Database(e.to_string())
    }
}
