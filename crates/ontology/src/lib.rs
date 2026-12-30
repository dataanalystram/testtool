//! Axiom ontology engine (M1).
//!
//! * [`model`] - technology-neutral definitions: object types, properties, shared properties,
//!   interfaces, link types with cardinality, action types and function contracts.
//! * [`validate`] - schema validation of definitions and instances.
//! * [`impact`] - dependency tracking and change impact analysis between versions.
//! * [`security`] - the security context every read passes through.
//! * [`store`] - the PostgreSQL implementation: versioned drafts/published definitions,
//!   instances with stable + source-system ids, provenance, temporal validity, classification,
//!   markings, typed links with assertion levels, evidence, and security-aware search, counts,
//!   traversal and source lookup.
//! * [`usecase`] - the first business use case (synthetic multi-system customer exposure).

pub mod impact;
pub mod model;
pub mod security;
pub mod store;
pub mod usecase;
pub mod validate;

pub use model::*;
pub use security::{EvidenceRecord, LinkRecord, ObjectRecord, SecurityContext, VisibleObject};
pub use validate::Issue;

#[derive(Debug, thiserror::Error)]
pub enum OntologyError {
    #[error("validation failed: {0:?}")]
    Invalid(Vec<Issue>),
    #[error("cardinality violated: {0}")]
    Cardinality(String),
    #[error("not found")]
    NotFound,
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("stored ontology is corrupt: {0}")]
    Corrupt(String),
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),
}
