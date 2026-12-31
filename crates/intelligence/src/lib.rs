//! Axiom enterprise intelligence (M4), deterministic first.
//!
//! Everything here is computed from a [`snapshot::Snapshot`]: the objects and links of one tenant
//! that ONE caller may see, built by [`snapshot::Snapshot::secure`] through the ontology's
//! [`axiom_ontology::SecurityContext`] (the same visibility, redaction and validity decision every
//! M1 read uses). A calculation therefore never reads a hidden object, a hidden property value or a
//! link with a hidden endpoint, so no total, count, ratio or ranking can be moved by hidden data.
//!
//! * [`label`] - FACT / DERIVED / INFERRED / PREDICTED.
//! * [`explain`] - typed explanations: inputs, formula id and version, parameters, evidence ids.
//! * [`snapshot`] - the secure, in-memory view the engine reads.
//! * [`formulas`] - the registry of deterministic formulas (id, version, label, definition).
//! * [`calc`] - financial exposure, revenue concentration, renewal / churn risk, margin risk.
//! * [`model`] - the pluggable prediction interface (no model is called in this milestone).
//! * [`questions`] - the five directive questions answered from the calculations.
//! * [`insight`] - the `axiom.insight/v1` record that feeds Outcomes (M6) and the Home feed.
//! * [`metric`] - metric definitions: restricted YAML (link paths, no joins, no SQL), validation
//!   against the published ontology, and secure evaluation.
//!
//! Nothing in this crate knows SQL; `axiom-intelligence-store-pg` loads snapshots and stores
//! metric definitions.

pub mod calc;
pub mod explain;
pub mod formulas;
pub mod insight;
pub mod label;
pub mod metric;
pub mod model;
pub mod questions;
pub mod snapshot;

pub use explain::{EvidenceRef, Explanation, InputRef};
pub use label::Label;
pub use snapshot::Snapshot;

/// Errors of the intelligence engine.
#[derive(Debug, thiserror::Error)]
pub enum IntelError {
    /// A definition (metric) or request is invalid; each issue names a path and a message.
    #[error("invalid: {0:?}")]
    Invalid(Vec<axiom_ontology::Issue>),
    /// A sum exceeded the representable range (never silently wrapped or saturated).
    #[error("arithmetic overflow in {0}")]
    Overflow(String),
}

impl IntelError {
    pub fn invalid(path: impl Into<String>, message: impl Into<String>) -> Self {
        IntelError::Invalid(vec![axiom_ontology::Issue { path: path.into(), message: message.into() }])
    }
}
