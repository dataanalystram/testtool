//! Axiom M10 core: enterprise data intelligence over the read-only M2 connectors and the M1
//! ontology. Everything here is pure (no I/O besides the [`axiom_connector_sdk::Connector`]
//! read calls made by [`discovery::discover`]); persistence, tenancy and authorisation live in
//! `axiom-dataintel-store-pg` and the API.
//!
//! * [`ident`] - identifier guards for vendor names, connector ids and ontology names.
//! * [`discovery`] - schema + custom object discovery into a versionable snapshot, drift.
//! * [`mapping`] - the mapping spec (source object/field -> ontology type/property, transforms,
//!   key), its validation against a snapshot and the published ontology, and drift impact.
//! * [`workflow`] - the mapping approval state machine (draft -> in_review -> approved by a data
//!   steward; separation of duties: author != approver; humans only).
//! * [`materialise`] - connector records -> ontology object drafts with field-level provenance.
//! * [`identity`] - deterministic + fuzzy cross-system identity matching with evidence.
//! * [`relationships`] - relationship proposals from references, lookups and associations.
//! * [`reconcile`] - counts, checksums and field diffs, source vs ontology.
//! * [`dq`] - completeness, uniqueness, validity and freshness metrics against thresholds.
//! * [`suggest`] - mapping suggestions (names, synonyms, type compatibility), validated.
//! * [`health`] - connection testing, connector health, capability versioning.
//! * [`policy`] - resource types and role grants for the central policy engine.
//! * [`contract_shim`] - local mirror of the contracts v0.2 types (swap when INT2 merges).
//!
//! External writes stay impossible: nothing here calls a connector write path (the M2 write gate
//! is compiled out) and the connector trait used has no write method.

pub mod contract_shim;
pub mod discovery;
pub mod dq;
pub mod health;
pub mod ident;
pub mod identity;
pub mod mapping;
pub mod materialise;
pub mod policy;
pub mod reconcile;
pub mod relationships;
pub mod suggest;
pub mod workflow;

#[cfg(any(test, feature = "test-impls"))]
pub mod fixtures;

use sha2::{Digest, Sha256};

/// Lower-case hex SHA-256 of a JSON value's serialisation.
pub fn sha256_json(v: &serde_json::Value) -> String {
    hex::encode(Sha256::digest(serde_json::to_vec(v).unwrap_or_default()))
}

/// Lower-case hex SHA-256 of bytes.
pub fn sha256_bytes(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}
