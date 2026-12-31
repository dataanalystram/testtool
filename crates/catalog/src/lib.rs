//! Axiom M3 catalog and governance: the storage-independent model and its security semantics.
//!
//! The catalog inventories business data AND AI infrastructure as one asset graph:
//!
//! * [`model`] - data sources and assets (databases, schemas, tables, views, columns, files, APIs,
//!   dashboards; models, agents, prompts, tools, workflows, evaluation datasets; processes),
//!   certification, status, ownership roles and asset versioning digests;
//! * [`tags`] - free tags and governed tags with Unity-Catalog-style tag policies (allowed values,
//!   who may assign);
//! * [`classification`] - sensitivity labels (PII, PCI, ...) with a minimum sensitivity level each,
//!   propagated downstream through lineage; the effective classification of an asset is the
//!   maximum of its declared level and every label it carries, so derived data is never less
//!   protected than its source;
//! * [`glossary`] - glossary -> category (<= 5 levels) -> term, typed term relations, term<->asset
//!   links;
//! * [`lineage`] - table- and column-level lineage, dependency and impact analysis with a
//!   security-aware traversal (hidden assets are never returned, never expanded and never
//!   counted);
//! * [`quality`] - declarative data quality rules and result summaries (numbers only, no samples);
//! * [`access`] - access request workflow (request -> approver -> grant; never self-approved);
//! * [`discovery`] - the consumer contract for connector schema-discovery events;
//! * [`security`] - asset visibility and field redaction through the central authorization
//!   crate (`axiom-authorization`), never re-implemented here;
//! * [`policy`] - the catalog role grants Axiom expects a tenant policy to contain.

pub mod access;
pub mod classification;
pub mod discovery;
pub mod glossary;
pub mod lineage;
pub mod model;
pub mod policy;
pub mod quality;
pub mod security;
pub mod tags;

/// Errors of the catalog model. Storage crates map their own errors onto [`CatalogError::Storage`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CatalogError {
    #[error("invalid: {0}")]
    Invalid(String),
    /// Missing, or hidden from the caller: the two are deliberately indistinguishable.
    #[error("not found")]
    NotFound,
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("too large: {0}")]
    TooLarge(String),
    #[error("storage: {0}")]
    Storage(String),
}

pub(crate) fn invalid(msg: impl Into<String>) -> CatalogError {
    CatalogError::Invalid(msg.into())
}

/// True for a short identifier: lowercase ASCII letter, then letters, digits or `_`.
pub fn is_ident(s: &str, max: usize) -> bool {
    let mut b = s.bytes();
    matches!(b.next(), Some(c) if c.is_ascii_lowercase())
        && s.len() <= max
        && s.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}

/// Human text: non-empty after trim, at most `max` bytes, no control characters except
/// newline and tab.
pub fn is_text(s: &str, max: usize) -> bool {
    !s.trim().is_empty() && s.len() <= max && !s.chars().any(|c| c.is_control() && c != '\n' && c != '\t')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idents_and_text() {
        assert!(is_ident("pii", 40));
        assert!(is_ident("cost_center_2", 40));
        assert!(!is_ident("2pii", 40));
        assert!(!is_ident("Pii", 40));
        assert!(!is_ident("a-b", 40));
        assert!(!is_ident("", 40));
        assert!(is_text("Orders table", 10_000));
        assert!(!is_text("  ", 10));
        assert!(!is_text("bad\u{0007}bell", 100));
        assert!(!is_text("toolong", 3));
    }
}
