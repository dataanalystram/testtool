//! Axiom M7b core (pure; the only I/O is the read-only connector calls of [`discovery`]):
//!
//! * [`rule`] - `axiom.reconcile/v1` rules: two sources mapped to one ontology object type,
//!   deterministic matching keys, typed comparisons with tolerances, an optional fix template.
//! * [`engine`] - the deterministic reconciliation engine (FACT findings with evidence from both
//!   sides, markings = union, classification = max).
//! * [`discovery`] - read-only inventory of a connected system through the M2 connector contract
//!   (`discover_objects` / `describe_object` only), the catalog `connector.schema_discovered`
//!   payload, and schema drift between runs.
//! * [`migration`] - typed source-to-ontology mapping specs, validation, dependency ordering and a
//!   row-level DRY-RUN diff with a data-quality report. Execution to external systems does not
//!   exist (the connector write gate is compiled out).
//! * [`policy`] - resource types and role grants.

pub mod discovery;
pub mod engine;
pub mod migration;
pub mod policy;
pub mod rule;

/// One validation problem: a JSON pointer into the submitted document and a message.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Issue {
    pub pointer: String,
    pub message: String,
}

pub(crate) fn issue(v: &mut Vec<Issue>, pointer: impl Into<String>, message: impl Into<String>) {
    v.push(Issue { pointer: pointer.into(), message: message.into() });
}

/// Lower-case identifier `^[a-z][a-z0-9_]{min-1,max-1}$`.
pub(crate) fn ident(s: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&s.len())
        && s.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// A property / field name as vendors and ontologies spell it (`total`, `Amount__c`, `2-345`).
pub(crate) fn field_name(s: &str) -> bool {
    (1..=128).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
}

/// Free text without control characters.
pub(crate) fn text(s: &str, max: usize) -> bool {
    s.len() <= max && !s.chars().any(|c| c.is_control() && c != '\n')
}

/// Parse a JSON or YAML document (JSON when it starts with `{`), bounded in size.
pub fn parse_document<T: serde::de::DeserializeOwned>(src: &str, max_bytes: usize) -> Result<T, String> {
    if src.len() > max_bytes {
        return Err(format!("document larger than {max_bytes} bytes"));
    }
    if src.trim_start().starts_with('{') {
        serde_json::from_str(src).map_err(|e| format!("invalid JSON document: {e}"))
    } else {
        serde_norway::from_str(src).map_err(|e| format!("invalid YAML document: {e}"))
    }
}

/// Lower-case hex SHA-256.
pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(bytes))
}
