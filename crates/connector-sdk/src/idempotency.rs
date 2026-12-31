//! Deterministic idempotency keys for ingested records.
//!
//! The same record version produces the same key on every run, so re-reading a page (retry,
//! overlapping watermark window, crashed run) never creates a second outbox event: the outbox
//! enforces `UNIQUE (tenant_id, idempotency_key)`. A changed record produces a new key.

use serde_json::Value;
use sha2::{Digest, Sha256};

/// Canonical JSON: object keys sorted recursively, no insignificant whitespace. Independent of
/// serde_json's `preserve_order` feature, which another crate could switch on.
pub fn canonical_json(v: &Value) -> String {
    let mut out = String::new();
    write_canonical(v, &mut out);
    out
}

fn write_canonical(v: &Value, out: &mut String) {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort_unstable();
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String((*k).clone()).to_string());
                out.push(':');
                if let Some(child) = m.get(*k) {
                    write_canonical(child, out);
                }
            }
            out.push('}');
        }
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(x, out);
            }
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
    }
}

/// SHA-256 of the canonical JSON, hex.
pub fn content_hash(v: &Value) -> String {
    hex::encode(Sha256::digest(canonical_json(v).as_bytes()))
}

/// Inputs that identify one version of one record.
#[derive(Debug, Clone, Copy)]
pub struct RecordKey<'a> {
    pub tenant: &'a str,
    pub connector: &'a str,
    pub connection: &'a str,
    pub object: &'a str,
    pub record_id: &'a str,
    pub content_hash: &'a str,
}

impl RecordKey<'_> {
    /// `cx1:` + 64 hex chars (fits the outbox's 200-char limit).
    pub fn idempotency_key(&self) -> String {
        let mut h = Sha256::new();
        for part in [self.tenant, self.connector, self.connection, self.object, self.record_id, self.content_hash] {
            h.update((part.len() as u64).to_be_bytes());
            h.update(part.as_bytes());
        }
        format!("cx1:{}", hex::encode(h.finalize()))
    }

    /// Stable aggregate id for the record (version-independent).
    pub fn aggregate_id(&self) -> uuid::Uuid {
        let mut h = Sha256::new();
        for part in [self.tenant, self.connector, self.connection, self.object, self.record_id] {
            h.update((part.len() as u64).to_be_bytes());
            h.update(part.as_bytes());
        }
        let d = h.finalize();
        let mut b = [0u8; 16];
        b.copy_from_slice(&d[..16]);
        uuid::Uuid::from_bytes(b)
    }
}

/// Key for a non-record event (checkpoint, drift, run summary) scoped to one run.
pub fn run_event_key(kind: &str, connector: &str, connection: &str, object: &str, run_id: &str) -> String {
    let mut h = Sha256::new();
    for part in [kind, connector, connection, object, run_id] {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part.as_bytes());
    }
    format!("cxr:{}", hex::encode(h.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn canonical_json_sorts_nested_keys() {
        let a = json!({"b": 1, "a": {"y": [1, {"d": 2, "c": 3}], "x": null}});
        assert_eq!(canonical_json(&a), r#"{"a":{"x":null,"y":[1,{"c":3,"d":2}]},"b":1}"#);
    }

    #[test]
    fn length_prefixing_prevents_ambiguous_concatenation() {
        let k = |o: &str, r: &str| {
            RecordKey { tenant: "t", connector: "c", connection: "n", object: o, record_id: r, content_hash: "h" }.idempotency_key()
        };
        assert_ne!(k("ab", "c"), k("a", "bc"));
        assert!(k("a", "b").len() <= 200);
    }
}
