//! Capability manifests, validated against `schemas/connectors/manifest.schema.json`.
//!
//! The validator implements exactly the JSON Schema 2020-12 keywords that schema uses
//! (`type`, `properties`, `required`, `additionalProperties`, `items`, `minItems`, `enum`,
//! `const`, `pattern`, `minimum`, `format: uri|date`, local `$ref`). Any other keyword is
//! rejected rather than silently ignored, so a schema change cannot weaken validation unnoticed.
//! The document is then deserialized into `axiom_contracts::ConnectorManifest` and passed
//! through its `validate()`. On top of both, [`ManifestValidator`] enforces Axiom rules: read-only default and
//! every write operation gated by `requires_write_grant`.

use regex::Regex;
use serde_json::{Map, Value};

use crate::ConnectorError;
use axiom_contracts::ConnectorManifest;

/// The schema shipped in the repository, compiled into the binary.
pub const MANIFEST_SCHEMA: &str = include_str!("../../../schemas/connectors/manifest.schema.json");

const ANNOTATIONS: &[&str] = &["$schema", "$id", "title", "description", "default", "$comment", "examples", "$defs"];
const WRITE_OPS: &[&str] = &["create", "update", "delete"];

#[derive(Debug, Clone)]
pub struct ManifestValidator {
    schema: Value,
}

/// A validated manifest (the shared `axiom_contracts::ConnectorManifest`), the original
/// document, and non-fatal review findings (e.g. a verified endpoint without its own source).
#[derive(Debug, Clone)]
pub struct ValidatedManifest {
    pub manifest: ConnectorManifest,
    pub document: Value,
    pub warnings: Vec<String>,
}

impl ManifestValidator {
    pub fn new() -> Result<Self, ConnectorError> {
        Self::with_schema(serde_json::from_str(MANIFEST_SCHEMA).map_err(|e| ConnectorError::Manifest(format!("schema is not JSON: {e}")))?)
    }

    pub fn with_schema(schema: Value) -> Result<Self, ConnectorError> {
        Ok(Self { schema })
    }

    /// Parse YAML or JSON text.
    pub fn validate_str(&self, text: &str) -> Result<ValidatedManifest, ConnectorError> {
        let doc: Value = serde_norway::from_str(text).map_err(|e| ConnectorError::Manifest(format!("not valid YAML/JSON: {e}")))?;
        self.validate(doc)
    }

    pub fn validate(&self, doc: Value) -> Result<ValidatedManifest, ConnectorError> {
        let mut errors = Vec::new();
        check(&self.schema, &self.schema, &doc, "$", &mut errors);
        if !errors.is_empty() {
            return Err(ConnectorError::Manifest(errors.join("; ")));
        }
        let mut warnings = Vec::new();
        axiom_rules(&doc, &mut errors, &mut warnings);
        if !errors.is_empty() {
            return Err(ConnectorError::Manifest(errors.join("; ")));
        }
        // Second, independent check: the shared contract type (unknown fields rejected,
        // default_mode read_only only) and its own structural rules.
        let manifest: ConnectorManifest = serde_json::from_value(doc.clone())
            .map_err(|e| ConnectorError::Manifest(format!("does not match axiom-contracts ConnectorManifest: {e}")))?;
        manifest.validate().map_err(|errs| ConnectorError::Manifest(errs.join("; ")))?;
        Ok(ValidatedManifest { manifest, document: doc, warnings })
    }
}

fn axiom_rules(doc: &Value, errors: &mut Vec<String>, warnings: &mut Vec<String>) {
    if doc.get("default_mode").and_then(Value::as_str) != Some("read_only") {
        errors.push("default_mode must be read_only".into());
    }
    let objects = doc.get("objects").and_then(Value::as_array).map(Vec::as_slice).unwrap_or_default();
    for o in objects {
        let name = o.get("api_name").and_then(Value::as_str).unwrap_or("?");
        let object_has_source = o.get("source").is_some();
        for op in WRITE_OPS {
            if let Some(spec) = o.get(*op)
                && spec.get("supported").and_then(Value::as_bool) == Some(true)
                && spec.get("requires_write_grant").and_then(Value::as_bool) == Some(false)
            {
                errors.push(format!("{name}.{op}: write operations must keep requires_write_grant (read-only by default)"));
            }
        }
        for op in ["read", "query", "create", "update", "delete"] {
            if let Some(spec) = o.get(op)
                && spec.get("path").is_some()
                && spec.get("verification").and_then(Value::as_str) == Some("verified")
                && spec.get("source").is_none()
                && !object_has_source
            {
                warnings.push(format!("{name}.{op}: verified path has no source link on the operation or object"));
            }
        }
    }
}

fn resolve<'a>(root: &'a Value, reference: &str) -> Option<&'a Value> {
    let ptr = reference.strip_prefix('#')?;
    root.pointer(ptr)
}

fn type_matches(t: &str, v: &Value) -> bool {
    match t {
        "object" => v.is_object(),
        "array" => v.is_array(),
        "string" => v.is_string(),
        "boolean" => v.is_boolean(),
        "null" => v.is_null(),
        "number" => v.is_number(),
        "integer" => v.as_i64().is_some() || v.as_u64().is_some() || v.as_f64().is_some_and(|f| f.fract() == 0.0),
        _ => false,
    }
}

fn is_date(s: &str) -> bool {
    chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d").is_ok() && s.len() == 10
}

fn check(root: &Value, schema: &Value, v: &Value, path: &str, errors: &mut Vec<String>) {
    let Some(obj) = schema.as_object() else {
        if schema.as_bool() == Some(false) {
            errors.push(format!("{path}: not allowed"));
        }
        return;
    };
    for (k, kv) in obj {
        match k.as_str() {
            "$ref" => match kv.as_str().and_then(|r| resolve(root, r)) {
                Some(target) => check(root, target, v, path, errors),
                None => errors.push(format!("{path}: unresolvable $ref {kv}")),
            },
            "type" => {
                let ok = match kv {
                    Value::String(t) => type_matches(t, v),
                    Value::Array(ts) => ts.iter().filter_map(Value::as_str).any(|t| type_matches(t, v)),
                    _ => false,
                };
                if !ok {
                    errors.push(format!("{path}: expected type {kv}"));
                }
            }
            "enum" => {
                if !kv.as_array().is_some_and(|a| a.contains(v)) {
                    errors.push(format!("{path}: value {v} not in enum"));
                }
            }
            "const" => {
                if kv != v {
                    errors.push(format!("{path}: must equal {kv}"));
                }
            }
            "pattern" => {
                if let Some(s) = v.as_str() {
                    match kv.as_str().map(Regex::new) {
                        Some(Ok(re)) if re.is_match(s) => {}
                        Some(Ok(_)) => errors.push(format!("{path}: does not match pattern {kv}")),
                        _ => errors.push(format!("{path}: invalid pattern in schema")),
                    }
                }
            }
            "format" => {
                if let Some(s) = v.as_str() {
                    let ok = match kv.as_str() {
                        Some("uri") => url::Url::parse(s).is_ok(),
                        Some("date") => is_date(s),
                        _ => false,
                    };
                    if !ok {
                        errors.push(format!("{path}: not a valid {kv}"));
                    }
                }
            }
            "minimum" => {
                if let (Some(n), Some(min)) = (v.as_f64(), kv.as_f64())
                    && n < min
                {
                    errors.push(format!("{path}: below minimum {kv}"));
                }
            }
            "minItems" => {
                if let (Some(a), Some(min)) = (v.as_array(), kv.as_u64())
                    && (a.len() as u64) < min
                {
                    errors.push(format!("{path}: needs at least {min} items"));
                }
            }
            "items" => {
                if let Some(a) = v.as_array() {
                    for (i, item) in a.iter().enumerate() {
                        check(root, kv, item, &format!("{path}[{i}]"), errors);
                    }
                }
            }
            "required" => {
                if let (Some(m), Some(req)) = (v.as_object(), kv.as_array()) {
                    for r in req.iter().filter_map(Value::as_str) {
                        if !m.contains_key(r) {
                            errors.push(format!("{path}: missing required property {r}"));
                        }
                    }
                }
            }
            "properties" => {
                if let (Some(m), Some(props)) = (v.as_object(), kv.as_object()) {
                    for (pk, pv) in m {
                        if let Some(ps) = props.get(pk) {
                            check(root, ps, pv, &format!("{path}.{pk}"), errors);
                        }
                    }
                }
            }
            "additionalProperties" => {
                if let Some(m) = v.as_object() {
                    let empty = Map::new();
                    let props = obj.get("properties").and_then(Value::as_object).unwrap_or(&empty);
                    for (pk, pv) in m {
                        if !props.contains_key(pk) {
                            match kv {
                                Value::Bool(false) => errors.push(format!("{path}: unknown property {pk}")),
                                Value::Bool(true) => {}
                                s => check(root, s, pv, &format!("{path}.{pk}"), errors),
                            }
                        }
                    }
                }
            }
            a if ANNOTATIONS.contains(&a) => {}
            other => errors.push(format!("schema uses unsupported keyword {other} at {path}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL: &str = r#"
manifest_version: 0.1.0
connector: example_csv
vendor: Axiom
reviewed: 2026-12-30
default_mode: read_only
api_versions: [{version: "1", verification: verified}]
auth: [{method: other, verification: verified}]
objects: []
pagination: [{style: none, verification: verified}]
rate_limits: []
incremental_sync: {strategy: full_refresh_only, verification: verified}
deletion_handling: {strategy: reconcile_full_scan, verification: verified}
retry_policy: {retry_on: [], max_attempts: 0, backoff: fixed}
idempotency: {native: false, strategy: "content hash", verification: verified}
known_limitations: []
sources: [{url: "https://www.rfc-editor.org/rfc/rfc4180", reviewed: 2026-12-30}]
"#;

    #[test]
    fn minimal_manifest_is_valid() {
        let v = ManifestValidator::new().unwrap();
        let m = v.validate_str(MINIMAL).unwrap();
        assert_eq!(m.manifest.connector, "example_csv");
        assert_eq!(m.manifest.default_mode, axiom_contracts::connectors::DefaultMode::ReadOnly);
    }

    #[test]
    fn schema_violations_are_reported() {
        let v = ManifestValidator::new().unwrap();
        for (bad, why) in [
            (MINIMAL.replace("default_mode: read_only", "default_mode: read_write"), "const"),
            (MINIMAL.replace("connector: example_csv", "connector: Example-CSV"), "pattern"),
            (MINIMAL.replace("manifest_version: 0.1.0", "manifest_version: v1"), "pattern"),
            (MINIMAL.replace("known_limitations: []", "known_limitations: []\nsurprise: 1"), "unknown property"),
            (MINIMAL.replace("reviewed: 2026-12-30\ndefault_mode", "reviewed: 30/12/2026\ndefault_mode"), "date"),
            (MINIMAL.replace("{url: \"https://www.rfc-editor.org/rfc/rfc4180\"", "{url: \"not a uri\""), "uri"),
            (MINIMAL.replace("api_versions: [{version: \"1\", verification: verified}]", "api_versions: []"), "minItems"),
            (MINIMAL.replace("strategy: full_refresh_only", "strategy: magic"), "enum"),
        ] {
            let err = v.validate_str(&bad).unwrap_err().to_string();
            assert!(err.contains("manifest invalid"), "{why}: {err}");
        }
    }

    #[test]
    fn write_without_grant_is_rejected() {
        let v = ManifestValidator::new().unwrap();
        let bad = MINIMAL.replace(
            "objects: []",
            "objects: [{api_name: T, display_name: T, kind: standard, verification: verified, create: {supported: true, requires_write_grant: false, verification: verified}}]",
        );
        let err = v.validate_str(&bad).unwrap_err().to_string();
        assert!(err.contains("requires_write_grant"), "{err}");
    }

    #[test]
    fn unsupported_schema_keyword_fails_closed() {
        let v = ManifestValidator::with_schema(serde_json::json!({"type": "object", "oneOf": []})).unwrap();
        assert!(v.validate(serde_json::json!({})).is_err());
    }
}
