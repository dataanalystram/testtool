//! Ontology import / export (JSON and YAML).
//!
//! Import is strict and bounded: the document is size-capped before parsing, unknown fields are
//! rejected (a typo must not silently drop a constraint), element counts are capped, and the
//! definition must pass [`validate_definition`]. Export is canonical (stable key order), so an
//! export -> import round trip yields an identical definition and integrity hash.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::OntologyError;
use crate::model::OntologyDefinition;
use crate::validate::{Issue, validate_definition};

/// Largest accepted import document.
pub const MAX_IMPORT_BYTES: usize = 1024 * 1024;
/// Largest accepted number of elements of one kind (object types, link types, ...).
pub const MAX_ELEMENTS: usize = 2_000;
/// Document format tag written on export and required on import.
pub const FORMAT: &str = "axiom.ontology/v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    Json,
    Yaml,
}

impl Format {
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "json" | "application/json" => Some(Format::Json),
            "yaml" | "yml" | "application/yaml" | "application/x-yaml" => Some(Format::Yaml),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Document {
    pub format: String,
    pub definition: OntologyDefinition,
}

fn invalid(path: &str, msg: impl Into<String>) -> OntologyError {
    OntologyError::invalid(path, msg)
}

/// Serialise a definition as an import-able document.
pub fn export(def: &OntologyDefinition, fmt: Format) -> Result<String, OntologyError> {
    let (canonical, _) = def.canonical_sha256();
    let doc = serde_json::json!({ "format": FORMAT, "definition": canonical });
    match fmt {
        Format::Json => serde_json::to_string_pretty(&doc).map_err(|e| OntologyError::Corrupt(e.to_string())),
        Format::Yaml => serde_norway::to_string(&doc).map_err(|e| OntologyError::Corrupt(e.to_string())),
    }
}

/// Parse, check and validate an imported document.
pub fn import(text: &str, fmt: Format) -> Result<OntologyDefinition, OntologyError> {
    if text.len() > MAX_IMPORT_BYTES {
        return Err(invalid("document", format!("larger than {MAX_IMPORT_BYTES} bytes")));
    }
    let raw: Value = match fmt {
        Format::Json => serde_json::from_str(text).map_err(|e| invalid("document", format!("not valid JSON: {e}")))?,
        // serde_norway bounds recursion depth and alias expansion (billion-laughs style input
        // fails with an error instead of exhausting memory).
        Format::Yaml => serde_norway::from_str(text).map_err(|e| invalid("document", format!("not valid YAML: {e}")))?,
    };
    match raw.get("format").and_then(Value::as_str) {
        Some(FORMAT) => {}
        Some(other) => return Err(invalid("format", format!("unsupported format {other}; expected {FORMAT}"))),
        None => return Err(invalid("format", format!("missing; expected {FORMAT}"))),
    }
    let mut issues = Vec::new();
    if let Some(obj) = raw.as_object() {
        for k in obj.keys().filter(|k| *k != "format" && *k != "definition") {
            issues.push(Issue { path: k.clone(), message: "unknown field".into() });
        }
    }
    let def_raw = raw.get("definition").cloned().ok_or_else(|| invalid("definition", "missing"))?;
    if let Some(obj) = def_raw.as_object() {
        for (k, v) in obj {
            if v.as_array().is_some_and(|a| a.len() > MAX_ELEMENTS) {
                issues.push(Issue { path: format!("definition.{k}"), message: format!("more than {MAX_ELEMENTS} elements") });
            }
        }
    }
    if !issues.is_empty() {
        return Err(OntologyError::Invalid(issues));
    }
    let def: OntologyDefinition =
        serde_json::from_value(def_raw.clone()).map_err(|e| invalid("definition", format!("does not match the schema: {e}")))?;
    let round = serde_json::to_value(&def).map_err(|e| OntologyError::Corrupt(e.to_string()))?;
    unknown_fields(&def_raw, &round, "definition", &mut issues);
    issues.extend(validate_definition(&def));
    if issues.is_empty() { Ok(def) } else { Err(OntologyError::Invalid(issues)) }
}

/// Every key present in the input but absent after a typed round trip is unknown (empty arrays
/// and nulls are tolerated: they are what skipped defaults look like).
fn unknown_fields(input: &Value, typed: &Value, path: &str, out: &mut Vec<Issue>) {
    match (input, typed) {
        (Value::Object(i), Value::Object(t)) => {
            for (k, v) in i {
                match t.get(k) {
                    Some(tv) => unknown_fields(v, tv, &format!("{path}.{k}"), out),
                    None if v.is_null() || v.as_array().is_some_and(Vec::is_empty) => {}
                    None => out.push(Issue { path: format!("{path}.{k}"), message: "unknown field".into() }),
                }
            }
        }
        (Value::Array(i), Value::Array(t)) => {
            for (n, (a, b)) in i.iter().zip(t.iter()).enumerate() {
                unknown_fields(a, b, &format!("{path}[{n}]"), out);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::model::{Cardinality, DataType, LinkType, ObjectType, PropertyDef};

    fn def() -> OntologyDefinition {
        let prop = |n: &str| PropertyDef {
            api_name: n.into(),
            display_name: String::new(),
            data_type: DataType::String,
            required: true,
            classification: None,
            description: String::new(),
        };
        let ot = |n: &str| ObjectType {
            api_name: n.into(),
            display_name: String::new(),
            properties: vec![prop("name")],
            shared_properties: vec![],
            implements: vec![],
            classification: "internal".into(),
            markings: vec![],
            title_property: Some("name".into()),
            source_mappings: vec![],
        };
        OntologyDefinition {
            object_types: vec![ot("customer"), ot("contract")],
            link_types: vec![LinkType {
                api_name: "holds".into(),
                display_name: String::new(),
                source: "customer".into(),
                target: "contract".into(),
                cardinality: Cardinality::OneToMany,
                allowed_assertions: vec![crate::model::Assertion::Fact],
            }],
            ..Default::default()
        }
    }

    #[test]
    fn round_trip_json_and_yaml_preserves_hash() {
        let d = def();
        for f in [Format::Json, Format::Yaml] {
            let text = export(&d, f).unwrap();
            let back = import(&text, f).unwrap();
            assert_eq!(back.canonical_sha256().1, d.canonical_sha256().1, "{f:?}");
        }
    }

    #[test]
    fn rejects_oversize_unknown_fields_bad_format_and_invalid() {
        let big = "x".repeat(MAX_IMPORT_BYTES + 1);
        assert!(import(&big, Format::Json).is_err());
        let text = export(&def(), Format::Json).unwrap().replace("\"title_property\"", "\"titel_property\"");
        let e = import(&text, Format::Json).unwrap_err();
        assert!(format!("{e:?}").contains("unknown field"), "{e:?}");
        let text = export(&def(), Format::Json).unwrap().replace(FORMAT, "other/v9");
        assert!(import(&text, Format::Json).is_err());
        let text = export(&def(), Format::Json).unwrap().replace("\"target\": \"contract\"", "\"target\": \"nowhere\"");
        let e = import(&text, Format::Json).unwrap_err();
        assert!(format!("{e:?}").contains("nowhere"), "{e:?}");
    }

    #[test]
    fn yaml_alias_bomb_is_rejected() {
        let mut s = String::from("format: axiom.ontology/v1\na0: &a0 [x, x, x, x, x, x, x, x, x, x]\n");
        for n in 1..12 {
            let p = n - 1;
            s.push_str(&format!("a{n}: &a{n} [*a{p}, *a{p}, *a{p}, *a{p}, *a{p}, *a{p}, *a{p}, *a{p}, *a{p}, *a{p}]\n"));
        }
        s.push_str("definition: {}\n");
        assert!(import(&s, Format::Yaml).is_err());
    }
}
