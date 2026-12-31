//! Ontology import / export (JSON and YAML).
//!
//! Import is strict and bounded: the document is size-capped before parsing, unknown fields are
//! rejected (a typo must not silently drop a constraint), element counts are capped, and the
//! definition must pass [`validate_definition`]. Export is canonical (stable key order), so an
//! export -> import round trip yields an identical definition and integrity hash.
//!
//! Additions (deep-dive §4.8):
//! * an optional `meta` block sits BESIDE the definition and is never part of its hash;
//! * [`export_partial`] exports selected object types plus their closure (links touching them,
//!   their endpoints, backing helpers, referenced types, interfaces, shared properties, and the
//!   events / actions / functions fully inside the selection);
//! * [`import_proposal`] turns any document (full or partial) into a [`ChangeProposal`] with its
//!   impact against the current definition. Nothing is ever applied by import: the proposal is
//!   saved as a draft and published through the normal reviewed path;
//! * [`json_schema`] is the JSON Schema of the document, generated from the Rust types.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::OntologyError;
use crate::impact::{Impact, impact};
use crate::model::{ActionRule, DataType, LinkBacking, OntologyDefinition};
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

/// Document metadata. Never hashed: two exports of the same definition with different `meta`
/// carry the same definition hash.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Meta {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ontology_semver: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exported_at: Option<DateTime<Utc>>,
    /// A non-identifying alias of the exporting tenant (never its id or name).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_tenant_alias: Option<String>,
    /// Set on a partial export: the object types that were selected.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub partial_of: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Document {
    /// Always `axiom.ontology/v1`.
    pub format: String,
    pub definition: OntologyDefinition,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Meta>,
}

fn invalid(path: &str, msg: impl Into<String>) -> OntologyError {
    OntologyError::invalid(path, msg)
}

/// Serialise a definition as an import-able document.
pub fn export(def: &OntologyDefinition, fmt: Format) -> Result<String, OntologyError> {
    export_with(def, fmt, None)
}

/// Serialise with an optional `meta` block (outside the hashed definition).
pub fn export_with(def: &OntologyDefinition, fmt: Format, meta: Option<&Meta>) -> Result<String, OntologyError> {
    let (canonical, _) = def.canonical_sha256();
    let mut doc = serde_json::json!({ "format": FORMAT, "definition": canonical });
    if let (Some(m), Some(obj)) = (meta, doc.as_object_mut()) {
        obj.insert("meta".into(), serde_json::to_value(m).map_err(|e| OntologyError::Corrupt(e.to_string()))?);
    }
    match fmt {
        Format::Json => serde_json::to_string_pretty(&doc).map_err(|e| OntologyError::Corrupt(e.to_string())),
        Format::Yaml => serde_norway::to_string(&doc).map_err(|e| OntologyError::Corrupt(e.to_string())),
    }
}

fn collect_refs(t: &DataType, out: &mut BTreeSet<String>) {
    match t {
        DataType::ObjectRef { object_type } => {
            out.insert(object_type.clone());
        }
        DataType::Struct { fields, .. } => fields.iter().for_each(|f| collect_refs(&f.data_type, out)),
        _ => {}
    }
}

/// The selected object types and their closure, as a self-contained partial definition.
pub fn partial(def: &OntologyDefinition, selected: &[String]) -> Result<OntologyDefinition, OntologyError> {
    for t in selected {
        if def.object_type(t).is_none() {
            return Err(invalid("partial_of", format!("unknown object type {t}")));
        }
    }
    let sel: BTreeSet<String> = selected.iter().cloned().collect();
    let mut types = sel.clone();
    let mut links: BTreeSet<String> =
        def.link_types.iter().filter(|l| sel.contains(&l.source) || sel.contains(&l.target)).map(|l| l.api_name.clone()).collect();
    loop {
        let before = (types.len(), links.len());
        for l in def.link_types.iter().filter(|l| links.contains(&l.api_name)).cloned().collect::<Vec<_>>() {
            types.insert(l.source.clone());
            types.insert(l.target.clone());
            if let Some(LinkBacking::Object { object_type, source_link, target_link }) = &l.backing {
                types.insert(object_type.clone());
                links.insert(source_link.clone());
                links.insert(target_link.clone());
            }
        }
        for t in def.object_types.iter().filter(|t| types.contains(&t.api_name)).collect::<Vec<_>>() {
            for p in def.effective_properties(t) {
                collect_refs(&p.data_type, &mut types);
            }
        }
        if (types.len(), links.len()) == before {
            break;
        }
    }
    let object_types: Vec<_> = def.object_types.iter().filter(|t| types.contains(&t.api_name)).cloned().collect();
    let ifaces: BTreeSet<&String> = object_types.iter().flat_map(|t| t.implements.iter()).collect();
    let interfaces: Vec<_> = def.interfaces.iter().filter(|i| ifaces.contains(&i.api_name)).cloned().collect();
    let shared: BTreeSet<&String> =
        object_types.iter().flat_map(|t| t.shared_properties.iter()).chain(interfaces.iter().flat_map(|i| i.properties.iter())).collect();
    let functions: Vec<_> = def
        .functions
        .iter()
        .filter(|f| f.reads.iter().all(|r| types.contains(r)) && f.traverses.iter().all(|l| links.contains(l)))
        .cloned()
        .collect();
    let fn_names: BTreeSet<&String> = functions.iter().map(|f| &f.api_name).collect();
    let action_inside = |a: &crate::model::ActionType| {
        let mut refs = BTreeSet::new();
        a.parameters.iter().for_each(|p| collect_refs(&p.data_type, &mut refs));
        types.contains(&a.target)
            && refs.iter().all(|r| types.contains(r))
            && a.rules.iter().all(|r| match r {
                ActionRule::CreateObject { object_type, .. } | ActionRule::CreateOrModifyObject { object_type, .. } => {
                    types.contains(object_type)
                }
                ActionRule::CreateLink { link_type, .. } | ActionRule::DeleteLink { link_type, .. } => links.contains(link_type),
                ActionRule::Function { function } => fn_names.contains(function),
                _ => true,
            })
    };
    Ok(OntologyDefinition {
        shared_properties: def.shared_properties.iter().filter(|p| shared.contains(&p.api_name)).cloned().collect(),
        interfaces,
        link_types: def.link_types.iter().filter(|l| links.contains(&l.api_name)).cloned().collect(),
        action_types: def.action_types.iter().filter(|a| action_inside(a)).cloned().collect(),
        event_types: def.event_types.iter().filter(|e| types.contains(&e.subject)).cloned().collect(),
        functions,
        object_types,
        metrics: Vec::new(),
    })
}

/// Export the selected object types and their closure; `meta.partial_of` records the selection.
pub fn export_partial(def: &OntologyDefinition, selected: &[String], fmt: Format, meta: Option<Meta>) -> Result<String, OntologyError> {
    let part = partial(def, selected)?;
    let mut sel: Vec<String> = selected.to_vec();
    sel.sort();
    sel.dedup();
    let meta = Meta { partial_of: sel, ..meta.unwrap_or_default() };
    export_with(&part, fmt, Some(&meta))
}

/// A parsed, strictly checked document (definition not yet validated).
fn parse_document(text: &str, fmt: Format) -> Result<(OntologyDefinition, Option<Meta>), OntologyError> {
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
        for k in obj.keys().filter(|k| !matches!(k.as_str(), "format" | "definition" | "meta")) {
            issues.push(Issue { path: k.clone(), message: "unknown field".into() });
        }
    }
    let meta: Option<Meta> = match raw.get("meta") {
        None | Some(Value::Null) => None,
        Some(m) => match serde_json::from_value(m.clone()) {
            Ok(m) => Some(m),
            Err(e) => {
                issues.push(Issue { path: "meta".into(), message: format!("invalid meta: {e}") });
                None
            }
        },
    };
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
    if issues.is_empty() { Ok((def, meta)) } else { Err(OntologyError::Invalid(issues)) }
}

/// Parse, check and validate a FULL document. A partial document is refused here: it can only
/// become a [`ChangeProposal`] via [`import_proposal`].
pub fn import(text: &str, fmt: Format) -> Result<OntologyDefinition, OntologyError> {
    import_document(text, fmt).map(|(d, _)| d)
}

/// Like [`import`], also returning the document's `meta`.
pub fn import_document(text: &str, fmt: Format) -> Result<(OntologyDefinition, Option<Meta>), OntologyError> {
    let (def, meta) = parse_document(text, fmt)?;
    if meta.as_ref().is_some_and(|m| !m.partial_of.is_empty()) {
        return Err(invalid("meta.partial_of", "partial document: import it as a change proposal"));
    }
    let issues = validate_definition(&def);
    if issues.is_empty() { Ok((def, meta)) } else { Err(OntologyError::Invalid(issues)) }
}

/// What an import WOULD change. Never applied by import: save `proposed` as a draft, review the
/// impact, then publish through the normal path.
#[derive(Debug, Clone, Serialize)]
pub struct ChangeProposal {
    pub partial: bool,
    pub meta: Option<Meta>,
    pub base_sha256: Option<String>,
    pub proposed_sha256: String,
    pub proposed: OntologyDefinition,
    /// Elements (as `kind:name`) the document replaces / adds relative to the base.
    pub replaced: Vec<String>,
    pub added: Vec<String>,
    pub impact: Impact,
}

macro_rules! merge_by_name {
    ($base:expr, $part:expr, $field:ident, $kind:literal, $replaced:expr, $added:expr) => {
        for item in &$part.$field {
            match $base.$field.iter_mut().find(|x| x.api_name == item.api_name) {
                Some(slot) => {
                    if *slot != *item {
                        $replaced.push(format!(concat!($kind, ":{}"), item.api_name));
                    }
                    *slot = item.clone();
                }
                None => {
                    $added.push(format!(concat!($kind, ":{}"), item.api_name));
                    $base.$field.push(item.clone());
                }
            }
        }
    };
}

/// Turn a document into a change proposal against `current` (None = empty ontology). A full
/// document proposes itself; a partial document is merged element by element (by api_name).
pub fn import_proposal(text: &str, fmt: Format, current: Option<&OntologyDefinition>) -> Result<ChangeProposal, OntologyError> {
    let (doc, meta) = parse_document(text, fmt)?;
    let partial = meta.as_ref().is_some_and(|m| !m.partial_of.is_empty());
    let base = current.cloned().unwrap_or_default();
    let (mut replaced, mut added) = (Vec::new(), Vec::new());
    let proposed = if partial {
        let mut merged = base.clone();
        merge_by_name!(merged, doc, shared_properties, "shared_property", replaced, added);
        merge_by_name!(merged, doc, interfaces, "interface", replaced, added);
        merge_by_name!(merged, doc, object_types, "object_type", replaced, added);
        merge_by_name!(merged, doc, link_types, "link_type", replaced, added);
        merge_by_name!(merged, doc, action_types, "action_type", replaced, added);
        merge_by_name!(merged, doc, functions, "function", replaced, added);
        merge_by_name!(merged, doc, event_types, "event_type", replaced, added);
        merged
    } else {
        doc
    };
    let issues = validate_definition(&proposed);
    if !issues.is_empty() {
        return Err(OntologyError::Invalid(issues));
    }
    let imp = impact(&base, &proposed);
    if !partial {
        added = imp.added.clone();
        replaced = imp.changed.clone();
    }
    Ok(ChangeProposal {
        partial,
        meta,
        base_sha256: current.map(|c| c.canonical_sha256().1),
        proposed_sha256: proposed.canonical_sha256().1,
        proposed,
        replaced,
        added,
        impact: imp,
    })
}

/// JSON Schema of an `axiom.ontology/v1` document, generated from the Rust types.
pub fn json_schema() -> Value {
    serde_json::to_value(schemars::schema_for!(Document)).unwrap_or_default()
}

/// Every key present in the input but absent after a typed round trip is unknown (empty arrays
/// and nulls are tolerated: they are what skipped defaults look like).
fn unknown_fields(input: &Value, typed: &Value, path: &str, out: &mut Vec<Issue>) {
    match (input, typed) {
        (Value::Object(i), Value::Object(t)) => {
            for (k, v) in i {
                match t.get(k) {
                    Some(tv) => unknown_fields(v, tv, &format!("{path}.{k}"), out),
                    None if v.is_null() || v.as_array().is_some_and(Vec::is_empty) || v == &Value::Bool(false) => {}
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
            ..Default::default()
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
                forward_name: Some("contracts".into()),
                inverse_name: Some("holder".into()),
                backing: None,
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

    #[test]
    fn meta_is_outside_the_hash_and_validated() {
        let d = def();
        let meta = Meta { ontology_semver: Some("1.2.0".into()), source_tenant_alias: Some("tenant-a".into()), ..Default::default() };
        let text = export_with(&d, Format::Yaml, Some(&meta)).unwrap();
        let (back, m) = import_document(&text, Format::Yaml).unwrap();
        assert_eq!(back.canonical_sha256().1, d.canonical_sha256().1);
        assert_eq!(m, Some(meta));
        let bad = export(&d, Format::Json).unwrap().replacen('{', "{\"meta\": {\"bogus\": 1},", 1);
        assert!(format!("{:?}", import(&bad, Format::Json).unwrap_err()).contains("meta"));
    }

    #[test]
    fn partial_export_is_a_closure_and_imports_only_as_a_proposal() {
        let mut d = def();
        d.object_types.push(ObjectType { api_name: "unrelated".into(), ..d.object_types[0].clone() });
        let text = export_partial(&d, &["customer".to_string()], Format::Json, None).unwrap();
        let part = partial(&d, &["customer".to_string()]).unwrap();
        let names: Vec<&str> = part.object_types.iter().map(|t| t.api_name.as_str()).collect();
        assert_eq!(names, vec!["customer", "contract"]);
        assert_eq!(part.link_types.len(), 1);
        assert!(import(&text, Format::Json).is_err(), "partial documents never import directly");
        let mut current = d.clone();
        current.object_types.retain(|t| t.api_name != "contract");
        current.link_types.clear();
        let prop = import_proposal(&text, Format::Json, Some(&current)).unwrap();
        assert!(prop.partial);
        assert!(prop.added.contains(&"object_type:contract".to_string()), "{:?}", prop.added);
        assert!(prop.added.contains(&"link_type:holds".to_string()));
        assert!(prop.proposed.object_type("unrelated").is_some(), "merge keeps what the document does not mention");
        assert_eq!(prop.base_sha256, Some(current.canonical_sha256().1));
        assert!(partial(&d, &["nowhere".to_string()]).is_err());
    }

    #[test]
    fn full_import_proposal_reports_impact_without_applying() {
        let d = def();
        let text = export(&d, Format::Json).unwrap();
        let prop = import_proposal(&text, Format::Json, None).unwrap();
        assert!(!prop.partial);
        assert_eq!(prop.proposed, d);
        assert!(prop.impact.added.iter().any(|a| a == "object_type:customer"));
    }

    #[test]
    fn json_schema_is_generated_from_the_types() {
        let s = json_schema();
        let text = s.to_string();
        assert!(s.get("properties").and_then(|p| p.get("definition")).is_some(), "{text}");
        for needle in ["ActionRule", "LinkBacking", "Reducer", "partial_of"] {
            assert!(text.contains(needle), "schema lacks {needle}");
        }
    }
}
