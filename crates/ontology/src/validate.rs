//! Schema validation of definitions and of instances against a definition.

use std::collections::BTreeSet;

use serde::Serialize;
use serde_json::{Map, Value};

use crate::model::{DataType, OntologyDefinition, PropertyDef};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Issue {
    pub path: String,
    pub message: String,
}

fn issue(path: impl Into<String>, message: impl Into<String>) -> Issue {
    Issue { path: path.into(), message: message.into() }
}

pub fn api_name_ok(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && b[0].is_ascii_lowercase()
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

const CLASSES: [&str; 4] = ["public", "internal", "confidential", "restricted"];

fn check_props(path: &str, props: &[PropertyDef], out: &mut Vec<Issue>) {
    let mut seen = BTreeSet::new();
    for p in props {
        let pp = format!("{path}.{}", p.api_name);
        if !api_name_ok(&p.api_name) {
            out.push(issue(&pp, "invalid api_name"));
        }
        if !seen.insert(p.api_name.clone()) {
            out.push(issue(&pp, "duplicate property"));
        }
        if let DataType::Enum { values } = &p.data_type {
            let uniq: BTreeSet<_> = values.iter().collect();
            if values.is_empty() || uniq.len() != values.len() {
                out.push(issue(&pp, "enum needs unique, non-empty values"));
            }
        }
        if let Some(c) = &p.classification
            && !CLASSES.contains(&c.as_str())
        {
            out.push(issue(&pp, "unknown classification"));
        }
    }
}

fn unique<'a>(kind: &str, names: impl Iterator<Item = &'a String>, out: &mut Vec<Issue>) {
    let mut seen = BTreeSet::new();
    for n in names {
        if !api_name_ok(n) {
            out.push(issue(format!("{kind}:{n}"), "invalid api_name"));
        }
        if !seen.insert(n) {
            out.push(issue(format!("{kind}:{n}"), "duplicate name"));
        }
    }
}

/// Every structural problem in a definition (empty = valid).
pub fn validate_definition(d: &OntologyDefinition) -> Vec<Issue> {
    let mut out = Vec::new();
    unique("shared_property", d.shared_properties.iter().map(|p| &p.api_name), &mut out);
    unique("interface", d.interfaces.iter().map(|i| &i.api_name), &mut out);
    unique("object_type", d.object_types.iter().map(|t| &t.api_name), &mut out);
    unique("link_type", d.link_types.iter().map(|l| &l.api_name), &mut out);
    unique("action_type", d.action_types.iter().map(|a| &a.api_name), &mut out);
    unique("function", d.functions.iter().map(|f| &f.api_name), &mut out);
    unique("event_type", d.event_types.iter().map(|e| &e.api_name), &mut out);
    for e in &d.event_types {
        let path = format!("event_type:{}", e.api_name);
        if d.object_type(&e.subject).is_none() {
            out.push(issue(&path, format!("unknown subject object type {}", e.subject)));
        }
        check_props(&path, &e.payload, &mut out);
    }
    check_props("shared_properties", &d.shared_properties, &mut out);

    for i in &d.interfaces {
        for p in &i.properties {
            if d.shared_property(p).is_none() {
                out.push(issue(format!("interface:{}", i.api_name), format!("unknown shared property {p}")));
            }
        }
    }
    for t in &d.object_types {
        let path = format!("object_type:{}", t.api_name);
        check_props(&path, &t.properties, &mut out);
        if !CLASSES.contains(&t.classification.as_str()) {
            out.push(issue(&path, "unknown classification"));
        }
        for m in &t.markings {
            if !api_name_ok(m) {
                out.push(issue(&path, format!("invalid marking {m}")));
            }
        }
        for s in &t.shared_properties {
            if d.shared_property(s).is_none() {
                out.push(issue(&path, format!("unknown shared property {s}")));
            } else if t.properties.iter().any(|p| &p.api_name == s) {
                out.push(issue(&path, format!("property {s} defined both locally and as shared")));
            }
        }
        for i in &t.implements {
            match d.interfaces.iter().find(|x| &x.api_name == i) {
                None => out.push(issue(&path, format!("unknown interface {i}"))),
                Some(iface) => {
                    for p in &iface.properties {
                        if !t.shared_properties.contains(p) {
                            out.push(issue(&path, format!("does not satisfy interface {i}: missing shared property {p}")));
                        }
                    }
                }
            }
        }
        let names: BTreeSet<String> = d.effective_properties(t).into_iter().map(|p| p.api_name).collect();
        if let Some(tp) = &t.title_property
            && !names.contains(tp)
        {
            out.push(issue(&path, format!("title_property {tp} is not a property")));
        }
        for m in &t.source_mappings {
            for k in m.fields.keys() {
                if !names.contains(k) {
                    out.push(issue(&path, format!("source mapping {}.{} maps unknown property {k}", m.system, m.object)));
                }
            }
        }
    }
    for l in &d.link_types {
        let path = format!("link_type:{}", l.api_name);
        for end in [&l.source, &l.target] {
            if d.object_type(end).is_none() {
                out.push(issue(&path, format!("unknown object type {end}")));
            }
        }
        if l.allowed_assertions.is_empty() {
            out.push(issue(&path, "allowed_assertions must not be empty"));
        }
    }
    for a in &d.action_types {
        let path = format!("action_type:{}", a.api_name);
        check_props(&path, &a.parameters, &mut out);
        match d.object_type(&a.target) {
            None => out.push(issue(&path, format!("unknown target {}", a.target))),
            Some(t) => {
                let names: BTreeSet<String> = d.effective_properties(t).into_iter().map(|p| p.api_name).collect();
                for m in &a.modifies {
                    if !names.contains(m) {
                        out.push(issue(&path, format!("modifies unknown property {m}")));
                    }
                }
            }
        }
    }
    for f in &d.functions {
        let path = format!("function:{}", f.api_name);
        check_props(&path, &f.inputs, &mut out);
        for r in &f.reads {
            if d.object_type(r).is_none() {
                out.push(issue(&path, format!("reads unknown object type {r}")));
            }
        }
        for l in &f.traverses {
            if d.link_type(l).is_none() {
                out.push(issue(&path, format!("traverses unknown link type {l}")));
            }
        }
    }
    out
}

fn value_matches(t: &DataType, v: &Value) -> bool {
    match t {
        DataType::String => v.is_string(),
        DataType::Integer | DataType::Money => v.as_i64().is_some(),
        DataType::Decimal => v.is_number(),
        DataType::Boolean => v.is_boolean(),
        DataType::Date => v.as_str().is_some_and(|s| chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d").is_ok()),
        DataType::Timestamp => v.as_str().is_some_and(|s| chrono::DateTime::parse_from_rfc3339(s).is_ok()),
        DataType::Enum { values } => v.as_str().is_some_and(|s| values.iter().any(|x| x == s)),
    }
}

/// Validate an instance's properties against its object type.
pub fn validate_instance(d: &OntologyDefinition, object_type: &str, props: &Map<String, Value>) -> Vec<Issue> {
    let Some(t) = d.object_type(object_type) else {
        return vec![issue(object_type, "unknown object type")];
    };
    let defs = d.effective_properties(t);
    let mut out = Vec::new();
    for k in props.keys() {
        if !defs.iter().any(|p| &p.api_name == k) {
            out.push(issue(format!("{object_type}.{k}"), "unknown property"));
        }
    }
    for p in &defs {
        match props.get(&p.api_name) {
            None | Some(Value::Null) if p.required => out.push(issue(format!("{object_type}.{}", p.api_name), "required property missing")),
            None | Some(Value::Null) => {}
            Some(v) if !value_matches(&p.data_type, v) => {
                out.push(issue(format!("{object_type}.{}", p.api_name), format!("value does not match {:?}", p.data_type)))
            }
            Some(_) => {}
        }
    }
    out
}

/// Validate an event payload against its event type (the subject's type is checked by the store).
pub fn validate_event(d: &OntologyDefinition, event_type: &str, payload: &Map<String, Value>) -> Vec<Issue> {
    let Some(e) = d.event_type(event_type) else {
        return vec![issue(event_type, "unknown event type")];
    };
    let mut out = Vec::new();
    for k in payload.keys() {
        if !e.payload.iter().any(|p| &p.api_name == k) {
            out.push(issue(format!("{event_type}.{k}"), "unknown payload field"));
        }
    }
    for p in &e.payload {
        match payload.get(&p.api_name) {
            None | Some(Value::Null) if p.required => {
                out.push(issue(format!("{event_type}.{}", p.api_name), "required payload field missing"))
            }
            None | Some(Value::Null) => {}
            Some(v) if !value_matches(&p.data_type, v) => {
                out.push(issue(format!("{event_type}.{}", p.api_name), format!("value does not match {:?}", p.data_type)))
            }
            Some(_) => {}
        }
    }
    out
}
