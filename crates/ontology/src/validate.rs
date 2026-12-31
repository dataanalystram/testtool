//! Schema validation of definitions and of instances against a definition.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use serde_json::{Map, Value};

use crate::model::{
    ActionRule, ActionType, Cardinality, Condition, DataType, LinkBacking, ObjectType, OntologyDefinition, PropertyDef, ValueSource,
};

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
        if p.reducer.is_some() && !p.multi_valued {
            out.push(issue(&pp, "reducer requires multi_valued"));
        }
        for m in &p.markings {
            if !api_name_ok(m) {
                out.push(issue(&pp, format!("invalid marking {m}")));
            }
        }
        check_data_type(&pp, &p.data_type, 0, out);
    }
}

fn check_data_type(path: &str, t: &DataType, depth: usize, out: &mut Vec<Issue>) {
    match t {
        DataType::Enum { values } => {
            let uniq: BTreeSet<_> = values.iter().collect();
            if depth > 0 && (values.is_empty() || uniq.len() != values.len()) {
                out.push(issue(path, "enum needs unique, non-empty values"));
            }
        }
        DataType::Struct { fields, main_field } => {
            if depth > 0 {
                out.push(issue(path, "structs cannot be nested"));
            }
            if fields.is_empty() {
                out.push(issue(path, "struct needs at least one field"));
            }
            let mut seen = BTreeSet::new();
            for f in fields {
                let fp = format!("{path}.{}", f.api_name);
                if !api_name_ok(&f.api_name) {
                    out.push(issue(&fp, "invalid api_name"));
                }
                if !seen.insert(f.api_name.as_str()) {
                    out.push(issue(&fp, "duplicate struct field"));
                }
                check_data_type(&fp, &f.data_type, depth + 1, out);
            }
            if let Some(m) = main_field
                && !fields.iter().any(|f| &f.api_name == m)
            {
                out.push(issue(path, format!("main_field {m} is not a field")));
            }
        }
        _ => {}
    }
}

/// Object-reference types must name existing object types (anywhere a data type appears).
fn check_refs(d: &OntologyDefinition, path: &str, t: &DataType, out: &mut Vec<Issue>) {
    match t {
        DataType::ObjectRef { object_type } if d.object_type(object_type).is_none() => {
            out.push(issue(path, format!("object_ref to unknown object type {object_type}")));
        }
        DataType::Struct { fields, .. } => {
            for f in fields {
                check_refs(d, &format!("{path}.{}", f.api_name), &f.data_type, out);
            }
        }
        _ => {}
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
    for p in &d.shared_properties {
        check_refs(d, &format!("shared_property:{}", p.api_name), &p.data_type, &mut out);
    }
    for e in &d.event_types {
        for p in &e.payload {
            check_refs(d, &format!("event_type:{}.{}", e.api_name, p.api_name), &p.data_type, &mut out);
        }
    }
    for t in &d.object_types {
        let path = format!("object_type:{}", t.api_name);
        check_props(&path, &t.properties, &mut out);
        for p in &t.properties {
            check_refs(d, &format!("{path}.{}", p.api_name), &p.data_type, &mut out);
        }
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
        check_link(d, l, &path, &mut out);
    }
    check_navigation_names(d, &mut out);
    for a in &d.action_types {
        let path = format!("action_type:{}", a.api_name);
        check_props(&path, &a.parameters, &mut out);
        for p in &a.parameters {
            check_refs(d, &format!("{path}.{}", p.api_name), &p.data_type, &mut out);
        }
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
        if !a.rules.is_empty() {
            if !a.modifies.is_empty()
                && a.modifies.iter().collect::<BTreeSet<_>>() != a.effective_modifies().iter().collect::<BTreeSet<_>>()
            {
                out.push(issue(&path, "modifies must match the properties the rules set on the target (it is derived)"));
            }
            if !a.side_effects.is_empty() {
                out.push(issue(&path, "side_effects is replaced by notify / webhook rules"));
            }
        }
        check_action_rules(d, a, &path, &mut out);
    }
    if !d.metrics.is_empty() {
        out.push(issue("metrics", "metrics are reserved for a later version and must be empty"));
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
        DataType::ObjectRef { .. } => v.as_str().is_some_and(|s| uuid::Uuid::parse_str(s).is_ok()),
        DataType::Struct { fields, .. } => v.as_object().is_some_and(|o| {
            o.iter().all(|(k, x)| x.is_null() || fields.iter().find(|f| &f.api_name == k).is_some_and(|f| value_matches(&f.data_type, x)))
        }),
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
            Some(v) if p.multi_valued => match crate::values::parse(v) {
                Err(e) => out.push(issue(format!("{object_type}.{}", p.api_name), e)),
                Ok(vals) => {
                    for (i, sv) in vals.iter().enumerate() {
                        if !value_matches(&p.data_type, &sv.value) {
                            out.push(issue(
                                format!("{object_type}.{}[{i}]", p.api_name),
                                format!("value does not match {:?}", p.data_type),
                            ));
                        }
                        if !api_name_ok(&sv.source_system) || sv.source_ref.is_empty() {
                            out.push(issue(
                                format!("{object_type}.{}[{i}]", p.api_name),
                                "value needs a valid source_system and source_ref",
                            ));
                        }
                    }
                    if p.required && vals.is_empty() {
                        out.push(issue(format!("{object_type}.{}", p.api_name), "required property missing"));
                    }
                }
            },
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

fn prop_names(d: &OntologyDefinition, t: &ObjectType) -> BTreeSet<String> {
    d.effective_properties(t).into_iter().map(|p| p.api_name).collect()
}

/// Link names, backing and cardinality rules.
fn check_link(d: &OntologyDefinition, l: &crate::model::LinkType, path: &str, out: &mut Vec<Issue>) {
    for n in [&l.forward_name, &l.inverse_name].into_iter().flatten() {
        if !api_name_ok(n) {
            out.push(issue(path, format!("invalid navigation name {n}")));
        }
    }
    match &l.backing {
        None if l.cardinality == Cardinality::ManyToMany => {
            out.push(issue(path, "many-to-many link types need a backing (relationships or object)"));
        }
        None | Some(LinkBacking::Relationships) => {}
        Some(LinkBacking::ForeignKey { property }) => {
            let holders: Vec<&String> = match l.cardinality {
                Cardinality::ManyToOne => vec![&l.source],
                Cardinality::OneToMany => vec![&l.target],
                Cardinality::OneToOne => vec![&l.source, &l.target],
                Cardinality::ManyToMany => {
                    out.push(issue(path, "a foreign key cannot back a many-to-many link type"));
                    vec![]
                }
            };
            if !holders.is_empty() && !holders.iter().any(|h| d.object_type(h).is_some_and(|t| prop_names(d, t).contains(property))) {
                out.push(issue(path, format!("foreign key {property} is not a property of the \"many\" side")));
            }
        }
        Some(LinkBacking::Object { object_type, source_link, target_link }) => {
            if d.object_type(object_type).is_none() {
                out.push(issue(path, format!("backing object type {object_type} is unknown")));
            }
            for (name, end) in [(source_link, &l.source), (target_link, &l.target)] {
                match d.link_type(name) {
                    None => out.push(issue(path, format!("backing link {name} is unknown"))),
                    Some(h) => {
                        if &h.source != object_type || &h.target != end || !h.cardinality.source_single() {
                            out.push(issue(path, format!("backing link {name} must be a single link from {object_type} to {end}")));
                        }
                    }
                }
            }
        }
    }
}

/// Navigation names must be unique per object type and must not shadow a property.
fn check_navigation_names(d: &OntologyDefinition, out: &mut Vec<Issue>) {
    let mut per_type: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for l in &d.link_types {
        for (owner, name) in [(&l.source, &l.forward_name), (&l.target, &l.inverse_name)] {
            let Some(name) = name else { continue };
            if d.object_type(owner).is_some_and(|t| prop_names(d, t).contains(name)) {
                out.push(issue(format!("link_type:{}", l.api_name), format!("navigation name {name} shadows a property of {owner}")));
            }
            if !per_type.entry(owner.as_str()).or_default().insert(name.as_str()) {
                out.push(issue(format!("link_type:{}", l.api_name), format!("navigation name {name} is used twice on {owner}")));
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EditState {
    Created,
    Modified,
    Deleted,
}

/// Typed action rules (Palantir-style edit-order validation):
/// * a `function` rule must be the only rule;
/// * an object cannot be edited after it is deleted (delete-before-add / delete-before-modify);
/// * a created alias cannot be modified or linked before the rule that creates it;
/// * an object cannot be created twice;
/// * every reference, property, link type and value source must exist and fit.
fn check_action_rules(d: &OntologyDefinition, a: &ActionType, path: &str, out: &mut Vec<Issue>) {
    if a.rules.iter().any(|r| matches!(r, ActionRule::Function { .. })) && a.rules.len() > 1 {
        out.push(issue(path, "a function rule must be the only rule"));
    }
    let params: BTreeMap<&str, &PropertyDef> = a.parameters.iter().map(|p| (p.api_name.as_str(), p)).collect();
    let param_type = |n: &str| match params.get(n).map(|p| &p.data_type) {
        Some(DataType::ObjectRef { object_type }) => Some(object_type.clone()),
        _ => None,
    };
    let later_aliases: BTreeSet<&str> =
        a.rules.iter().filter_map(|r| if let ActionRule::CreateObject { alias, .. } = r { Some(alias.as_str()) } else { None }).collect();
    let mut aliases: BTreeMap<String, String> = BTreeMap::new();
    let mut state: BTreeMap<String, EditState> = BTreeMap::new();

    let check_source = |rp: &str, src: &ValueSource, target: Option<&PropertyDef>, out: &mut Vec<Issue>| match src {
        ValueSource::FromParameter(p) => match params.get(p.as_str()) {
            None => out.push(issue(rp, format!("unknown parameter {p}"))),
            Some(pd) => {
                if let Some(t) = target
                    && !matches!(pd.data_type, DataType::ObjectRef { .. })
                    && pd.data_type != t.data_type
                {
                    out.push(issue(rp, format!("parameter {p} has a different type than {}", t.api_name)));
                }
            }
        },
        ValueSource::FromObjectParameter { parameter, property } => match param_type(parameter) {
            None => out.push(issue(rp, format!("{parameter} is not an object-reference parameter"))),
            Some(ot) => {
                if !d.object_type(&ot).is_some_and(|t| prop_names(d, t).contains(property)) {
                    out.push(issue(rp, format!("{ot} has no property {property}")));
                }
            }
        },
        ValueSource::Static(v) => {
            if let Some(t) = target
                && !t.multi_valued
                && !value_matches(&t.data_type, v)
            {
                out.push(issue(rp, format!("static value does not match {}", t.api_name)));
            }
        }
        ValueSource::CurrentUser | ValueSource::CurrentTime => {}
    };
    let check_set = |rp: &str, object_type: &str, set: &BTreeMap<String, ValueSource>, out: &mut Vec<Issue>| {
        let Some(t) = d.object_type(object_type) else { return };
        let props = d.effective_properties(t);
        for (k, src) in set {
            match props.iter().find(|p| &p.api_name == k) {
                None => out.push(issue(format!("{rp}.{k}"), format!("{object_type} has no property {k}"))),
                Some(p) => check_source(&format!("{rp}.{k}"), src, Some(p), out),
            }
        }
    };

    for (i, r) in a.rules.iter().enumerate() {
        let rp = format!("{path}.rules[{i}]");
        // Resolve an object reference to its type, reporting order problems.
        let mut resolve = |name: &str, aliases: &BTreeMap<String, String>, out: &mut Vec<Issue>| -> Option<String> {
            if let Some(t) = param_type(name) {
                return Some(t);
            }
            if let Some(t) = aliases.get(name) {
                return Some(t.clone());
            }
            if later_aliases.contains(name) {
                out.push(issue(&rp, format!("{name} is used before the rule that creates it")));
            } else {
                out.push(issue(&rp, format!("{name} is neither an object-reference parameter nor a created alias")));
            }
            None
        };
        let mut touch = |name: &str, next: EditState, state: &mut BTreeMap<String, EditState>, out: &mut Vec<Issue>| match (
            state.get(name).copied(),
            next,
        ) {
            (Some(EditState::Deleted), _) => out.push(issue(&rp, format!("{name} is edited after it is deleted"))),
            (Some(_), EditState::Created) => out.push(issue(&rp, format!("{name} is created twice"))),
            (Some(EditState::Created), EditState::Modified) => {}
            _ => {
                state.insert(name.to_string(), next);
            }
        };
        match r {
            ActionRule::CreateObject { alias, object_type, set } => {
                if !api_name_ok(alias) {
                    out.push(issue(&rp, format!("invalid alias {alias}")));
                }
                if params.contains_key(alias.as_str()) {
                    out.push(issue(&rp, format!("alias {alias} collides with a parameter")));
                }
                if d.object_type(object_type).is_none() {
                    out.push(issue(&rp, format!("unknown object type {object_type}")));
                }
                touch(alias, EditState::Created, &mut state, out);
                aliases.entry(alias.clone()).or_insert_with(|| object_type.clone());
                check_set(&rp, object_type, set, out);
            }
            ActionRule::ModifyObject { object, set } => {
                if let Some(t) = resolve(object, &aliases, out) {
                    touch(object, EditState::Modified, &mut state, out);
                    check_set(&rp, &t, set, out);
                }
            }
            ActionRule::CreateOrModifyObject { object, object_type, set } => {
                match param_type(object) {
                    Some(t) if &t == object_type => {}
                    _ => out.push(issue(&rp, format!("{object} must be an object-reference parameter of type {object_type}"))),
                }
                touch(object, EditState::Modified, &mut state, out);
                check_set(&rp, object_type, set, out);
            }
            ActionRule::DeleteObject { object } => {
                if resolve(object, &aliases, out).is_some() {
                    touch(object, EditState::Deleted, &mut state, out);
                }
            }
            ActionRule::CreateLink { link_type, source, target } | ActionRule::DeleteLink { link_type, source, target } => {
                let st = resolve(source, &aliases, out);
                let tt = resolve(target, &aliases, out);
                for end in [source, target] {
                    if state.get(end.as_str()) == Some(&EditState::Deleted) {
                        out.push(issue(&rp, format!("{end} is linked after it is deleted")));
                    }
                }
                match d.link_type(link_type) {
                    None => out.push(issue(&rp, format!("unknown link type {link_type}"))),
                    Some(l) => {
                        if st.is_some_and(|t| t != l.source) || tt.is_some_and(|t| t != l.target) {
                            out.push(issue(&rp, format!("{link_type} links {} to {}", l.source, l.target)));
                        }
                    }
                }
            }
            ActionRule::Function { function } => {
                if !d.functions.iter().any(|f| &f.api_name == function) {
                    out.push(issue(&rp, format!("unknown function {function}")));
                }
            }
            ActionRule::Notify { recipients, template } => {
                check_source(&rp, recipients, None, out);
                if !api_name_ok(template) {
                    out.push(issue(&rp, "notify needs a template api_name"));
                }
            }
            ActionRule::Webhook { connector, .. } => {
                if !api_name_ok(connector) {
                    out.push(issue(&rp, "webhook needs a registered connector api_name"));
                }
            }
        }
    }
    for (i, c) in a.submission_criteria.iter().enumerate() {
        let cp = format!("{path}.submission_criteria[{i}]");
        if c.message.trim().is_empty() {
            out.push(issue(&cp, "a criterion needs a failure message"));
        }
        if c.all.is_empty() {
            out.push(issue(&cp, "a criterion needs at least one condition"));
        }
        for cond in &c.all {
            match cond {
                Condition::ParameterPresent(p) if !params.contains_key(p.as_str()) => {
                    out.push(issue(&cp, format!("unknown parameter {p}")))
                }
                Condition::CurrentUserInGroup(g) | Condition::CurrentUserHasMarking(g) if g.trim().is_empty() => {
                    out.push(issue(&cp, "empty group / marking"))
                }
                _ => {}
            }
        }
    }
}
