//! Dependency tracking and change impact analysis between two definitions.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use serde_json::Value;

use crate::model::{ActionRule, DataType, LinkBacking, OntologyDefinition};

/// Every addressable element with its JSON form: `object_type:customer`, `property:customer.arr`, ...
pub fn elements(d: &OntologyDefinition) -> BTreeMap<String, Value> {
    let mut m = BTreeMap::new();
    for p in &d.shared_properties {
        m.insert(format!("shared_property:{}", p.api_name), j(p));
    }
    for i in &d.interfaces {
        m.insert(format!("interface:{}", i.api_name), j(i));
    }
    for t in &d.object_types {
        let mut head = t.clone();
        head.properties.clear();
        m.insert(format!("object_type:{}", t.api_name), j(&head));
        for p in &t.properties {
            m.insert(format!("property:{}.{}", t.api_name, p.api_name), j(p));
        }
    }
    for l in &d.link_types {
        m.insert(format!("link_type:{}", l.api_name), j(l));
    }
    for a in &d.action_types {
        m.insert(format!("action_type:{}", a.api_name), j(a));
    }
    for f in &d.functions {
        m.insert(format!("function:{}", f.api_name), j(f));
    }
    for ev in &d.event_types {
        m.insert(format!("event_type:{}", ev.api_name), j(ev));
    }
    m
}

fn j<T: serde::Serialize>(v: &T) -> Value {
    serde_json::to_value(v).unwrap_or_default()
}

/// Edges `(dependent, dependency)`: the first element depends on the second.
pub fn dependencies(d: &OntologyDefinition) -> Vec<(String, String)> {
    let mut e = Vec::new();
    for i in &d.interfaces {
        for p in &i.properties {
            e.push((format!("interface:{}", i.api_name), format!("shared_property:{p}")));
        }
    }
    for t in &d.object_types {
        let me = format!("object_type:{}", t.api_name);
        for p in &t.properties {
            e.push((me.clone(), format!("property:{}.{}", t.api_name, p.api_name)));
        }
        for s in &t.shared_properties {
            e.push((me.clone(), format!("shared_property:{s}")));
        }
        for i in &t.implements {
            e.push((me.clone(), format!("interface:{i}")));
        }
    }
    for l in &d.link_types {
        e.push((format!("link_type:{}", l.api_name), format!("object_type:{}", l.source)));
        e.push((format!("link_type:{}", l.api_name), format!("object_type:{}", l.target)));
        match &l.backing {
            Some(LinkBacking::ForeignKey { property }) => {
                let owner = if l.cardinality == crate::model::Cardinality::OneToMany { &l.target } else { &l.source };
                e.push((format!("link_type:{}", l.api_name), format!("property:{owner}.{property}")));
            }
            Some(LinkBacking::Object { object_type, source_link, target_link }) => {
                e.push((format!("link_type:{}", l.api_name), format!("object_type:{object_type}")));
                e.push((format!("link_type:{}", l.api_name), format!("link_type:{source_link}")));
                e.push((format!("link_type:{}", l.api_name), format!("link_type:{target_link}")));
            }
            Some(LinkBacking::Relationships) | None => {}
        }
    }
    for a in &d.action_types {
        let me = format!("action_type:{}", a.api_name);
        e.push((me.clone(), format!("object_type:{}", a.target)));
        for m in &a.effective_modifies() {
            let local = d.object_type(&a.target).is_some_and(|t| t.properties.iter().any(|p| &p.api_name == m));
            e.push((me.clone(), if local { format!("property:{}.{m}", a.target) } else { format!("shared_property:{m}") }));
        }
        for r in &a.rules {
            match r {
                ActionRule::CreateObject { object_type, .. } | ActionRule::CreateOrModifyObject { object_type, .. } => {
                    e.push((me.clone(), format!("object_type:{object_type}")));
                }
                ActionRule::CreateLink { link_type, .. } | ActionRule::DeleteLink { link_type, .. } => {
                    e.push((me.clone(), format!("link_type:{link_type}")));
                }
                ActionRule::Function { function } => e.push((me.clone(), format!("function:{function}"))),
                _ => {}
            }
        }
    }
    for f in &d.functions {
        let me = format!("function:{}", f.api_name);
        for r in &f.reads {
            e.push((me.clone(), format!("object_type:{r}")));
        }
        for l in &f.traverses {
            e.push((me.clone(), format!("link_type:{l}")));
        }
    }
    for ev in &d.event_types {
        e.push((format!("event_type:{}", ev.api_name), format!("object_type:{}", ev.subject)));
    }
    e
}

/// Everything that (transitively) depends on `element`.
pub fn dependents_of(d: &OntologyDefinition, element: &str) -> BTreeSet<String> {
    let edges = dependencies(d);
    let mut out = BTreeSet::new();
    let mut frontier = vec![element.to_string()];
    while let Some(x) = frontier.pop() {
        for (dep, on) in &edges {
            if *on == x && out.insert(dep.clone()) {
                frontier.push(dep.clone());
            }
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Breaking {
    pub element: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Impact {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub changed: Vec<String>,
    pub breaking: Vec<Breaking>,
    /// Elements not changed themselves that depend on a removed or changed element.
    pub affected: Vec<String>,
}

fn data_type(v: &Value) -> Option<DataType> {
    serde_json::from_value(v.get("data_type")?.clone()).ok()
}

/// Change impact of moving from `old` to `new`.
pub fn impact(old: &OntologyDefinition, new: &OntologyDefinition) -> Impact {
    let (a, b) = (elements(old), elements(new));
    let mut imp = Impact::default();
    for k in b.keys() {
        if !a.contains_key(k) {
            imp.added.push(k.clone());
        }
    }
    for (k, va) in &a {
        match b.get(k) {
            None => {
                imp.removed.push(k.clone());
                if !k.starts_with("function:") && !k.starts_with("action_type:") {
                    imp.breaking.push(Breaking { element: k.clone(), reason: "removed (existing data or dependents reference it)".into() });
                } else {
                    imp.breaking.push(Breaking { element: k.clone(), reason: "removed (callers break)".into() });
                }
            }
            Some(vb) if vb != va => {
                imp.changed.push(k.clone());
                if k.starts_with("property:") || k.starts_with("shared_property:") {
                    let (ta, tb) = (data_type(va), data_type(vb));
                    if ta != tb {
                        let narrowing = matches!((&ta, &tb), (Some(DataType::Enum { values: x }), Some(DataType::Enum { values: y })) if x.iter().all(|v| y.contains(v)));
                        if !narrowing {
                            imp.breaking.push(Breaking { element: k.clone(), reason: format!("data type changed {ta:?} -> {tb:?}") });
                        }
                    }
                    if va.get("required") != Some(&Value::Bool(true)) && vb.get("required") == Some(&Value::Bool(true)) {
                        imp.breaking.push(Breaking { element: k.clone(), reason: "became required".into() });
                    }
                }
                if k.starts_with("link_type:") {
                    let ca: Option<crate::model::Cardinality> = va.get("cardinality").and_then(|c| serde_json::from_value(c.clone()).ok());
                    let cb: Option<crate::model::Cardinality> = vb.get("cardinality").and_then(|c| serde_json::from_value(c.clone()).ok());
                    if let (Some(x), Some(y)) = (ca, cb)
                        && ((y.source_single() && !x.source_single()) || (y.target_single() && !x.target_single()))
                    {
                        imp.breaking.push(Breaking {
                            element: k.clone(),
                            reason: format!("cardinality narrowed {} -> {}", x.as_str(), y.as_str()),
                        });
                    }
                    if va.get("source") != vb.get("source") || va.get("target") != vb.get("target") {
                        imp.breaking.push(Breaking { element: k.clone(), reason: "endpoints changed".into() });
                    }
                }
                if k.starts_with("object_type:") && va.get("classification") != vb.get("classification") {
                    imp.breaking.push(Breaking { element: k.clone(), reason: "classification changed (reader access changes)".into() });
                }
            }
            Some(_) => {}
        }
    }
    let touched: BTreeSet<String> = imp.removed.iter().chain(imp.changed.iter()).cloned().collect();
    let mut affected = BTreeSet::new();
    for t in &touched {
        affected.extend(dependents_of(old, t));
    }
    imp.affected = affected.into_iter().filter(|x| !touched.contains(x)).collect();
    imp
}
