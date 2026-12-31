//! Trigger gating: what a run may know about the thing that triggered it.
//!
//! A trigger fires only for objects the run's principal can see (current, clearance, markings,
//! role grants), and the scope its conditions read is built ONLY from the redacted view of those
//! objects plus payload fields whose declared classification and markings the principal holds.
//! A hidden object produces [`Gate::Hidden`]: no run, no condition evaluation, no record that
//! names it. This is what makes conditions unable to carry information from hidden objects:
//! the evaluator never receives a hidden value (property tests in `tests/automation.rs`).

use std::collections::{BTreeMap, BTreeSet};

use axiom_authorization::Classification;
use axiom_ontology::model::{OntologyDefinition, PropertyDef};
use axiom_ontology::security::{ObjectRecord, SecurityContext};
use serde_json::{Map, Value, json};

/// Labels of one payload field: classification and markings a reader must hold.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FieldLabel {
    pub classification: Option<Classification>,
    pub markings: BTreeSet<String>,
}

impl FieldLabel {
    pub fn from_property(p: &PropertyDef) -> Self {
        Self {
            // An unparseable label fails closed (treated as restricted).
            classification: p.classification.as_deref().map(|c| Classification::parse(c).unwrap_or(Classification::Restricted)),
            markings: p.markings.iter().cloned().collect(),
        }
    }
}

/// Everything known about one trigger occurrence, BEFORE gating.
#[derive(Debug, Clone, Default)]
pub struct TriggerInput {
    pub kind: String,
    pub event_type: Option<String>,
    /// The subject object (business event subject, insight subject, manual object input).
    pub object: Option<ObjectRecord>,
    /// Event payload (fields without a label in `payload_labels` are dropped: allowlist).
    pub payload: Map<String, Value>,
    pub payload_labels: BTreeMap<String, FieldLabel>,
    /// Markings the event as a whole carries (the reader must hold all).
    pub event_markings: BTreeSet<String>,
    /// Classification of the event as a whole.
    pub event_classification: Option<Classification>,
    /// Manual inputs (object refs are listed in `input_objects`).
    pub inputs: Map<String, Value>,
    /// Objects referenced by object_ref inputs, by input name (None = not found).
    pub input_objects: BTreeMap<String, Option<ObjectRecord>>,
}

/// The outcome of gating.
#[derive(Debug, Clone, PartialEq)]
pub enum Gate {
    /// The trigger may fire; the scope conditions and parameter expressions read.
    Fire(Value),
    /// Something the trigger references is not visible to the principal (or does not exist):
    /// the trigger is dropped exactly as if it had not happened.
    Hidden,
}

/// The redacted view of an object as the conditions see it (`id`, `object_type`, visible
/// properties). `None` when the object is not visible or not current.
pub fn visible_view(sec: &SecurityContext, def: Option<&OntologyDefinition>, o: &ObjectRecord) -> Option<Value> {
    if !sec.is_current(o.valid_from, o.valid_to, sec.now) {
        return None;
    }
    let v = sec.present(o, def)?;
    let props: Map<String, Value> = v.object.properties.into_iter().collect();
    Some(json!({"id": o.id, "object_type": o.object_type, "properties": props}))
}

fn may_read(sec: &SecurityContext, l: &FieldLabel) -> bool {
    l.classification.is_none_or(|c| c <= sec.subject.clearance) && l.markings.iter().all(|m| sec.markings.contains(m))
}

/// Gate a trigger for the principal of `sec`.
pub fn gate(sec: &SecurityContext, def: Option<&OntologyDefinition>, t: &TriggerInput) -> Gate {
    if !t.event_markings.iter().all(|m| sec.markings.contains(m)) {
        return Gate::Hidden;
    }
    if t.event_classification.is_some_and(|c| c > sec.subject.clearance) {
        return Gate::Hidden;
    }
    let object = match &t.object {
        Some(o) => match visible_view(sec, def, o) {
            Some(v) => v,
            None => return Gate::Hidden,
        },
        None => Value::Null,
    };
    let mut inputs = t.inputs.clone();
    for (name, o) in &t.input_objects {
        match o.as_ref().and_then(|o| visible_view(sec, def, o)) {
            Some(v) => {
                inputs.insert(name.clone(), v);
            }
            None => return Gate::Hidden,
        }
    }
    let payload: Map<String, Value> = t
        .payload
        .iter()
        .filter(|(k, _)| t.payload_labels.get(*k).is_some_and(|l| may_read(sec, l)))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    Gate::Fire(json!({
        "trigger": {"kind": t.kind, "event_type": t.event_type, "object": object, "payload": payload},
        "inputs": inputs,
        "steps": {},
        "run": {}
    }))
}

/// Payload labels of an M1 business event type (from the published ontology).
pub fn event_labels(def: &OntologyDefinition, event_type: &str) -> BTreeMap<String, FieldLabel> {
    def.event_type(event_type)
        .map(|et| et.payload.iter().map(|p| (p.api_name.clone(), FieldLabel::from_property(p))).collect())
        .unwrap_or_default()
}

/// Whether a reader's gated scope `caller` contains everything the workflow principal's gated
/// scope `principal` contains, with the same values (objects: every key of `principal` is present
/// in `caller` and covered recursively; any other value, arrays included, must be equal). Used to
/// decide whether results computed over the principal's view (condition and branch outcomes,
/// refusal reasons, labels) may be shown to the reader: when it does not hold, those results could
/// carry information the reader cannot see, so they are withheld. Fails closed on any difference.
pub fn covers(caller: &Value, principal: &Value) -> bool {
    match (caller, principal) {
        (Value::Object(c), Value::Object(p)) => p.iter().all(|(k, pv)| c.get(k).is_some_and(|cv| covers(cv, pv))),
        (c, p) => c == p,
    }
}
