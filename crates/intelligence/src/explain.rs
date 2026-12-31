//! Typed explanations: every result says which formula (id + version) produced it, from which
//! visible inputs, with which parameters, and which source evidence supports it.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use serde_json::Value;
use uuid::Uuid;

use crate::label::Label;

/// One input the formula read: a visible object, optionally one of its visible properties.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct InputRef {
    pub object_id: Uuid,
    pub object_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub property: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<Value>,
    /// FACT for a source value; INFERRED / PREDICTED when the input was reached over an inferred
    /// or predicted link.
    pub label: Label,
}

/// Source evidence behind a result: the evidence record and the object that cites it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct EvidenceRef {
    pub evidence_id: Uuid,
    pub object_id: Uuid,
    pub object_type: String,
}

/// How a result was produced.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Explanation {
    pub formula_id: String,
    pub formula_version: u32,
    /// The label of the result this explains.
    pub label: Label,
    /// Human-readable statement of the formula applied to these inputs.
    pub statement: String,
    pub inputs: Vec<InputRef>,
    /// Named parameters (thresholds, weights) the formula used, so a reviewer can recompute it.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub parameters: BTreeMap<String, Value>,
    /// Links traversed to connect the inputs (visible links only).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub link_ids: Vec<Uuid>,
    pub evidence: Vec<EvidenceRef>,
}

impl Explanation {
    pub fn new(formula_id: &str, formula_version: u32, label: Label, statement: impl Into<String>) -> Self {
        Self {
            formula_id: formula_id.into(),
            formula_version,
            label,
            statement: statement.into(),
            inputs: Vec::new(),
            parameters: BTreeMap::new(),
            link_ids: Vec::new(),
            evidence: Vec::new(),
        }
    }

    pub fn param(mut self, k: &str, v: impl Into<Value>) -> Self {
        self.parameters.insert(k.into(), v.into());
        self
    }

    /// Sort and de-duplicate inputs, links and evidence so equal inputs give byte-equal output.
    pub fn normalise(&mut self) {
        self.inputs.sort_by(|a, b| (a.object_id, &a.property).cmp(&(b.object_id, &b.property)));
        self.inputs.dedup_by(|a, b| a.object_id == b.object_id && a.property == b.property);
        self.link_ids.sort();
        self.link_ids.dedup();
        self.evidence.sort();
        self.evidence.dedup();
    }

    /// Drop evidence the caller may not see (decided by the storage layer). Hidden evidence is
    /// removed silently: the result is identical to evidence that does not exist.
    pub fn retain_evidence(&mut self, visible: &BTreeSet<Uuid>) {
        self.evidence.retain(|e| visible.contains(&e.evidence_id));
    }

    /// Every object id the explanation cites.
    pub fn object_ids(&self) -> BTreeSet<Uuid> {
        self.inputs.iter().map(|i| i.object_id).collect()
    }
}
