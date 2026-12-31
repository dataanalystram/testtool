//! `axiom.reconcile/v1`: a declarative rule comparing the records of TWO sources that are mapped
//! to the SAME ontology object type (for example CRM contracts against billing invoices).
//!
//! ```yaml
//! schema: axiom.reconcile/v1
//! id: contract_totals
//! name: CRM contract totals vs billing
//! object_type: contract
//! left:  {source_system: crm, label: CRM}
//! right: {source_system: billing, label: Billing, markings: [finance], classification: confidential}
//! keys:
//!   - {left: contract_no, right: contract_no, normalize: trim_lower}
//! compare:
//!   - {left: total, right: total, how: {kind: number, abs_tolerance: 0.05}}
//!   - {left: currency, right: currency, how: {kind: text, case_insensitive: true}}
//! fix:                      # optional: proposals become M5 drafts (never direct writes)
//!   executor_agent: recon-fixer
//!   action_type: set_contract_total
//!   parameters: {contract: {$ref: left.id}, new_total: {$ref: right.properties.total}}
//! ```
//!
//! Records come from `axiom.entities` of `object_type` whose `external_source` is the side's
//! `source_system`. A side's `markings` / `classification` are what a reader must hold to see that
//! side; every finding carries the union of both sides' labels, so only a principal who can see
//! both sides ever sees a result.

use std::collections::BTreeSet;

use axiom_authorization::{Classification, valid_marking};
use axiom_ontology::model::{DataType, OntologyDefinition};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::{Issue, field_name, ident, issue, text};

/// Schema identifier every rule carries.
pub const SCHEMA: &str = "axiom.reconcile/v1";
/// Most key pairs one rule may match on.
pub const MAX_KEYS: usize = 8;
/// Most comparisons one rule may make.
pub const MAX_COMPARES: usize = 64;
/// Most records one side may contribute to one run (larger populations are refused, never
/// silently truncated).
pub const MAX_RECORDS_PER_SIDE: usize = 20_000;
/// Largest rule document (bytes).
pub const MAX_RULE_BYTES: usize = 64 * 1024;

fn internal() -> Classification {
    Classification::Internal
}

/// One source of the comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Side {
    /// `axiom.entities.external_source` of this side's records (`^[a-z][a-z0-9_]{1,40}$`).
    pub source_system: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Markings a reader must hold to see this side.
    #[serde(default)]
    pub markings: BTreeSet<String>,
    /// Clearance a reader needs to see this side.
    #[serde(default = "internal")]
    pub classification: Classification,
}

/// How a key value is normalised before matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Normalize {
    #[default]
    Exact,
    Trim,
    TrimLower,
}

/// One matching key: a property of the left record against a property of the right record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyPair {
    pub left: String,
    pub right: String,
    #[serde(default)]
    pub normalize: Normalize,
}

/// How two values are compared.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum How {
    /// Numbers (JSON numbers or numeric strings). Equal when `|a-b| <= abs_tolerance` or
    /// `|a-b| <= rel_tolerance * max(|a|, |b|)`.
    Number {
        #[serde(default)]
        abs_tolerance: f64,
        #[serde(default)]
        rel_tolerance: f64,
    },
    /// Strings, optionally trimmed and case-insensitive.
    Text {
        #[serde(default)]
        case_insensitive: bool,
        #[serde(default)]
        trim: bool,
    },
    /// JSON equality.
    Exact,
}

/// One comparison.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Comparison {
    pub left: String,
    pub right: String,
    pub how: How,
}

impl Comparison {
    /// Display name of the comparison (`left` when both sides use one name, else `left~right`).
    pub fn name(&self) -> String {
        if self.left == self.right { self.left.clone() } else { format!("{}~{}", self.left, self.right) }
    }
}

/// A fix template: the M5 draft a person may propose for a finding (never applied directly).
/// Parameter values are literals or `{"$ref": path}` with path one of `left.id`, `right.id`,
/// `left.properties.<p>`, `right.properties.<p>` or `key`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FixTemplate {
    pub executor_agent: String,
    pub action_type: String,
    #[serde(default)]
    pub parameters: Map<String, Value>,
}

/// An `axiom.reconcile/v1` rule.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReconcileRule {
    pub schema: String,
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub object_type: String,
    pub left: Side,
    pub right: Side,
    pub keys: Vec<KeyPair>,
    #[serde(default)]
    pub compare: Vec<Comparison>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix: Option<FixTemplate>,
}

fn numeric(dt: &DataType) -> bool {
    matches!(dt, DataType::Integer | DataType::Decimal | DataType::Money)
}

/// Whether `path` is an allowed `$ref` path.
pub fn valid_ref(path: &str) -> bool {
    match path {
        "left.id" | "right.id" | "key" => true,
        p => p.strip_prefix("left.properties.").or_else(|| p.strip_prefix("right.properties.")).is_some_and(field_name),
    }
}

impl ReconcileRule {
    /// Parse a JSON or YAML rule.
    pub fn parse(src: &str) -> Result<Self, String> {
        crate::parse_document(src, MAX_RULE_BYTES)
    }

    /// Markings of every result of this rule: the union of both sides.
    pub fn markings(&self) -> BTreeSet<String> {
        self.left.markings.union(&self.right.markings).cloned().collect()
    }

    /// Classification of every result of this rule: the higher side.
    pub fn classification(&self) -> Classification {
        self.left.classification.max(self.right.classification)
    }

    /// Every property the rule reads on the left (keys then comparisons).
    pub fn left_fields(&self) -> BTreeSet<String> {
        self.keys.iter().map(|k| k.left.clone()).chain(self.compare.iter().map(|c| c.left.clone())).collect()
    }

    /// Every property the rule reads on the right.
    pub fn right_fields(&self) -> BTreeSet<String> {
        self.keys.iter().map(|k| k.right.clone()).chain(self.compare.iter().map(|c| c.right.clone())).collect()
    }

    /// Validate the rule; with the published ontology, also the object type, the properties and
    /// the fix action. Unknown members were already refused by the parser.
    pub fn validate(&self, onto: Option<&OntologyDefinition>) -> Result<(), Vec<Issue>> {
        let mut v = Vec::new();
        if self.schema != SCHEMA {
            issue(&mut v, "/schema", format!("must be {SCHEMA}"));
        }
        if !ident(&self.id, 3, 64) {
            issue(&mut v, "/id", "must match ^[a-z][a-z0-9_]{2,63}$");
        }
        if self.name.trim().is_empty() || !text(&self.name, 200) {
            issue(&mut v, "/name", "1-200 characters, no control characters");
        }
        if self.description.as_deref().is_some_and(|d| !text(d, 2000)) {
            issue(&mut v, "/description", "at most 2000 characters, no control characters");
        }
        if !ident(&self.object_type, 2, 64) {
            issue(&mut v, "/object_type", "must be an ontology object type api name");
        }
        for (name, s) in [("left", &self.left), ("right", &self.right)] {
            if !ident(&s.source_system, 2, 41) {
                issue(&mut v, format!("/{name}/source_system"), "must match ^[a-z][a-z0-9_]{1,40}$");
            }
            if s.label.as_deref().is_some_and(|l| l.is_empty() || !text(l, 80)) {
                issue(&mut v, format!("/{name}/label"), "1-80 characters");
            }
            if s.markings.len() > 16 || !s.markings.iter().all(|m| valid_marking(m)) {
                issue(&mut v, format!("/{name}/markings"), "at most 16 markings, each [a-z0-9_-]{1,64}");
            }
        }
        if self.left.source_system == self.right.source_system {
            issue(&mut v, "/right/source_system", "the two sides must be different source systems");
        }
        if self.keys.is_empty() || self.keys.len() > MAX_KEYS {
            issue(&mut v, "/keys", format!("1-{MAX_KEYS} key pairs"));
        }
        for (i, k) in self.keys.iter().enumerate() {
            if !field_name(&k.left) {
                issue(&mut v, format!("/keys/{i}/left"), "invalid property name");
            }
            if !field_name(&k.right) {
                issue(&mut v, format!("/keys/{i}/right"), "invalid property name");
            }
        }
        if self.compare.len() > MAX_COMPARES {
            issue(&mut v, "/compare", format!("at most {MAX_COMPARES} comparisons"));
        }
        for (i, c) in self.compare.iter().enumerate() {
            if !field_name(&c.left) {
                issue(&mut v, format!("/compare/{i}/left"), "invalid property name");
            }
            if !field_name(&c.right) {
                issue(&mut v, format!("/compare/{i}/right"), "invalid property name");
            }
            if let How::Number { abs_tolerance, rel_tolerance } = c.how {
                let ok =
                    abs_tolerance.is_finite() && abs_tolerance >= 0.0 && rel_tolerance.is_finite() && (0.0..=1.0).contains(&rel_tolerance);
                if !ok {
                    issue(&mut v, format!("/compare/{i}/how"), "abs_tolerance >= 0 and 0 <= rel_tolerance <= 1, both finite");
                }
            }
        }
        if let Some(f) = &self.fix {
            if !(3..=64).contains(&f.executor_agent.len())
                || !f.executor_agent.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
            {
                issue(&mut v, "/fix/executor_agent", "must be an M5 agent id");
            }
            if !ident(&f.action_type, 2, 64) {
                issue(&mut v, "/fix/action_type", "must be an ontology action type api name");
            }
            if f.parameters.len() > 32 {
                issue(&mut v, "/fix/parameters", "at most 32 parameters");
            }
            for (k, p) in &f.parameters {
                if let Some(r) = p.as_object().and_then(|o| o.get("$ref")) {
                    let ok = p.as_object().is_some_and(|o| o.len() == 1) && r.as_str().is_some_and(valid_ref);
                    if !ok {
                        issue(
                            &mut v,
                            format!("/fix/parameters/{k}"),
                            "$ref must be left.id, right.id, key, left.properties.<p> or right.properties.<p>",
                        );
                    }
                }
            }
        }
        if let Some(d) = onto {
            match d.object_type(&self.object_type) {
                None => issue(&mut v, "/object_type", "not an object type of the published ontology"),
                Some(t) => {
                    let props = d.effective_properties(t);
                    let find = |n: &str| props.iter().find(|p| p.api_name == n);
                    for (i, k) in self.keys.iter().enumerate() {
                        for (side, n) in [("left", &k.left), ("right", &k.right)] {
                            if find(n).is_none() {
                                issue(&mut v, format!("/keys/{i}/{side}"), format!("{n} is not a property of {}", self.object_type));
                            }
                        }
                    }
                    for (i, c) in self.compare.iter().enumerate() {
                        for (side, n) in [("left", &c.left), ("right", &c.right)] {
                            match find(n) {
                                None => {
                                    issue(&mut v, format!("/compare/{i}/{side}"), format!("{n} is not a property of {}", self.object_type))
                                }
                                Some(p) if matches!(c.how, How::Number { .. }) && !numeric(&p.data_type) => {
                                    issue(&mut v, format!("/compare/{i}/how"), format!("{n} is not numeric"));
                                }
                                Some(_) => {}
                            }
                        }
                    }
                }
            }
            if let Some(f) = &self.fix
                && !d.action_types.iter().any(|a| a.api_name == f.action_type)
            {
                issue(&mut v, "/fix/action_type", "not an action type of the published ontology");
            }
        }
        if v.is_empty() { Ok(()) } else { Err(v) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const YAML: &str = r#"
schema: axiom.reconcile/v1
id: contract_totals
name: CRM contract totals vs billing
object_type: contract
left: {source_system: crm, label: CRM}
right: {source_system: billing, label: Billing, markings: [finance], classification: confidential}
keys:
  - {left: contract_no, right: contract_no, normalize: trim_lower}
compare:
  - {left: total, right: total, how: {kind: number, abs_tolerance: 0.05}}
  - {left: currency, right: currency, how: {kind: text, case_insensitive: true}}
"#;

    #[test]
    fn parses_yaml_and_validates() {
        let r = ReconcileRule::parse(YAML).expect("parse");
        assert_eq!(r.keys[0].normalize, Normalize::TrimLower);
        assert!(r.validate(None).is_ok());
        assert_eq!(r.markings().into_iter().collect::<Vec<_>>(), vec!["finance".to_string()]);
        assert_eq!(r.classification(), Classification::Confidential);
    }

    #[test]
    fn refuses_unknown_members_and_bad_values() {
        let unknown = YAML.replace("object_type: contract", "object_type: contract\nwebhook: https://example.invalid");
        assert!(ReconcileRule::parse(&unknown).is_err());
        let mut r = ReconcileRule::parse(YAML).expect("parse");
        r.right.source_system = "crm".into();
        r.compare[0].how = How::Number { abs_tolerance: -1.0, rel_tolerance: 0.0 };
        r.keys.clear();
        let issues = r.validate(None).expect_err("invalid");
        let ptrs: Vec<&str> = issues.iter().map(|i| i.pointer.as_str()).collect();
        assert!(ptrs.contains(&"/right/source_system") && ptrs.contains(&"/compare/0/how") && ptrs.contains(&"/keys"), "{ptrs:?}");
    }

    #[test]
    fn ref_paths_are_closed() {
        assert!(valid_ref("left.id") && valid_ref("right.properties.total") && valid_ref("key"));
        assert!(!valid_ref("left.properties.") && !valid_ref("trigger.x") && !valid_ref("right.properties.a b"));
    }
}
