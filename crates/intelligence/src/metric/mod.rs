//! Metric definitions: a small YAML document modelled on metric views (a source, an optional
//! filter, dimensions and measures), with two deliberate differences:
//!
//! * relationships are followed with **link paths** (`contract.customer.segment`) declared by the
//!   published ontology, never with joins - a `joins` key is rejected;
//! * expressions use the restricted language in [`expr`]; raw SQL is rejected.
//!
//! ```yaml
//! format: axiom.metric/v1
//! name: overdue_by_segment
//! display_name: Overdue invoices by customer segment
//! source: invoice
//! filter: paid = false AND days_overdue > 0
//! dimensions:
//!   - name: currency
//!     expr: currency
//!   - name: segment
//!     expr: contract.customer.segment
//! measures:
//!   - name: overdue_amount
//!     expr: SUM(amount)
//!     unit: minor_units
//!   - name: invoices
//!     expr: COUNT()
//! ```
//!
//! Definitions are versioned per tenant (each save is a new immutable version) and carry a
//! `certified` flag that only the certification operation sets (never the YAML).

pub mod eval;
pub mod expr;

use std::collections::{BTreeMap, BTreeSet};

use axiom_ontology::{Cardinality, DataType, Issue, OntologyDefinition};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::IntelError;
use expr::{Agg, AggFn, CmpOp, Expr, Lit};

/// Document format identifier.
pub const METRIC_FORMAT: &str = "axiom.metric/v1";
/// Largest accepted definition document.
pub const MAX_METRIC_BYTES: usize = 64 * 1024;
pub const MAX_DIMENSIONS: usize = 16;
pub const MAX_MEASURES: usize = 16;
/// Most link hops in one path.
pub const MAX_PATH_HOPS: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DimensionSpec {
    pub name: String,
    pub expr: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub display_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeasureSpec {
    pub name: String,
    pub expr: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
}

/// A metric definition as written by its author.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetricSpec {
    pub format: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub display_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    /// The object type rows come from.
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<String>,
    #[serde(default)]
    pub dimensions: Vec<DimensionSpec>,
    pub measures: Vec<MeasureSpec>,
    /// Link paths follow only `fact` links by default. `include_inferred: true` (explicit opt-in,
    /// part of the versioned definition) also follows `inferred` links and labels the result
    /// INFERRED. `predicted` links are never followed, so predictions never reach an amount.
    #[serde(default, skip_serializing_if = "is_false")]
    pub include_inferred: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

impl MetricSpec {
    /// Canonical JSON and its SHA-256 (the integrity hash stored with every version).
    pub fn canonical_sha256(&self) -> (String, String) {
        let json = serde_json::to_string(self).unwrap_or_default();
        let hash = hex::encode(Sha256::digest(json.as_bytes()));
        (json, hash)
    }
}

fn issue(path: impl Into<String>, message: impl Into<String>) -> Issue {
    Issue { path: path.into(), message: message.into() }
}

fn valid_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && b[0].is_ascii_lowercase()
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

/// Parse a YAML (or JSON, which is YAML) metric document. Size-capped; unknown keys, `joins`,
/// `sql` and author-set `certified` are rejected.
pub fn parse_yaml(text: &str) -> Result<MetricSpec, IntelError> {
    if text.len() > MAX_METRIC_BYTES {
        return Err(IntelError::invalid("document", format!("larger than {MAX_METRIC_BYTES} bytes")));
    }
    // serde_norway bounds recursion depth and alias expansion.
    let raw: Value = serde_norway::from_str(text).map_err(|e| IntelError::invalid("document", format!("not valid YAML: {e}")))?;
    let Some(obj) = raw.as_object() else {
        return Err(IntelError::invalid("document", "a metric definition is a mapping"));
    };
    let mut issues = Vec::new();
    if obj.contains_key("joins") || obj.contains_key("join") {
        issues.push(issue(
            "joins",
            "joins are not supported; follow relationships with link paths declared by the ontology (e.g. contract.customer.segment)",
        ));
    }
    for k in ["sql", "query", "raw_sql"] {
        if obj.contains_key(k) {
            issues.push(issue(k, "raw SQL is not accepted; use the restricted expression language"));
        }
    }
    if obj.contains_key("certified") {
        issues.push(issue("certified", "certification is granted by the certify operation, not by the definition"));
    }
    if !issues.is_empty() {
        return Err(IntelError::Invalid(issues));
    }
    serde_json::from_value(raw).map_err(|e| IntelError::invalid("document", e.to_string()))
}

/// One link hop of a path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Hop {
    pub link_type: String,
    /// True when followed from the link's source to its target.
    pub forward: bool,
    pub to_type: String,
}

/// A path resolved against the ontology.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ResolvedPath {
    pub hops: Vec<Hop>,
    pub property: String,
    pub data_type: DataType,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Family {
    Numeric,
    Bool,
    Text,
}

fn family(t: &DataType) -> Option<Family> {
    match t {
        DataType::Integer | DataType::Decimal | DataType::Money => Some(Family::Numeric),
        DataType::Boolean => Some(Family::Bool),
        DataType::String | DataType::Date | DataType::Timestamp | DataType::Enum { .. } | DataType::ObjectRef { .. } => Some(Family::Text),
        DataType::Struct { .. } => None,
    }
}

/// Resolve `path` from object type `start`: every segment but the last is a to-one link
/// navigation (forward name or link api name from the source side, inverse name from the target
/// side); the last is a property of the type reached.
pub fn resolve_path(def: &OntologyDefinition, start: &str, path: &[String]) -> Result<ResolvedPath, String> {
    let Some((prop, nav)) = path.split_last() else { return Err("empty path".into()) };
    if nav.len() > MAX_PATH_HOPS {
        return Err(format!("more than {MAX_PATH_HOPS} link hops"));
    }
    let mut cur = start.to_string();
    let mut hops = Vec::new();
    for seg in nav {
        let fwd: Vec<_> = def
            .link_types
            .iter()
            .filter(|l| {
                l.source == cur && (l.forward_name.as_deref() == Some(seg.as_str()) || (l.forward_name.is_none() && &l.api_name == seg))
            })
            .collect();
        let inv: Vec<_> = def.link_types.iter().filter(|l| l.target == cur && l.inverse_name.as_deref() == Some(seg.as_str())).collect();
        let (l, forward) = match (fwd.as_slice(), inv.as_slice()) {
            ([l], []) => (*l, true),
            ([], [l]) => (*l, false),
            ([], []) => return Err(format!("{seg}: no link named {seg} from {cur}")),
            _ => return Err(format!("{seg}: ambiguous link name from {cur}")),
        };
        let to_one = if forward {
            matches!(l.cardinality, Cardinality::ManyToOne | Cardinality::OneToOne)
        } else {
            matches!(l.cardinality, Cardinality::OneToMany | Cardinality::OneToOne)
        };
        if !to_one {
            return Err(format!(
                "{seg}: navigates to many {}; define the metric on that type instead",
                if forward { &l.target } else { &l.source }
            ));
        }
        cur = if forward { l.target.clone() } else { l.source.clone() };
        hops.push(Hop { link_type: l.api_name.clone(), forward, to_type: cur.clone() });
    }
    let t = def.object_type(&cur).ok_or_else(|| format!("object type {cur} is not defined"))?;
    let p = def
        .effective_properties(t)
        .into_iter()
        .find(|p| &p.api_name == prop)
        .ok_or_else(|| format!("{prop}: no property {prop} on {cur}"))?;
    if p.multi_valued {
        return Err(format!("{prop}: multi-valued properties cannot be used in metrics yet"));
    }
    if family(&p.data_type).is_none() {
        return Err(format!("{prop}: struct properties cannot be used in metrics"));
    }
    Ok(ResolvedPath { hops, property: prop.clone(), data_type: p.data_type })
}

/// A measure ready to evaluate.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CompiledMeasure {
    pub name: String,
    pub func: AggFn,
    pub path: Option<ResolvedPath>,
}

/// A validated metric with every path resolved.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CompiledMetric {
    pub spec: MetricSpec,
    pub spec_sha256: String,
    #[serde(skip)]
    pub filter: Option<Expr>,
    pub dimensions: Vec<(String, ResolvedPath)>,
    pub measures: Vec<CompiledMeasure>,
    /// Every path the metric reads, resolved.
    #[serde(skip)]
    pub paths: BTreeMap<Vec<String>, ResolvedPath>,
    /// Object types and link types evaluation needs loaded.
    pub object_types: BTreeSet<String>,
    pub link_types: BTreeSet<String>,
}

struct Checker<'a> {
    def: &'a OntologyDefinition,
    source: &'a str,
    issues: Vec<Issue>,
    paths: BTreeMap<Vec<String>, ResolvedPath>,
}

impl Checker<'_> {
    fn path(&mut self, at: &str, p: &[String]) -> Option<ResolvedPath> {
        match resolve_path(self.def, self.source, p) {
            Ok(r) => {
                self.paths.insert(p.to_vec(), r.clone());
                Some(r)
            }
            Err(m) => {
                self.issues.push(issue(at, m));
                None
            }
        }
    }

    fn lit_fits(&self, t: &DataType, l: &Lit) -> Result<(), String> {
        match (family(t), l) {
            (_, Lit::Null) => Ok(()),
            (Some(Family::Numeric), Lit::Int(_) | Lit::Dec(_)) => Ok(()),
            (Some(Family::Bool), Lit::Bool(_)) => Ok(()),
            (Some(Family::Text), Lit::Str(s)) => match t {
                DataType::Enum { values } if !values.contains(s) => Err(format!("'{s}' is not one of {values:?}")),
                _ => Ok(()),
            },
            _ => Err(format!("literal {l:?} does not fit {t:?}")),
        }
    }

    /// Type of an operand: Some(Some(t)) for a path, Some(None) for a literal, None on error.
    fn operand(&mut self, at: &str, e: &Expr) -> Option<Option<DataType>> {
        match e {
            Expr::Path { path } => self.path(at, path).map(|r| Some(r.data_type)),
            Expr::Lit { .. } => Some(None),
            _ => {
                self.issues.push(issue(at, "comparison operands are a path or a literal"));
                None
            }
        }
    }

    fn boolean(&mut self, at: &str, e: &Expr) {
        match e {
            Expr::And { args } | Expr::Or { args } => args.iter().for_each(|a| self.boolean(at, a)),
            Expr::Not { arg } => self.boolean(at, arg),
            Expr::Lit { lit: Lit::Bool(_) } => {}
            Expr::Lit { .. } => self.issues.push(issue(at, "a filter must be a condition")),
            Expr::Path { path } => {
                if let Some(r) = self.path(at, path)
                    && family(&r.data_type) != Some(Family::Bool)
                {
                    self.issues.push(issue(at, format!("{}: a bare path in a filter must be boolean", path.join("."))));
                }
            }
            Expr::IsNull { expr, .. } => {
                self.operand(at, expr);
            }
            Expr::In { expr, list } => {
                if let Some(Some(t)) = self.operand(at, expr) {
                    for l in list {
                        if let Err(m) = self.lit_fits(&t, l) {
                            self.issues.push(issue(at, m));
                        }
                    }
                } else if !matches!(**expr, Expr::Path { .. }) {
                    self.issues.push(issue(at, "IN applies to a path"));
                }
            }
            Expr::Cmp { left, cmp, right } => {
                let lt = self.operand(at, left);
                let rt = self.operand(at, right);
                let (Some(lt), Some(rt)) = (lt, rt) else { return };
                let ordering = !matches!(cmp, CmpOp::Eq | CmpOp::Ne);
                match (&lt, &rt) {
                    (None, None) => self.issues.push(issue(at, "a comparison needs at least one path")),
                    (Some(t), None) | (None, Some(t)) => {
                        let l = match (&**left, &**right) {
                            (Expr::Lit { lit }, _) | (_, Expr::Lit { lit }) => lit.clone(),
                            _ => Lit::Null,
                        };
                        if let Err(m) = self.lit_fits(t, &l) {
                            self.issues.push(issue(at, m));
                        }
                        if ordering && family(t) == Some(Family::Bool) {
                            self.issues.push(issue(at, "booleans cannot be ordered"));
                        }
                    }
                    (Some(a), Some(b)) => {
                        if family(a) != family(b) {
                            self.issues.push(issue(at, "compared paths have incompatible types"));
                        }
                        if ordering && family(a) == Some(Family::Bool) {
                            self.issues.push(issue(at, "booleans cannot be ordered"));
                        }
                    }
                }
            }
        }
    }
}

/// Validate `spec` against the published ontology and resolve every path. All problems are
/// reported together.
pub fn compile(spec: &MetricSpec, def: &OntologyDefinition) -> Result<CompiledMetric, IntelError> {
    let mut c = Checker { def, source: &spec.source, issues: Vec::new(), paths: BTreeMap::new() };
    if spec.format != METRIC_FORMAT {
        c.issues.push(issue("format", format!("must be {METRIC_FORMAT}")));
    }
    if !valid_name(&spec.name) {
        c.issues.push(issue("name", "lower snake case, 1-63 characters, starting with a letter"));
    }
    if spec.display_name.chars().count() > 200 {
        c.issues.push(issue("display_name", "at most 200 characters"));
    }
    if spec.description.chars().count() > 2_000 {
        c.issues.push(issue("description", "at most 2000 characters"));
    }
    if def.object_type(&spec.source).is_none() {
        c.issues.push(issue("source", format!("object type {} is not defined in the published ontology", spec.source)));
        return Err(IntelError::Invalid(c.issues));
    }
    if spec.dimensions.len() > MAX_DIMENSIONS {
        c.issues.push(issue("dimensions", format!("at most {MAX_DIMENSIONS}")));
    }
    if spec.measures.is_empty() || spec.measures.len() > MAX_MEASURES {
        c.issues.push(issue("measures", format!("between 1 and {MAX_MEASURES}")));
    }
    let mut names = BTreeSet::new();
    for (i, n) in spec.dimensions.iter().map(|d| &d.name).chain(spec.measures.iter().map(|m| &m.name)).enumerate() {
        if !valid_name(n) {
            c.issues.push(issue(format!("names[{i}]"), format!("{n}: lower snake case, 1-63 characters")));
        }
        if !names.insert(n.clone()) {
            c.issues.push(issue(format!("names[{i}]"), format!("{n}: duplicate dimension / measure name")));
        }
    }
    let filter = match &spec.filter {
        None => None,
        Some(f) => match expr::parse_filter(f) {
            Ok(e) => {
                c.boolean("filter", &e);
                Some(e)
            }
            Err(m) => {
                c.issues.push(issue("filter", m));
                None
            }
        },
    };
    let mut dimensions = Vec::new();
    for (i, d) in spec.dimensions.iter().enumerate() {
        let at = format!("dimensions[{i}].expr");
        match expr::parse_dimension(&d.expr) {
            Ok(p) => {
                if let Some(r) = c.path(&at, &p) {
                    dimensions.push((d.name.clone(), r));
                }
            }
            Err(m) => c.issues.push(issue(at, m)),
        }
    }
    let mut measures = Vec::new();
    for (i, m) in spec.measures.iter().enumerate() {
        let at = format!("measures[{i}].expr");
        if m.unit.as_ref().is_some_and(|u| u.is_empty() || u.len() > 32) {
            c.issues.push(issue(format!("measures[{i}].unit"), "1-32 characters"));
        }
        match expr::parse_measure(&m.expr) {
            Ok(Agg { func, path }) => {
                let resolved = match &path {
                    None => None,
                    Some(p) => match c.path(&at, p) {
                        Some(r) => Some(r),
                        None => continue,
                    },
                };
                if let Some(r) = &resolved {
                    let fam = family(&r.data_type);
                    if matches!(func, AggFn::Sum | AggFn::Avg) && fam != Some(Family::Numeric) {
                        c.issues.push(issue(&at, format!("{func:?} needs a numeric property")));
                    }
                    if matches!(func, AggFn::Min | AggFn::Max) && fam == Some(Family::Bool) {
                        c.issues.push(issue(&at, format!("{func:?} cannot apply to a boolean")));
                    }
                }
                measures.push(CompiledMeasure { name: m.name.clone(), func, path: resolved });
            }
            Err(e) => c.issues.push(issue(at, e)),
        }
    }
    if !c.issues.is_empty() {
        return Err(IntelError::Invalid(c.issues));
    }
    let mut object_types = BTreeSet::from([spec.source.clone()]);
    let mut link_types = BTreeSet::new();
    for r in c.paths.values() {
        for h in &r.hops {
            object_types.insert(h.to_type.clone());
            link_types.insert(h.link_type.clone());
        }
    }
    let (_, spec_sha256) = spec.canonical_sha256();
    Ok(CompiledMetric { spec: spec.clone(), spec_sha256, filter, dimensions, measures, paths: c.paths, object_types, link_types })
}
