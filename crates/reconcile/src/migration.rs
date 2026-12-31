//! Migration planning, DRY RUN ONLY.
//!
//! An `axiom.migration/v1` spec maps objects of a discovered source schema onto ontology object
//! types, field by field, with typed transforms. [`MigrationSpec::validate`] checks it against the
//! latest discovery [`Inventory`] of the source and the published ontology (fields exist, types
//! are compatible, required properties are mapped, lookups point at mappings of the right type)
//! and orders the mappings by their lookup dependencies (cycles refused). [`dry_run`] then turns
//! source rows into a row-level diff against the existing records a reader may see
//! (`create` / `update` / `unchanged` / `error`) plus a data-quality report.
//!
//! Nothing is executed: there is no code path that writes to an external system or applies the
//! plan to the ontology. Target-system writes stay behind the connector write gate, which is
//! compiled out (`axiom-connector-sdk` without `write-capability`).

use std::collections::{BTreeMap, BTreeSet};

use axiom_authorization::Classification;
use axiom_ontology::model::{DataType, OntologyDefinition};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::discovery::Inventory;
use crate::{Issue, field_name, ident, issue};

pub const SCHEMA: &str = "axiom.migration/v1";
pub const MAX_MAPPINGS: usize = 20;
pub const MAX_FIELDS: usize = 200;
/// Most source rows one dry run accepts (all mappings together).
pub const MAX_ROWS: usize = 5_000;
pub const MAX_SPEC_BYTES: usize = 128 * 1024;
/// What every report says about execution.
pub const EXECUTION: &str = "not_available: dry-run only; target-system writes are compiled out (connector write gate off)";

/// A typed field transform. Written as a name (`trim`, `to_decimal`, ...) or as a one-member
/// object (`{constant: <value>}`, `{lookup: <mapping>}`), identically in JSON and YAML.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(try_from = "TransformRepr", into = "TransformRepr")]
pub enum Transform {
    #[default]
    Copy,
    Trim,
    Lower,
    Upper,
    ToInteger,
    ToDecimal,
    ToBoolean,
    /// `YYYY-MM-DD` (a longer ISO timestamp keeps its date part).
    ToDate,
    /// A literal (no source field).
    Constant(Value),
    /// The id of the record another mapping produces for this key value (dependency edge).
    Lookup(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
enum TransformRepr {
    Name(String),
    Constant { constant: Value },
    Lookup { lookup: String },
}

impl TryFrom<TransformRepr> for Transform {
    type Error = String;
    fn try_from(r: TransformRepr) -> Result<Self, String> {
        Ok(match r {
            TransformRepr::Constant { constant } => Transform::Constant(constant),
            TransformRepr::Lookup { lookup } => Transform::Lookup(lookup),
            TransformRepr::Name(n) => match n.as_str() {
                "copy" => Transform::Copy,
                "trim" => Transform::Trim,
                "lower" => Transform::Lower,
                "upper" => Transform::Upper,
                "to_integer" => Transform::ToInteger,
                "to_decimal" => Transform::ToDecimal,
                "to_boolean" => Transform::ToBoolean,
                "to_date" => Transform::ToDate,
                other => return Err(format!("unknown transform {other}")),
            },
        })
    }
}

impl From<Transform> for TransformRepr {
    fn from(t: Transform) -> Self {
        let n = |s: &str| TransformRepr::Name(s.to_string());
        match t {
            Transform::Copy => n("copy"),
            Transform::Trim => n("trim"),
            Transform::Lower => n("lower"),
            Transform::Upper => n("upper"),
            Transform::ToInteger => n("to_integer"),
            Transform::ToDecimal => n("to_decimal"),
            Transform::ToBoolean => n("to_boolean"),
            Transform::ToDate => n("to_date"),
            Transform::Constant(constant) => TransformRepr::Constant { constant },
            Transform::Lookup(lookup) => TransformRepr::Lookup { lookup },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldMap {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    pub target: String,
    #[serde(default)]
    pub transform: Transform,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyMap {
    pub source: String,
    pub target: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mapping {
    pub name: String,
    pub source_object: String,
    pub target_object_type: String,
    pub key: KeyMap,
    pub fields: Vec<FieldMap>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MigrationSpec {
    pub schema: String,
    pub id: String,
    pub source_system: String,
    pub mappings: Vec<Mapping>,
}

const NUMERIC_SOURCE: &[&str] =
    &["int", "integer", "long", "bigint", "smallint", "double", "float", "decimal", "numeric", "number", "currency", "percent", "real"];
const BOOL_SOURCE: &[&str] = &["boolean", "bool", "checkbox"];
const DATE_SOURCE: &[&str] = &["date", "datetime", "timestamp", "timestamptz"];

fn source_is(dt: &str, set: &[&str]) -> bool {
    let d = dt.to_ascii_lowercase();
    set.iter().any(|s| d == *s)
}

impl MigrationSpec {
    pub fn parse(src: &str) -> Result<Self, String> {
        crate::parse_document(src, MAX_SPEC_BYTES)
    }

    pub fn mapping(&self, name: &str) -> Option<&Mapping> {
        self.mappings.iter().find(|m| m.name == name)
    }

    /// Validate against the source inventory and the published ontology; on success return the
    /// mapping names in dependency order (a mapping after every mapping it looks up).
    pub fn validate(&self, inv: &Inventory, onto: &OntologyDefinition) -> Result<Vec<String>, Vec<Issue>> {
        let mut v = Vec::new();
        if self.schema != SCHEMA {
            issue(&mut v, "/schema", format!("must be {SCHEMA}"));
        }
        if !ident(&self.id, 3, 64) {
            issue(&mut v, "/id", "must match ^[a-z][a-z0-9_]{2,63}$");
        }
        if !ident(&self.source_system, 2, 41) {
            issue(&mut v, "/source_system", "must match ^[a-z][a-z0-9_]{1,40}$");
        }
        if self.mappings.is_empty() || self.mappings.len() > MAX_MAPPINGS {
            issue(&mut v, "/mappings", format!("1-{MAX_MAPPINGS} mappings"));
        }
        let mut names = BTreeSet::new();
        for (i, m) in self.mappings.iter().enumerate() {
            let p = format!("/mappings/{i}");
            if !ident(&m.name, 2, 64) || !names.insert(m.name.clone()) {
                issue(&mut v, format!("{p}/name"), "unique, ^[a-z][a-z0-9_]{1,63}$");
            }
            if !field_name(&m.source_object) {
                issue(&mut v, format!("{p}/source_object"), "invalid object name");
            }
            if m.fields.is_empty() || m.fields.len() > MAX_FIELDS {
                issue(&mut v, format!("{p}/fields"), format!("1-{MAX_FIELDS} fields"));
            }
            let obj = inv.object(&m.source_object);
            if obj.is_none() {
                issue(&mut v, format!("{p}/source_object"), "not an object of the latest discovery snapshot of the source");
            }
            let Some(t) = onto.object_type(&m.target_object_type) else {
                issue(&mut v, format!("{p}/target_object_type"), "not an object type of the published ontology");
                continue;
            };
            let props = onto.effective_properties(t);
            let prop = |n: &str| props.iter().find(|x| x.api_name == n);
            let src_type = |n: &str| obj.and_then(|o| o.field(n)).map(|f| f.data_type.clone());
            if obj.is_some() && src_type(&m.key.source).is_none() {
                issue(&mut v, format!("{p}/key/source"), format!("{} is not a field of {}", m.key.source, m.source_object));
            }
            if prop(&m.key.target).is_none() {
                issue(&mut v, format!("{p}/key/target"), format!("{} is not a property of {}", m.key.target, m.target_object_type));
            }
            let mut targets = BTreeSet::new();
            for (j, f) in m.fields.iter().enumerate() {
                let fp = format!("{p}/fields/{j}");
                if !targets.insert(f.target.clone()) {
                    issue(&mut v, format!("{fp}/target"), "mapped twice");
                }
                let Some(pd) = prop(&f.target) else {
                    issue(&mut v, format!("{fp}/target"), format!("{} is not a property of {}", f.target, m.target_object_type));
                    continue;
                };
                let st = match (&f.transform, &f.source) {
                    (Transform::Constant(_), None) => None,
                    (Transform::Constant(_), Some(_)) => {
                        issue(&mut v, format!("{fp}/source"), "a constant takes no source field");
                        None
                    }
                    (_, None) => {
                        issue(&mut v, format!("{fp}/source"), "required unless the transform is a constant");
                        None
                    }
                    (_, Some(s)) => {
                        let t = src_type(s);
                        if obj.is_some() && t.is_none() {
                            issue(&mut v, format!("{fp}/source"), format!("{s} is not a field of {}", m.source_object));
                        }
                        t
                    }
                };
                let st = st.unwrap_or_default();
                let ok = match (&pd.data_type, &f.transform) {
                    (_, Transform::Constant(_)) => true,
                    (DataType::ObjectRef { object_type }, Transform::Lookup(target)) => {
                        let tm = self.mapping(target);
                        if tm.is_none_or(|tm| &tm.target_object_type != object_type) {
                            issue(&mut v, format!("{fp}/transform"), format!("lookup must name a mapping producing {object_type}"));
                        }
                        true
                    }
                    (DataType::ObjectRef { .. }, _) | (_, Transform::Lookup(_)) => false,
                    (DataType::Integer | DataType::Decimal | DataType::Money, t) => {
                        matches!(t, Transform::ToInteger | Transform::ToDecimal)
                            || (matches!(t, Transform::Copy) && source_is(&st, NUMERIC_SOURCE))
                    }
                    (DataType::Boolean, t) => {
                        matches!(t, Transform::ToBoolean) || (matches!(t, Transform::Copy) && source_is(&st, BOOL_SOURCE))
                    }
                    (DataType::Date | DataType::Timestamp, t) => {
                        matches!(t, Transform::ToDate) || (matches!(t, Transform::Copy) && source_is(&st, DATE_SOURCE))
                    }
                    (DataType::Struct { .. }, _) => false,
                    (DataType::String | DataType::Enum { .. }, t) => {
                        matches!(t, Transform::Copy | Transform::Trim | Transform::Lower | Transform::Upper)
                    }
                };
                if !ok {
                    issue(
                        &mut v,
                        format!("{fp}/transform"),
                        format!("cannot produce {} ({:?}) from this source / transform", f.target, pd.data_type),
                    );
                }
            }
            for pd in props.iter().filter(|x| x.required) {
                if !targets.contains(&pd.api_name) && pd.api_name != m.key.target {
                    issue(&mut v, format!("{p}/fields"), format!("required property {} is not mapped", pd.api_name));
                }
            }
        }
        let order = match order(self) {
            Ok(o) => o,
            Err(cycle) => {
                issue(&mut v, "/mappings", format!("lookup dependencies form a cycle through {cycle}"));
                vec![]
            }
        };
        if v.is_empty() { Ok(order) } else { Err(v) }
    }
}

/// Kahn's algorithm over lookup edges, ties broken by name (deterministic). `Err(name)` names a
/// mapping on a cycle.
fn order(spec: &MigrationSpec) -> Result<Vec<String>, String> {
    let mut deps: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for m in &spec.mappings {
        let d: BTreeSet<String> = m
            .fields
            .iter()
            .filter_map(|f| if let Transform::Lookup(t) = &f.transform { Some(t.clone()) } else { None })
            .filter(|t| *t != m.name && spec.mapping(t).is_some())
            .collect();
        if m.fields.iter().any(|f| matches!(&f.transform, Transform::Lookup(t) if *t == m.name)) {
            return Err(m.name.clone());
        }
        deps.insert(m.name.clone(), d);
    }
    let mut out = Vec::new();
    let mut done = BTreeSet::new();
    while out.len() < deps.len() {
        let next = deps.iter().find(|(n, d)| !done.contains(*n) && d.iter().all(|x| done.contains(x))).map(|(n, _)| n.clone());
        match next {
            Some(n) => {
                done.insert(n.clone());
                out.push(n);
            }
            None => return Err(deps.keys().find(|n| !done.contains(*n)).cloned().unwrap_or_default()),
        }
    }
    Ok(out)
}

/// An existing ontology record a reader may see (hidden records are simply absent).
#[derive(Debug, Clone, PartialEq)]
pub struct Existing {
    pub entity_id: String,
    pub properties: BTreeMap<String, Value>,
    /// The record's own labels (a plan that shows its values carries them).
    pub classification: Classification,
    pub markings: BTreeSet<String>,
    /// Further VISIBLE records that share this key (0 = unique). A row matching an ambiguous key
    /// is an explicit error, never a silent pick.
    pub also_matching: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RowAction {
    Create,
    Update,
    Unchanged,
    Error,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Change {
    pub from: Value,
    pub to: Value,
}

/// One source row's planned effect.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RowDiff {
    pub mapping: String,
    pub row: usize,
    pub key: Option<String>,
    pub action: RowAction,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entity_id: Option<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub changes: BTreeMap<String, Change>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct FieldQuality {
    pub null_or_missing: u64,
    pub conversion_failures: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct MappingQuality {
    pub rows: u64,
    pub create: u64,
    pub update: u64,
    pub unchanged: u64,
    pub error: u64,
    pub duplicate_keys: u64,
    /// Rows whose key matches more than one existing (visible) target record.
    pub duplicate_target_keys: u64,
    pub missing_keys: u64,
    pub unresolved_lookups: u64,
    pub fields: BTreeMap<String, FieldQuality>,
}

/// The dry-run report.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DryRunReport {
    pub order: Vec<String>,
    pub diff: Vec<RowDiff>,
    pub quality: BTreeMap<String, MappingQuality>,
    pub execution: &'static str,
}

/// The one key normalisation for source rows AND stored target records: a trimmed non-empty
/// string, or a number's canonical text. Anything else has no key.
pub fn normalize_key(v: &Value) -> Option<String> {
    match v {
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn key_str(v: Option<&Value>) -> Option<String> {
    normalize_key(v?)
}

fn convert(t: &Transform, v: Option<&Value>, dt: Option<&DataType>) -> Result<Value, String> {
    let v = match (t, v) {
        (Transform::Constant(c), _) => return Ok(c.clone()),
        (_, None) | (_, Some(Value::Null)) => return Ok(Value::Null),
        (_, Some(v)) => v,
    };
    let s = || v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string());
    let out = match t {
        Transform::Copy | Transform::Lookup(_) | Transform::Constant(_) => v.clone(),
        Transform::Trim => Value::String(s().trim().to_string()),
        Transform::Lower => Value::String(s().to_lowercase()),
        Transform::Upper => Value::String(s().to_uppercase()),
        Transform::ToInteger => {
            let i = match v {
                Value::Number(n) => n.as_i64(),
                _ => s().trim().parse::<i64>().ok(),
            };
            Value::from(i.ok_or("not an integer")?)
        }
        Transform::ToDecimal => {
            let f = match v {
                Value::Number(n) => n.as_f64(),
                _ => s().trim().parse::<f64>().ok().filter(|f| f.is_finite()),
            };
            serde_json::Number::from_f64(f.ok_or("not a decimal")?).map(Value::Number).ok_or("not a decimal")?
        }
        Transform::ToBoolean => match v {
            Value::Bool(b) => Value::Bool(*b),
            _ => match s().trim().to_ascii_lowercase().as_str() {
                "true" | "yes" | "1" | "y" => Value::Bool(true),
                "false" | "no" | "0" | "n" => Value::Bool(false),
                _ => return Err("not a boolean".into()),
            },
        },
        Transform::ToDate => {
            let raw = s();
            let d = raw.get(..10).unwrap_or("");
            let b = d.as_bytes();
            let shape =
                b.len() == 10 && b[4] == b'-' && b[7] == b'-' && b.iter().enumerate().all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit());
            let month = d.get(5..7).and_then(|m| m.parse::<u8>().ok()).unwrap_or(0);
            let day = d.get(8..10).and_then(|m| m.parse::<u8>().ok()).unwrap_or(0);
            if !shape || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
                return Err("not a date (YYYY-MM-DD)".into());
            }
            Value::String(d.to_string())
        }
    };
    if let (Some(DataType::Enum { values }), Some(s)) = (dt, out.as_str())
        && !values.iter().any(|x| x == s)
    {
        return Err(format!("{s} is not an allowed value"));
    }
    Ok(out)
}

/// Dry-run `spec` (already validated; `order` from [`MigrationSpec::validate`]) over `rows` (by
/// mapping name) against `existing` records (by mapping name, then key value).
pub fn dry_run(
    spec: &MigrationSpec,
    order: &[String],
    onto: &OntologyDefinition,
    rows: &BTreeMap<String, Vec<Map<String, Value>>>,
    existing: &BTreeMap<String, BTreeMap<String, Existing>>,
) -> DryRunReport {
    let mut diff = Vec::new();
    let mut quality: BTreeMap<String, MappingQuality> = BTreeMap::new();
    // mapping -> key -> planned id (existing entity id or `planned:<mapping>:<key>`)
    let mut produced: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let empty_rows = Vec::new();
    let empty_existing = BTreeMap::new();
    for name in order {
        let Some(m) = spec.mapping(name) else { continue };
        let props = onto.object_type(&m.target_object_type).map(|t| onto.effective_properties(t)).unwrap_or_default();
        let dt = |n: &str| props.iter().find(|p| p.api_name == n).map(|p| p.data_type.clone());
        let q = quality.entry(name.clone()).or_default();
        let ex = existing.get(name).unwrap_or(&empty_existing);
        let mut seen = BTreeSet::new();
        let mut out_ids = BTreeMap::new();
        for (i, row) in rows.get(name).unwrap_or(&empty_rows).iter().enumerate() {
            q.rows += 1;
            let mut errors = Vec::new();
            let key = key_str(row.get(&m.key.source));
            match &key {
                None => {
                    q.missing_keys += 1;
                    errors.push(format!("key {} is missing", m.key.source));
                }
                Some(k) if !seen.insert(k.clone()) => {
                    q.duplicate_keys += 1;
                    errors.push(format!("duplicate key {k}"));
                }
                Some(_) => {}
            }
            let mut target: BTreeMap<String, Value> = BTreeMap::new();
            if let Some(k) = &key {
                target.insert(m.key.target.clone(), Value::String(k.clone()));
            }
            for f in &m.fields {
                let fq = q.fields.entry(f.target.clone()).or_default();
                let src = f.source.as_ref().and_then(|s| row.get(s));
                if !matches!(f.transform, Transform::Constant(_)) && src.is_none_or(Value::is_null) {
                    fq.null_or_missing += 1;
                }
                let val = if let Transform::Lookup(other) = &f.transform {
                    match key_str(src) {
                        None => Ok(Value::Null),
                        Some(k) => match produced.get(other).and_then(|p| p.get(&k)) {
                            Some(id) => Ok(Value::String(id.clone())),
                            None => {
                                q.unresolved_lookups += 1;
                                Err(format!("{}: no {other} record for key {k}", f.target))
                            }
                        },
                    }
                } else {
                    convert(&f.transform, src, dt(&f.target).as_ref()).map_err(|e| {
                        fq.conversion_failures += 1;
                        format!("{}: {e}", f.target)
                    })
                };
                match val {
                    Ok(v) => {
                        target.insert(f.target.clone(), v);
                    }
                    Err(e) => errors.push(e),
                }
            }
            for p in props.iter().filter(|p| p.required) {
                if target.get(&p.api_name).is_none_or(Value::is_null) && !errors.iter().any(|e| e.starts_with(&format!("{}:", p.api_name)))
                {
                    errors.push(format!("{}: required value is missing", p.api_name));
                }
            }
            let current = key.as_ref().and_then(|k| ex.get(k));
            if let (Some(c), Some(k)) = (current, &key)
                && c.also_matching > 0
            {
                q.duplicate_target_keys += 1;
                errors.push(format!("key {k} matches {} existing {} records", c.also_matching + 1, m.target_object_type));
            }
            let (action, changes, entity_id) = if !errors.is_empty() {
                (RowAction::Error, BTreeMap::new(), current.filter(|c| c.also_matching == 0).map(|c| c.entity_id.clone()))
            } else if let Some(c) = current {
                let changes: BTreeMap<String, Change> = target
                    .iter()
                    .filter(|(k, v)| c.properties.get(*k) != Some(*v) && !(v.is_null() && !c.properties.contains_key(*k)))
                    .map(|(k, v)| (k.clone(), Change { from: c.properties.get(k).cloned().unwrap_or(Value::Null), to: v.clone() }))
                    .collect();
                let a = if changes.is_empty() { RowAction::Unchanged } else { RowAction::Update };
                (a, changes, Some(c.entity_id.clone()))
            } else {
                let changes = target
                    .iter()
                    .filter(|(_, v)| !v.is_null())
                    .map(|(k, v)| (k.clone(), Change { from: Value::Null, to: v.clone() }))
                    .collect();
                (RowAction::Create, changes, None)
            };
            match action {
                RowAction::Create => q.create += 1,
                RowAction::Update => q.update += 1,
                RowAction::Unchanged => q.unchanged += 1,
                RowAction::Error => q.error += 1,
            }
            if action != RowAction::Error
                && let Some(k) = &key
            {
                out_ids.insert(k.clone(), entity_id.clone().unwrap_or_else(|| format!("planned:{name}:{k}")));
            }
            diff.push(RowDiff { mapping: name.clone(), row: i, key, action, entity_id, changes, errors });
        }
        produced.insert(name.clone(), out_ids);
    }
    DryRunReport { order: order.to_vec(), diff, quality, execution: EXECUTION }
}
