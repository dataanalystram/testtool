//! Connector records -> ontology objects: the mapping spec, transforms, validation against the
//! discovered source schema and the published ontology, and schema-drift impact.
//!
//! A spec names one source object of one connection, the ontology object type it feeds, the
//! source fields forming the record key, and one entry per ontology property (source field,
//! target property, transform). It is stored versioned; only an APPROVED version materialises
//! (see [`crate::workflow`]).

use std::collections::BTreeSet;

use axiom_connector_sdk::schema::ObjectSchema;
use axiom_ontology::model::{DataType, OntologyDefinition};
use chrono::{DateTime, NaiveDate, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value};

use crate::contract_shim::SchemaDriftEvent;
use crate::ident::{connection_ok, connector_id_ok, ontology_name_ok, source_name_ok};

/// Most field mappings in one spec.
pub const MAX_FIELDS: usize = 500;
/// Most key fields.
pub const MAX_KEY_FIELDS: usize = 8;

/// How a source value becomes a property value. `null` stays `null` for every transform.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Transform {
    /// The vendor value unchanged.
    #[default]
    Copy,
    Trim,
    Lower,
    Upper,
    /// Integer from a JSON integer, an integral float or a numeric string (HubSpot sends numbers as strings).
    Integer,
    /// Decimal from a JSON number or numeric string.
    Decimal,
    /// Boolean from a JSON boolean or `"true"` / `"false"`.
    Boolean,
    /// RFC 3339 timestamp (also accepts Salesforce `2026-11-01T10:00:00.000+0000`), normalised to UTC.
    Timestamp,
    /// `YYYY-MM-DD` (from a date or the date part of a timestamp).
    Date,
    /// Epoch milliseconds (Gainsight `ModifiedDate`) -> RFC 3339 UTC.
    EpochMillisTimestamp,
    /// Epoch milliseconds -> `YYYY-MM-DD` (UTC).
    EpochMillisDate,
}

impl Transform {
    pub fn as_str(self) -> &'static str {
        match self {
            Transform::Copy => "copy",
            Transform::Trim => "trim",
            Transform::Lower => "lower",
            Transform::Upper => "upper",
            Transform::Integer => "integer",
            Transform::Decimal => "decimal",
            Transform::Boolean => "boolean",
            Transform::Timestamp => "timestamp",
            Transform::Date => "date",
            Transform::EpochMillisTimestamp => "epoch_millis_timestamp",
            Transform::EpochMillisDate => "epoch_millis_date",
        }
    }

    /// Whether this transform's output can be written to a property of type `t`.
    pub fn fits(self, t: &DataType) -> bool {
        match self {
            Transform::Copy => !matches!(t, DataType::ObjectRef { .. }),
            Transform::Trim | Transform::Lower | Transform::Upper => matches!(t, DataType::String | DataType::Enum { .. }),
            Transform::Integer => matches!(t, DataType::Integer | DataType::Money | DataType::Decimal),
            Transform::Decimal => matches!(t, DataType::Decimal),
            Transform::Boolean => matches!(t, DataType::Boolean),
            Transform::Timestamp | Transform::EpochMillisTimestamp => matches!(t, DataType::Timestamp),
            Transform::Date | Transform::EpochMillisDate => matches!(t, DataType::Date),
        }
    }
}

fn parse_ts(s: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s).or_else(|_| DateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S%.f%z")).ok().map(|d| d.with_timezone(&Utc))
}

fn ts_str(d: DateTime<Utc>) -> String {
    d.to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn millis(v: &Value) -> Option<i64> {
    v.as_i64().or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
}

/// Apply a transform. `Err` carries a short reason (the value itself is never echoed).
pub fn apply(t: Transform, v: &Value) -> Result<Value, String> {
    if v.is_null() {
        return Ok(Value::Null);
    }
    let text = || v.as_str().ok_or_else(|| format!("{} expects a string", t.as_str()));
    match t {
        Transform::Copy => Ok(v.clone()),
        Transform::Trim => Ok(Value::String(text()?.trim().to_string())),
        Transform::Lower => Ok(Value::String(text()?.to_lowercase())),
        Transform::Upper => Ok(Value::String(text()?.to_uppercase())),
        Transform::Integer => {
            let n = match v {
                Value::Number(n) => n.as_i64().or_else(|| n.as_f64().filter(|f| f.fract() == 0.0 && f.abs() < 9.0e15).map(|f| f as i64)),
                Value::String(s) => s.trim().parse::<i64>().ok(),
                _ => None,
            };
            n.map(|n| Value::Number(n.into())).ok_or_else(|| "not an integer".to_string())
        }
        Transform::Decimal => {
            // The source text must be an exact decimal (at most 6 fractional digits) and survive
            // the ontology's JSON number representation unchanged; anything that would be
            // silently rounded (too many digits) is refused rather than stored inexactly.
            let s = match v {
                Value::Number(n) => n.to_string(),
                Value::String(s) => s.trim().to_string(),
                _ => return Err("not a finite decimal".into()),
            };
            let exact: crate::contract_shim::Decimal = s.parse().map_err(|_| "not a finite decimal".to_string())?;
            let f = s.parse::<f64>().ok().filter(|f| f.is_finite()).ok_or_else(|| "not a finite decimal".to_string())?;
            let back: Option<crate::contract_shim::Decimal> = format!("{f}").parse().ok();
            if back != Some(exact) {
                return Err("decimal would lose precision".into());
            }
            Number::from_f64(f).map(Value::Number).ok_or_else(|| "not a finite decimal".to_string())
        }
        Transform::Boolean => match v {
            Value::Bool(b) => Ok(Value::Bool(*b)),
            Value::String(s) if s.eq_ignore_ascii_case("true") => Ok(Value::Bool(true)),
            Value::String(s) if s.eq_ignore_ascii_case("false") => Ok(Value::Bool(false)),
            _ => Err("not a boolean".into()),
        },
        Transform::Timestamp => parse_ts(text()?).map(|d| Value::String(ts_str(d))).ok_or_else(|| "not a timestamp".to_string()),
        Transform::Date => {
            let s = text()?;
            NaiveDate::parse_from_str(s, "%Y-%m-%d")
                .ok()
                .or_else(|| parse_ts(s).map(|d| d.date_naive()))
                .map(|d| Value::String(d.format("%Y-%m-%d").to_string()))
                .ok_or_else(|| "not a date".to_string())
        }
        Transform::EpochMillisTimestamp => millis(v)
            .and_then(DateTime::from_timestamp_millis)
            .map(|d| Value::String(ts_str(d)))
            .ok_or_else(|| "not epoch milliseconds".to_string()),
        Transform::EpochMillisDate => millis(v)
            .and_then(DateTime::from_timestamp_millis)
            .map(|d| Value::String(d.date_naive().format("%Y-%m-%d").to_string()))
            .ok_or_else(|| "not epoch milliseconds".to_string()),
    }
}

/// One source field -> one ontology property.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldMapping {
    pub source: String,
    pub target: String,
    #[serde(default)]
    pub transform: Transform,
}

/// `ConnectorRecord -> OntologyMapping`: one source object of one connection to one object type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MappingSpec {
    pub connector: String,
    pub connection: String,
    pub source_object: String,
    pub target_type: String,
    /// Source fields whose values form the record key (usually the vendor primary key).
    pub key: Vec<String>,
    pub fields: Vec<FieldMapping>,
}

/// A problem with a spec (JSON-pointer-like path + message).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecIssue {
    pub path: String,
    pub message: String,
}

fn issue(path: impl Into<String>, message: impl Into<String>) -> SpecIssue {
    SpecIssue { path: path.into(), message: message.into() }
}

impl MappingSpec {
    /// Every source field the spec reads (key + mapped fields).
    pub fn fields_used(&self) -> BTreeSet<String> {
        self.key.iter().cloned().chain(self.fields.iter().map(|f| f.source.clone())).collect()
    }

    /// Canonical SHA-256 of the spec.
    pub fn sha256(&self) -> String {
        crate::sha256_bytes(&serde_json::to_vec(self).unwrap_or_default())
    }

    /// Structural checks that need neither a schema nor an ontology (identifiers, sizes, duplicates).
    pub fn check_shape(&self) -> Vec<SpecIssue> {
        let mut out = Vec::new();
        if !connector_id_ok(&self.connector) {
            out.push(issue("/connector", "must match ^[a-z][a-z0-9_]{0,63}$"));
        }
        if !connection_ok(&self.connection) {
            out.push(issue("/connection", "must match ^[a-z0-9][a-z0-9_-]{0,63}$"));
        }
        if !source_name_ok(&self.source_object) {
            out.push(issue("/source_object", "not an accepted vendor object name"));
        }
        if !ontology_name_ok(&self.target_type) {
            out.push(issue("/target_type", "not an ontology type name"));
        }
        if self.key.is_empty() || self.key.len() > MAX_KEY_FIELDS {
            out.push(issue("/key", format!("1..={MAX_KEY_FIELDS} key fields required")));
        }
        for (i, k) in self.key.iter().enumerate() {
            if !source_name_ok(k) {
                out.push(issue(format!("/key/{i}"), "not an accepted vendor field name"));
            }
        }
        if self.fields.is_empty() || self.fields.len() > MAX_FIELDS {
            out.push(issue("/fields", format!("1..={MAX_FIELDS} field mappings required")));
        }
        let mut targets = BTreeSet::new();
        for (i, m) in self.fields.iter().enumerate() {
            if !source_name_ok(&m.source) {
                out.push(issue(format!("/fields/{i}/source"), "not an accepted vendor field name"));
            }
            if !ontology_name_ok(&m.target) {
                out.push(issue(format!("/fields/{i}/target"), "not an ontology property name"));
            } else if !targets.insert(m.target.clone()) {
                out.push(issue(format!("/fields/{i}/target"), "property mapped twice"));
            }
        }
        out
    }

    /// Full validation against the source object's discovered schema and the published ontology.
    pub fn validate(&self, source: Option<&ObjectSchema>, def: Option<&OntologyDefinition>) -> Vec<SpecIssue> {
        let mut out = self.check_shape();
        if !out.is_empty() {
            return out;
        }
        match source {
            None => out.push(issue("/source_object", "object not found in the connection's latest schema snapshot")),
            Some(s) => {
                if s.name != self.source_object {
                    out.push(issue("/source_object", "snapshot object does not match"));
                }
                for (i, k) in self.key.iter().enumerate() {
                    if s.field(k).is_none() {
                        out.push(issue(format!("/key/{i}"), "field not in the source schema"));
                    }
                }
                for (i, m) in self.fields.iter().enumerate() {
                    if s.field(&m.source).is_none() {
                        out.push(issue(format!("/fields/{i}/source"), "field not in the source schema"));
                    }
                }
            }
        }
        let Some(def) = def else {
            out.push(issue("/target_type", "no published ontology"));
            return out;
        };
        let Some(t) = def.object_type(&self.target_type) else {
            out.push(issue("/target_type", "object type not in the published ontology"));
            return out;
        };
        let props = def.effective_properties(t);
        for (i, m) in self.fields.iter().enumerate() {
            match props.iter().find(|p| p.api_name == m.target) {
                None => out.push(issue(format!("/fields/{i}/target"), "property not on the target type")),
                Some(p) if matches!(p.data_type, DataType::ObjectRef { .. }) => out.push(issue(
                    format!("/fields/{i}/target"),
                    "object references are resolved by approved relationships and identity links, not copied",
                )),
                Some(p) if p.multi_valued => {
                    out.push(issue(format!("/fields/{i}/target"), "multi-valued properties are not mapped directly"))
                }
                Some(p) if !m.transform.fits(&p.data_type) => {
                    out.push(issue(format!("/fields/{i}/transform"), format!("{} cannot produce {:?}", m.transform.as_str(), p.data_type)))
                }
                Some(_) => {}
            }
        }
        for p in props.iter().filter(|p| p.required) {
            if !self.fields.iter().any(|m| m.target == p.api_name) {
                out.push(issue("/fields", format!("required property {} is not mapped", p.api_name)));
            }
        }
        out
    }

    /// Why `events` break this spec (None = unaffected). Additive drift never blocks; a removed
    /// object, a removed or retyped field the spec reads, or a changed primary key does.
    pub fn broken_by(&self, events: &[SchemaDriftEvent]) -> Option<String> {
        let used = self.fields_used();
        let mut reasons = Vec::new();
        for e in
            events.iter().filter(|e| e.connector == self.connector && e.connection == self.connection && e.object == self.source_object)
        {
            if e.change == crate::contract_shim::DriftChange::ObjectRemoved {
                reasons.push("source object removed".to_string());
            }
            for f in e.removed.iter().filter(|f| used.contains(*f)) {
                reasons.push(format!("field {f} removed"));
            }
            for c in e.type_changed.iter().filter(|c| used.contains(&c.field)) {
                reasons.push(format!("field {} type changed {} -> {}", c.field, c.from, c.to));
            }
            if e.primary_key_changed {
                reasons.push("primary key changed".into());
            }
        }
        if reasons.is_empty() { None } else { Some(reasons.join("; ")) }
    }
}

/// A field value from a record payload: top level first, then HubSpot's documented `properties`
/// envelope (`{"id", "properties": {...}, "archived"}`).
pub fn field_value<'a>(fields: &'a Value, name: &str) -> Option<&'a Value> {
    fields.get(name).or_else(|| fields.get("properties").and_then(|p| p.get(name)))
}

/// Canonical text of one key value (strings verbatim, numbers and booleans as JSON text).
pub fn key_part(v: &Value) -> Option<String> {
    match v {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// The record key: parts joined as a JSON array text (unambiguous for any part content).
pub fn record_key(spec: &MappingSpec, fields: &Value) -> Option<String> {
    let parts: Option<Vec<String>> = spec.key.iter().map(|k| field_value(fields, k).and_then(key_part)).collect();
    parts.map(|p| serde_json::to_string(&p).unwrap_or_default())
}

/// Apply every field mapping to a payload: properties (nulls omitted) plus per-field failures.
pub fn apply_all(spec: &MappingSpec, fields: &Value) -> (Map<String, Value>, Vec<(String, String)>) {
    let mut props = Map::new();
    let mut failures = Vec::new();
    for m in &spec.fields {
        let raw = field_value(fields, &m.source).unwrap_or(&Value::Null);
        match apply(m.transform, raw) {
            Ok(Value::Null) => {}
            Ok(v) => {
                props.insert(m.target.clone(), v);
            }
            Err(reason) => failures.push((m.source.clone(), reason)),
        }
    }
    (props, failures)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::contract_shim::{DriftChange, TypeChange};
    use crate::fixtures;
    use axiom_ontology::model::{ObjectType, PropertyDef};
    use serde_json::json;

    pub(crate) fn ontology() -> OntologyDefinition {
        let p = |n: &str, t: DataType, req: bool| PropertyDef {
            api_name: n.into(),
            display_name: n.into(),
            data_type: t,
            required: req,
            ..PropertyDef::default()
        };
        let t = ObjectType {
            api_name: "customer_account".into(),
            display_name: "Customer account".into(),
            properties: vec![
                p("name", DataType::String, true),
                p("industry", DataType::String, false),
                p("annual_revenue", DataType::Decimal, false),
                p("tier", DataType::String, false),
                p("last_modified", DataType::Timestamp, false),
                p("parent", DataType::ObjectRef { object_type: "customer_account".into() }, false),
            ],
            shared_properties: vec![],
            implements: vec![],
            classification: "internal".into(),
            markings: vec![],
            title_property: Some("name".into()),
            source_mappings: vec![],
        };
        OntologyDefinition { object_types: vec![t], ..OntologyDefinition::default() }
    }

    pub(crate) fn sf_spec() -> MappingSpec {
        serde_json::from_value(json!({
            "connector": "salesforce", "connection": "prod", "source_object": "Account", "target_type": "customer_account",
            "key": ["Id"],
            "fields": [
                {"source": "Name", "target": "name", "transform": "trim"},
                {"source": "Industry", "target": "industry"},
                {"source": "AnnualRevenue", "target": "annual_revenue", "transform": "decimal"},
                {"source": "Synthetic_Tier__c", "target": "tier", "transform": "lower"},
                {"source": "SystemModstamp", "target": "last_modified", "transform": "timestamp"}
            ]
        }))
        .unwrap()
    }

    #[test]
    fn valid_spec_passes_against_schema_and_ontology() {
        let s = fixtures::salesforce_account();
        assert_eq!(sf_spec().validate(Some(&s), Some(&ontology())), vec![]);
    }

    #[test]
    fn invalid_specs_are_explained() {
        let s = fixtures::salesforce_account();
        let mut bad = sf_spec();
        bad.fields.push(FieldMapping { source: "Nope".into(), target: "parent".into(), transform: Transform::Copy });
        bad.fields[0].transform = Transform::Boolean;
        bad.fields.retain(|f| f.target != "name" || f.transform == Transform::Boolean);
        let issues = bad.validate(Some(&s), Some(&ontology()));
        let paths: Vec<&str> = issues.iter().map(|i| i.path.as_str()).collect();
        assert!(paths.contains(&"/fields/5/source"), "{issues:?}");
        assert!(paths.contains(&"/fields/5/target"), "object refs are not copied: {issues:?}");
        assert!(paths.contains(&"/fields/0/transform"), "{issues:?}");

        let mut dup = sf_spec();
        dup.fields.push(FieldMapping { source: "Name".into(), target: "name".into(), transform: Transform::Copy });
        assert!(dup.check_shape().iter().any(|i| i.message.contains("twice")));

        let mut missing_required = sf_spec();
        missing_required.fields.retain(|f| f.target != "name");
        assert!(missing_required.validate(Some(&s), Some(&ontology())).iter().any(|i| i.message.contains("required property name")));

        assert!(!sf_spec().validate(None, Some(&ontology())).is_empty(), "unknown source object");
        assert!(!sf_spec().validate(Some(&s), None).is_empty(), "no ontology");
    }

    #[test]
    fn injection_in_identifiers_is_rejected_by_shape() {
        let mut s = sf_spec();
        s.source_object = "Account; DELETE FROM x".into();
        s.key = vec!["Id' OR '1'='1".into()];
        s.fields[0].target = "Name\"--".into();
        s.connector = "sales force".into();
        let paths: Vec<String> = s.check_shape().into_iter().map(|i| i.path).collect();
        for p in ["/connector", "/source_object", "/key/0", "/fields/0/target"] {
            assert!(paths.iter().any(|x| x == p), "{p} in {paths:?}");
        }
        assert!(serde_json::from_value::<MappingSpec>(json!({"connector": "x", "connection": "y", "source_object": "A", "target_type": "t", "key": ["Id"], "fields": [], "sql": "drop"})).is_err(), "unknown keys refused");
    }

    #[test]
    fn transforms_cover_documented_vendor_formats() {
        assert_eq!(apply(Transform::Timestamp, &json!("2026-11-01T10:00:00.000+0000")).unwrap(), json!("2026-11-01T10:00:00.000Z"));
        assert_eq!(apply(Transform::Timestamp, &json!("2026-11-01T11:00:00+01:00")).unwrap(), json!("2026-11-01T10:00:00.000Z"));
        assert_eq!(apply(Transform::EpochMillisTimestamp, &json!(1762000000000_i64)).unwrap(), json!("2025-11-01T12:26:40.000Z"));
        assert_eq!(apply(Transform::EpochMillisDate, &json!(1762000000000_i64)).unwrap(), json!("2025-11-01"));
        assert_eq!(apply(Transform::Integer, &json!("1001")).unwrap(), json!(1001));
        assert_eq!(apply(Transform::Integer, &json!(12.0)).unwrap(), json!(12));
        assert!(apply(Transform::Integer, &json!(12.5)).is_err());
        assert_eq!(apply(Transform::Decimal, &json!("250000.50")).unwrap(), json!(250000.5));
        assert!(apply(Transform::Decimal, &json!("NaN")).is_err());
        assert_eq!(apply(Transform::Decimal, &json!(1000)).unwrap(), json!(1000.0));
        assert!(apply(Transform::Decimal, &json!("12345678901234567.5")).is_err(), "would lose precision");
        assert!(apply(Transform::Decimal, &json!("0.1234567")).is_err(), "more than 6 places");
        assert_eq!(apply(Transform::Boolean, &json!("TRUE")).unwrap(), json!(true));
        assert_eq!(apply(Transform::Date, &json!("2026-12-13T08:00:00Z")).unwrap(), json!("2026-12-13"));
        assert_eq!(apply(Transform::Lower, &json!(" Gold ")).unwrap(), json!(" gold "));
        assert_eq!(apply(Transform::Trim, &json!(null)).unwrap(), json!(null));
        assert!(apply(Transform::Trim, &json!(5)).is_err());
    }

    #[test]
    fn hubspot_properties_envelope_and_keys() {
        let spec = MappingSpec {
            connector: "hubspot".into(),
            connection: "prod".into(),
            source_object: "companies".into(),
            target_type: "customer_account".into(),
            key: vec!["hs_object_id".into()],
            fields: vec![FieldMapping { source: "name".into(), target: "name".into(), transform: Transform::Copy }],
        };
        let payload = json!({"id": "1001", "properties": {"name": "Example Alpha Ltd", "hs_object_id": "1001"}, "archived": false});
        assert_eq!(record_key(&spec, &payload).as_deref(), Some("[\"1001\"]"));
        assert_eq!(apply_all(&spec, &payload).0.get("name"), Some(&json!("Example Alpha Ltd")));
        assert_eq!(record_key(&spec, &json!({"properties": {}})), None, "a missing key is not a key");
    }

    #[test]
    fn drift_blocks_only_mappings_it_breaks() {
        let spec = sf_spec();
        let ev = |removed: Vec<&str>, added: Vec<&str>, tc: Vec<TypeChange>| SchemaDriftEvent {
            connector: "salesforce".into(),
            connection: "prod".into(),
            object: "Account".into(),
            change: DriftChange::ObjectChanged,
            added: added.into_iter().map(String::from).collect(),
            removed: removed.into_iter().map(String::from).collect(),
            type_changed: tc,
            nullability_changed: vec![],
            primary_key_changed: false,
            breaking: true,
        };
        assert_eq!(spec.broken_by(&[ev(vec![], vec!["Health__c"], vec![])]), None, "additive drift never blocks");
        assert_eq!(spec.broken_by(&[ev(vec!["Website"], vec![], vec![])]), None, "an unused field does not block");
        assert!(spec.broken_by(&[ev(vec!["Industry"], vec![], vec![])]).unwrap().contains("Industry removed"));
        let tc = TypeChange { field: "AnnualRevenue".into(), from: "currency".into(), to: "string".into() };
        assert!(spec.broken_by(&[ev(vec![], vec![], vec![tc])]).unwrap().contains("type changed"));
        let mut other = ev(vec!["Industry"], vec![], vec![]);
        other.connection = "sandbox".into();
        assert_eq!(spec.broken_by(&[other]), None, "another connection's drift does not block");
    }
}
