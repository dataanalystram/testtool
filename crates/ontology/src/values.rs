//! Multi-valued properties: each value keeps its own provenance, and a [`Reducer`] picks the
//! current value deterministically.
//!
//! A multi-valued property is stored as a JSON array of [`SourcedValue`]s. Reducers select among
//! FACT values when there are any, otherwise among INFERRED values; PREDICTED values are never
//! selected (they stay visible as labelled predictions). Ties are broken by `recorded_at`, then
//! by `(source_system, source_ref)`, so the result never depends on storage order.

use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::model::{Assertion, PropertyDef, Reducer};

fn fact() -> Assertion {
    Assertion::Fact
}

/// One value of a multi-valued property, with its provenance.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SourcedValue {
    pub value: Value,
    pub source_system: String,
    pub source_ref: String,
    pub recorded_at: DateTime<Utc>,
    #[serde(default = "fact")]
    pub assertion: Assertion,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_by: Option<String>,
    /// Source authority for [`Reducer::HighestAuthority`] (higher wins).
    #[serde(default)]
    pub authority: i32,
    /// Value-level markings: a reader must hold all of them to see this value.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub markings: Vec<String>,
}

/// Parse the stored array of a multi-valued property.
pub fn parse(v: &Value) -> Result<Vec<SourcedValue>, String> {
    let arr = v.as_array().ok_or("a multi-valued property must be a list of sourced values")?;
    arr.iter().enumerate().map(|(i, x)| serde_json::from_value(x.clone()).map_err(|e| format!("value [{i}]: {e}"))).collect()
}

fn later(a: &SourcedValue, b: &SourcedValue) -> std::cmp::Ordering {
    a.recorded_at.cmp(&b.recorded_at).then_with(|| a.source_system.cmp(&b.source_system)).then_with(|| a.source_ref.cmp(&b.source_ref))
}

/// The current value under the property's reducer, or `None` when the reducer keeps all values
/// (or no fact / inferred value exists).
pub fn reduce<'a>(p: &PropertyDef, values: &'a [SourcedValue]) -> Option<&'a SourcedValue> {
    let reducer = p.reducer?;
    let tier = |a: Assertion| values.iter().filter(move |v| v.assertion == a);
    let pool: Vec<&SourcedValue> =
        if tier(Assertion::Fact).next().is_some() { tier(Assertion::Fact).collect() } else { tier(Assertion::Inferred).collect() };
    match reducer {
        Reducer::None => None,
        Reducer::MostRecent => pool.into_iter().max_by(|a, b| later(a, b)),
        Reducer::ApprovedFirst => {
            pool.into_iter().max_by(|a, b| a.approved_by.is_some().cmp(&b.approved_by.is_some()).then_with(|| later(a, b)))
        }
        Reducer::HighestAuthority => pool.into_iter().max_by(|a, b| a.authority.cmp(&b.authority).then_with(|| later(a, b))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::DataType;
    use serde_json::json;

    fn sv(v: i64, sys: &str, day: u32, a: Assertion, approved: bool, authority: i32) -> SourcedValue {
        SourcedValue {
            value: json!(v),
            source_system: sys.into(),
            source_ref: format!("{sys}-{v}"),
            recorded_at: format!("2026-12-{day:02}T00:00:00Z").parse().unwrap_or_default(),
            assertion: a,
            approved_by: approved.then(|| "reviewer".into()),
            authority,
            markings: vec![],
        }
    }

    fn prop(r: Reducer) -> PropertyDef {
        PropertyDef { api_name: "x".into(), data_type: DataType::Integer, multi_valued: true, reducer: Some(r), ..Default::default() }
    }

    #[test]
    fn reducers_are_deterministic_and_never_pick_predictions() {
        let vals = vec![
            sv(1, "crm_a", 10, Assertion::Fact, false, 1),
            sv(2, "cs_platform_b", 20, Assertion::Fact, true, 0),
            sv(3, "billing", 15, Assertion::Fact, false, 9),
            sv(4, "model", 30, Assertion::Predicted, true, 99),
        ];
        let pick = |r| reduce(&prop(r), &vals).map(|v| v.value.clone());
        assert_eq!(pick(Reducer::MostRecent), Some(json!(2)));
        assert_eq!(pick(Reducer::ApprovedFirst), Some(json!(2)));
        assert_eq!(pick(Reducer::HighestAuthority), Some(json!(3)));
        assert_eq!(pick(Reducer::None), None);
        let mut rev = vals.clone();
        rev.reverse();
        assert_eq!(reduce(&prop(Reducer::MostRecent), &rev).map(|v| v.value.clone()), Some(json!(2)));
        let only_predicted = vec![sv(4, "model", 30, Assertion::Predicted, true, 99)];
        assert!(reduce(&prop(Reducer::MostRecent), &only_predicted).is_none());
        let inferred = vec![sv(5, "rules", 1, Assertion::Inferred, false, 0), sv(4, "model", 30, Assertion::Predicted, true, 99)];
        assert_eq!(reduce(&prop(Reducer::MostRecent), &inferred).map(|v| v.value.clone()), Some(json!(5)));
    }

    #[test]
    fn parse_rejects_unknown_fields_and_non_lists() {
        assert!(parse(&json!(1)).is_err());
        assert!(
            parse(&json!([{"value": 1, "source_system": "a", "source_ref": "r", "recorded_at": "2026-12-01T00:00:00Z", "bogus": 1}]))
                .is_err()
        );
        let ok = parse(&json!([{"value": 1, "source_system": "a", "source_ref": "r", "recorded_at": "2026-12-01T00:00:00Z"}]))
            .unwrap_or_default();
        assert_eq!(ok.len(), 1);
        assert_eq!(ok[0].assertion, Assertion::Fact);
    }
}
