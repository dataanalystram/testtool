//! Data-quality monitoring per source object of an approved mapping: completeness (share of
//! records with a value per mapped field), uniqueness (share of distinct keys), validity (share of
//! present values that pass their transform) and freshness (age of the newest modification).
//! Each metric is compared with its threshold; a breach becomes a feed item in the API.

use std::collections::BTreeSet;

use axiom_connector_sdk::connector::Record;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::contract_shim::{Decimal, DqKind, DqMetric, ratio};
use crate::mapping::{MappingSpec, apply, field_value, record_key};

/// Thresholds (ratios are minimums, freshness is a maximum age in seconds). Exact decimals: on
/// the wire a string (`"0.95"`) or an integer; floating-point JSON numbers are refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DqThresholds {
    pub completeness_min: Decimal,
    pub uniqueness_min: Decimal,
    pub validity_min: Decimal,
    pub freshness_max_seconds: Decimal,
}

impl Default for DqThresholds {
    fn default() -> Self {
        Self {
            completeness_min: Decimal::from_raw(950_000),
            uniqueness_min: Decimal::ONE,
            validity_min: Decimal::from_raw(990_000),
            freshness_max_seconds: Decimal::from_int(86_400),
        }
    }
}

impl DqThresholds {
    pub fn validate(&self) -> Result<(), String> {
        if self.completeness_min.is_unit_interval()
            && self.uniqueness_min.is_unit_interval()
            && self.validity_min.is_unit_interval()
            && self.freshness_max_seconds > Decimal::ZERO
        {
            Ok(())
        } else {
            Err("ratios must be within 0..=1 and freshness_max_seconds positive".into())
        }
    }
}

/// Age in exact seconds (millisecond resolution), never negative.
fn age_seconds(ms: i64) -> Decimal {
    Decimal::from_raw(i128::from(ms.max(0)) * 1_000)
}

/// Measure the current (non-deleted) records of one source object.
pub fn measure(spec: &MappingSpec, records: &[Record], now: DateTime<Utc>, th: &DqThresholds) -> Vec<DqMetric> {
    let live: Vec<&Record> = records.iter().filter(|r| !r.deleted && r.object == spec.source_object).collect();
    let n = live.len();
    let obj = spec.source_object.clone();
    let mut out = Vec::new();
    let metric = |field: Option<String>, kind: DqKind, value: Option<Decimal>, threshold: Decimal, breached: bool, note: Option<String>| {
        DqMetric { object: obj.clone(), field, kind, value, threshold, breached, sample_size: n as u64, note }
    };
    if n == 0 {
        out.push(metric(None, DqKind::Completeness, None, th.completeness_min, false, Some("no records".into())));
        out.push(metric(None, DqKind::Freshness, None, th.freshness_max_seconds, true, Some("no records: freshness unknown".into())));
        return out;
    }
    for m in &spec.fields {
        let mut present = 0usize;
        let mut valid = 0usize;
        for r in &live {
            let v = field_value(&r.fields, &m.source).unwrap_or(&Value::Null);
            if !v.is_null() {
                present += 1;
                if apply(m.transform, v).is_ok() {
                    valid += 1;
                }
            }
        }
        let completeness = ratio(present as u64, n as u64);
        out.push(metric(
            Some(m.source.clone()),
            DqKind::Completeness,
            Some(completeness),
            th.completeness_min,
            completeness < th.completeness_min,
            None,
        ));
        let validity = if present == 0 { Decimal::ONE } else { ratio(valid as u64, present as u64) };
        out.push(metric(Some(m.source.clone()), DqKind::Validity, Some(validity), th.validity_min, validity < th.validity_min, None));
    }
    let keys: Vec<Option<String>> = live.iter().map(|r| record_key(spec, &r.fields)).collect();
    let distinct: BTreeSet<&String> = keys.iter().flatten().collect();
    let uniqueness = ratio(distinct.len() as u64, n as u64);
    let missing_keys = keys.iter().filter(|k| k.is_none()).count();
    out.push(metric(
        Some(spec.key.join(",")),
        DqKind::Uniqueness,
        Some(uniqueness),
        th.uniqueness_min,
        uniqueness < th.uniqueness_min,
        (missing_keys > 0).then(|| format!("{missing_keys} records without a key")),
    ));
    match live.iter().filter_map(|r| r.modified_at).max() {
        Some(newest) => {
            let age = age_seconds((now - newest).num_milliseconds());
            out.push(metric(None, DqKind::Freshness, Some(age), th.freshness_max_seconds, age > th.freshness_max_seconds, None));
        }
        None => out.push(metric(
            None,
            DqKind::Freshness,
            None,
            th.freshness_max_seconds,
            true,
            Some("records carry no modification timestamps".into()),
        )),
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mapping::tests::sf_spec;
    use chrono::Duration;
    use serde_json::json;

    fn rec(id: &str, fields: Value, at: DateTime<Utc>) -> Record {
        Record { object: "Account".into(), id: id.into(), fields, modified_at: Some(at), watermark: None, deleted: false }
    }

    #[test]
    fn metrics_and_breaches() {
        let now = Utc::now();
        let recs = vec![
            rec(
                "1",
                json!({"Id": "1", "Name": "A", "AnnualRevenue": 10, "SystemModstamp": "2026-11-01T10:00:00Z"}),
                now - Duration::hours(1),
            ),
            rec("2", json!({"Id": "2", "Name": "B", "AnnualRevenue": "bad"}), now - Duration::hours(30)),
            rec("3", json!({"Id": "2", "Name": null}), now - Duration::hours(40)),
        ];
        let m = measure(&sf_spec(), &recs, now, &DqThresholds::default());
        let get = |k: DqKind, f: Option<&str>| m.iter().find(|x| x.kind == k && x.field.as_deref() == f).unwrap().clone();
        let c = get(DqKind::Completeness, Some("Name"));
        assert_eq!(c.value.map(|v| v.to_string()).as_deref(), Some("0.666667"));
        assert!(c.breached);
        let v = get(DqKind::Validity, Some("AnnualRevenue"));
        assert_eq!(v.value.map(|v| v.to_string()).as_deref(), Some("0.500000"));
        assert!(v.breached);
        let u = get(DqKind::Uniqueness, Some("Id"));
        assert_eq!(u.value.map(|v| v.to_string()).as_deref(), Some("0.666667"), "duplicate key 2");
        assert!(u.breached);
        let fr = get(DqKind::Freshness, None);
        assert!(fr.value.unwrap() >= Decimal::from_int(3599) && !fr.breached);
        assert!(m.iter().all(|x| x.sample_size == 3));
    }

    #[test]
    fn empty_and_unmeasurable_fail_closed_on_freshness() {
        let m = measure(&sf_spec(), &[], Utc::now(), &DqThresholds::default());
        assert!(m.iter().any(|x| x.kind == DqKind::Freshness && x.breached && x.value.is_none()));
        assert!(DqThresholds { completeness_min: Decimal::from_raw(1_500_000), ..DqThresholds::default() }.validate().is_err());
        // Exact decimals on the wire: strings or integers, never floats.
        let th: DqThresholds = serde_json::from_value(
            json!({"completeness_min": "0.9", "uniqueness_min": 1, "validity_min": "0.99", "freshness_max_seconds": "3600"}),
        )
        .unwrap();
        assert_eq!(th.completeness_min.to_string(), "0.900000");
        assert!(
            serde_json::from_value::<DqThresholds>(
                json!({"completeness_min": 0.9, "uniqueness_min": 1, "validity_min": "0.99", "freshness_max_seconds": 3600})
            )
            .is_err()
        );
        assert!(DqThresholds::default().validate().is_ok());
    }
}
