//! Data-quality monitoring per source object of an approved mapping: completeness (share of
//! records with a value per mapped field), uniqueness (share of distinct keys), validity (share of
//! present values that pass their transform) and freshness (age of the newest modification).
//! Each metric is compared with its threshold; a breach becomes a feed item in the API.

use std::collections::BTreeSet;

use axiom_connector_sdk::connector::Record;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::contract_shim::{DqKind, DqMetric};
use crate::mapping::{MappingSpec, apply, field_value, record_key};

/// Thresholds (ratios are minimums, freshness is a maximum age in seconds).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DqThresholds {
    pub completeness_min: f64,
    pub uniqueness_min: f64,
    pub validity_min: f64,
    pub freshness_max_seconds: f64,
}

impl Default for DqThresholds {
    fn default() -> Self {
        Self { completeness_min: 0.95, uniqueness_min: 1.0, validity_min: 0.99, freshness_max_seconds: 86_400.0 }
    }
}

impl DqThresholds {
    pub fn validate(&self) -> Result<(), String> {
        let ratio = |x: f64| x.is_finite() && (0.0..=1.0).contains(&x);
        if ratio(self.completeness_min)
            && ratio(self.uniqueness_min)
            && ratio(self.validity_min)
            && self.freshness_max_seconds.is_finite()
            && self.freshness_max_seconds > 0.0
        {
            Ok(())
        } else {
            Err("ratios must be within 0..=1 and freshness_max_seconds positive".into())
        }
    }
}

fn round4(x: f64) -> f64 {
    (x * 10_000.0).round() / 10_000.0
}

/// Measure the current (non-deleted) records of one source object.
pub fn measure(spec: &MappingSpec, records: &[Record], now: DateTime<Utc>, th: &DqThresholds) -> Vec<DqMetric> {
    let live: Vec<&Record> = records.iter().filter(|r| !r.deleted && r.object == spec.source_object).collect();
    let n = live.len();
    let obj = spec.source_object.clone();
    let mut out = Vec::new();
    let metric = |field: Option<String>, kind: DqKind, value: Option<f64>, threshold: f64, breached: bool, note: Option<String>| DqMetric {
        object: obj.clone(),
        field,
        kind,
        value: value.map(round4),
        threshold,
        breached,
        sample_size: n as u64,
        note,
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
        let completeness = present as f64 / n as f64;
        out.push(metric(
            Some(m.source.clone()),
            DqKind::Completeness,
            Some(completeness),
            th.completeness_min,
            completeness < th.completeness_min,
            None,
        ));
        let validity = if present == 0 { 1.0 } else { valid as f64 / present as f64 };
        out.push(metric(Some(m.source.clone()), DqKind::Validity, Some(validity), th.validity_min, validity < th.validity_min, None));
    }
    let keys: Vec<Option<String>> = live.iter().map(|r| record_key(spec, &r.fields)).collect();
    let distinct: BTreeSet<&String> = keys.iter().flatten().collect();
    let uniqueness = distinct.len() as f64 / n as f64;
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
            let age = (now - newest).num_milliseconds() as f64 / 1000.0;
            let age = age.max(0.0);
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
        assert_eq!(c.value, Some(0.6667));
        assert!(c.breached);
        let v = get(DqKind::Validity, Some("AnnualRevenue"));
        assert_eq!(v.value, Some(0.5));
        assert!(v.breached);
        let u = get(DqKind::Uniqueness, Some("Id"));
        assert_eq!(u.value, Some(0.6667), "duplicate key 2");
        assert!(u.breached);
        let fr = get(DqKind::Freshness, None);
        assert!(fr.value.unwrap() >= 3599.0 && !fr.breached);
        assert!(m.iter().all(|x| x.sample_size == 3));
    }

    #[test]
    fn empty_and_unmeasurable_fail_closed_on_freshness() {
        let m = measure(&sf_spec(), &[], Utc::now(), &DqThresholds::default());
        assert!(m.iter().any(|x| x.kind == DqKind::Freshness && x.breached && x.value.is_none()));
        assert!(DqThresholds { completeness_min: 1.5, ..DqThresholds::default() }.validate().is_err());
        assert!(DqThresholds::default().validate().is_ok());
    }
}
