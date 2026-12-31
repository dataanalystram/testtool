//! KPI observations and who may see them.
//!
//! An observation is a KPI value measured for ONE caller from that caller's secure M4 metric
//! evaluation (`axiom_intelligence::metric::eval`). It is stored with the union of the markings
//! of everything the evaluation read and with the measurer's clearance, and is shown only to a
//! [`Reader`] who holds every one of those markings and at least that clearance. Every derived
//! result (progress, attribution, ledger entries, feed items) is computed only from the
//! observations the reader may see, so data hidden from a reader cannot move what they see.

use std::collections::BTreeSet;

use axiom_authorization::Classification;
use axiom_intelligence::Label;
use axiom_intelligence::metric::eval::MetricResult;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::money::Decimal;
use crate::spec::KpiBinding;

/// Which series an observation belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Series {
    /// The outcome's KPI.
    Kpi,
    /// The optional control population.
    Control,
}

impl Series {
    pub fn as_str(self) -> &'static str {
        match self {
            Series::Kpi => "kpi",
            Series::Control => "control",
        }
    }
    pub fn parse(s: &str) -> Option<Series> {
        match s {
            "kpi" => Some(Series::Kpi),
            "control" => Some(Series::Control),
            _ => None,
        }
    }
}

/// Lowercase name of a classification (the authorization crate's serde form).
pub fn classification_str(c: Classification) -> &'static str {
    match c {
        Classification::Public => "public",
        Classification::Internal => "internal",
        Classification::Confidential => "confidential",
        Classification::Restricted => "restricted",
    }
}

/// Who is reading: clearance and held markings, both from the validated principal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reader {
    pub clearance: Classification,
    pub markings: BTreeSet<String>,
}

impl Reader {
    /// A record is visible when the reader holds every marking and at least its clearance.
    pub fn may_see(&self, markings: &BTreeSet<String>, clearance: Classification) -> bool {
        clearance <= self.clearance && markings.is_subset(&self.markings)
    }
}

/// One stored KPI measurement.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Observation {
    pub id: Uuid,
    pub outcome: String,
    pub outcome_version: i32,
    pub series: Series,
    pub value: Decimal,
    /// The metric result's label (FACT / DERIVED when every input was a fact and every hop a
    /// fact link; weaker otherwise).
    pub label: Label,
    /// No visible input was missing a needed value (`incomplete_inputs == 0`).
    pub complete: bool,
    /// The value is exact: M4 returned it as a JSON integer (integer SUM / COUNT, or the
    /// `empty_as_zero` zero), never through binary floating point. Only exact observations form
    /// a contracted (billable) basis.
    #[serde(default)]
    pub exact: bool,
    pub observed_at: DateTime<Utc>,
    pub metric: String,
    pub metric_version: i32,
    pub metric_sha256: String,
    pub markings: BTreeSet<String>,
    pub clearance: Classification,
    pub evidence: Vec<Uuid>,
    pub measured_by: String,
}

impl Observation {
    pub fn visible_to(&self, r: &Reader) -> bool {
        r.may_see(&self.markings, self.clearance)
    }
}

/// What a KPI binding reads from one metric result.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct KpiReading {
    pub value: Option<Decimal>,
    pub label: Label,
    pub complete: bool,
    /// The value came from a JSON integer (see [`Observation::exact`]).
    pub exact: bool,
    pub markings: BTreeSet<String>,
    pub evidence: Vec<Uuid>,
    /// Why there is no value (`no_visible_value`, `withheld_or_null`, `ambiguous_rows`,
    /// `not_a_decimal`, `unknown_measure`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
}

/// Read the bound measure of the row whose dimensions equal the binding's.
pub fn read_kpi(r: &MetricResult, k: &KpiBinding) -> KpiReading {
    let base = |value: Option<Decimal>, exact: bool, reason: Option<&'static str>| KpiReading {
        value,
        label: r.label,
        complete: r.incomplete_inputs == 0,
        exact: value.is_some() && exact,
        markings: r.markings.clone(),
        evidence: r.explanation.evidence.iter().map(|e| e.evidence_id).collect::<BTreeSet<_>>().into_iter().collect(),
        reason,
    };
    let rows: Vec<_> =
        r.rows.iter().filter(|row| k.dimensions.iter().all(|(d, v)| row.dimensions.get(d).is_some_and(|x| x == v))).collect();
    match rows.as_slice() {
        [] if k.empty_as_zero && r.inputs_considered > 0 && r.incomplete_inputs == 0 => base(Some(Decimal::ZERO), true, None),
        [] => base(None, false, Some("no_visible_value")),
        [row] => match row.measures.get(&k.measure) {
            None => base(None, false, Some("unknown_measure")),
            Some(v) if v.is_null() => base(None, false, Some("withheld_or_null")),
            Some(v) => match Decimal::from_json_number(v) {
                Some(d) => base(Some(d), v.is_i64(), None),
                None => base(None, false, Some("not_a_decimal")),
            },
        },
        _ => base(None, false, Some("ambiguous_rows")),
    }
}

/// The observations a reader may see, in (observed_at, id) order.
pub fn visible<'a>(r: &Reader, obs: &'a [Observation]) -> Vec<&'a Observation> {
    let mut v: Vec<&Observation> = obs.iter().filter(|o| o.visible_to(r)).collect();
    v.sort_by(|a, b| a.observed_at.cmp(&b.observed_at).then(a.id.cmp(&b.id)));
    v
}
