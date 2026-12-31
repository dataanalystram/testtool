//! Deterministic attribution: insight -> recommended action -> action taken -> measured KPI
//! change. No model, no randomness; every number is reproducible from the listed points.
//!
//! Method `axiom.attribution/v1`:
//! 1. The intervention instant `t0` is the earliest COMPLETED action ATTESTED for the outcome
//!    (it carries every marking of the outcome; see [`crate::actions::attested`]) among those
//!    the reader may see. The caller passes only reader-visible records (and, for a contracted
//!    basis, only those dated inside the billing period).
//! 2. Before point: the latest KPI observation in `[t0 - window, t0)`; after point: the latest in
//!    `(t0, t0 + window]` (`window = attribution.window_days`). The same for the control series.
//! 3. Measured change = after - before. Improvement = the change signed so that positive is
//!    better. The measured change is a DERIVED fact about the KPI (at best; weaker inputs weaken
//!    it). It says nothing about cause.
//! 4. `before_after_control` (both control points present): attributed = improvement - control
//!    improvement (difference in differences). `before_after` otherwise: attributed =
//!    improvement, with the explicit caveat that nothing rules out other causes.
//! 5. Clamp: attributed is never negative and never larger than the measured improvement; when
//!    the KPI did not improve nothing is attributed. (Property-tested.)
//! 6. Completed actions inside `[t0, t0 + window]` share the attributed improvement equally
//!    (truncated, so the shares never sum above it).
//! 7. The attributed improvement is a causal CLAIM: its label is at best INFERRED, never FACT.
//! 8. Confidence: `high` = control series used and all four points FACT/DERIVED and complete;
//!    `medium` = before/after with both points FACT/DERIVED and complete; `low` otherwise.

use std::collections::BTreeSet;

use axiom_authorization::Classification;
use axiom_contracts::MetricDirection;
use axiom_intelligence::Label;
use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use uuid::Uuid;

use crate::actions::{ActionStatus, ActionTaken, Recommendation, attested};
use crate::money::Decimal;
use crate::observe::{Observation, Series};
use crate::progress::{Point, improvement};
use crate::spec::OutcomeSpec;

pub const ATTRIBUTION_METHOD_VERSION: &str = "axiom.attribution/v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Method {
    /// No completed action: nothing to attribute.
    NoIntervention,
    BeforeAfter,
    BeforeAfterControl,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

/// One action's share of the attributed improvement, with its chain back to the insight.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ActionShare {
    pub action_id: Uuid,
    pub action_type: String,
    pub occurred_at: DateTime<Utc>,
    pub recommendation_id: Option<Uuid>,
    pub insight_id: Option<String>,
    pub share: Decimal,
    pub label: Label,
}

/// The attribution report for one outcome and one reader.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Attribution {
    pub method: Method,
    pub method_version: &'static str,
    pub window_days: u32,
    pub intervention_at: Option<DateTime<Utc>>,
    pub before: Option<Point>,
    pub after: Option<Point>,
    pub control_before: Option<Point>,
    pub control_after: Option<Point>,
    /// after - before, in KPI units.
    pub measured_change: Option<Decimal>,
    /// The measured change signed so that positive is better.
    pub measured_improvement: Option<Decimal>,
    pub measured_label: Option<Label>,
    /// Both measured points are exact (integer) values; required for a contracted fee.
    pub measured_exact: Option<bool>,
    pub control_improvement: Option<Decimal>,
    /// 0 <= attributed <= max(0, measured improvement).
    pub attributed_improvement: Option<Decimal>,
    pub attributed_label: Option<Label>,
    pub confidence: Confidence,
    pub shares: Vec<ActionShare>,
    pub assumptions: Vec<String>,
    pub caveats: Vec<String>,
    pub evidence: Vec<Uuid>,
    pub markings: BTreeSet<String>,
    pub clearance: Classification,
}

fn latest_in<'a>(
    obs: &[&'a Observation],
    series: Series,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    from_inclusive: bool,
) -> Option<&'a Observation> {
    obs.iter()
        .copied()
        .filter(|o| o.series == series)
        .filter(|o| if from_inclusive { o.observed_at >= from } else { o.observed_at > from })
        .filter(|o| if from_inclusive { o.observed_at < to } else { o.observed_at <= to })
        .max_by(|a, b| a.observed_at.cmp(&b.observed_at).then(a.id.cmp(&b.id)))
}

fn fact_based(p: &Observation) -> bool {
    matches!(p.label, Label::Fact | Label::Derived) && p.complete
}

/// Attribute the visible KPI change of one outcome to its visible completed actions.
/// `obs`, `actions` and `recs` MUST already be filtered to what the reader may see.
pub fn attribute(spec: &OutcomeSpec, obs: &[&Observation], actions: &[&ActionTaken], recs: &[&Recommendation]) -> Attribution {
    let obs: Vec<&Observation> = obs.iter().copied().filter(|o| o.outcome == spec.name).collect();
    let mut completed: Vec<&ActionTaken> = actions
        .iter()
        .copied()
        .filter(|a| a.event.status == ActionStatus::Completed && attested(a, &spec.name, &spec.markings))
        .collect();
    completed.sort_by(|a, b| a.event.occurred_at.cmp(&b.event.occurred_at).then(a.id.cmp(&b.id)));
    let window = Duration::days(i64::from(spec.attribution.window_days));
    let mut out = Attribution {
        method: Method::NoIntervention,
        method_version: ATTRIBUTION_METHOD_VERSION,
        window_days: spec.attribution.window_days,
        intervention_at: None,
        before: None,
        after: None,
        control_before: None,
        control_after: None,
        measured_change: None,
        measured_improvement: None,
        measured_label: None,
        measured_exact: None,
        control_improvement: None,
        attributed_improvement: None,
        attributed_label: None,
        confidence: Confidence::Low,
        shares: Vec::new(),
        assumptions: vec![
            "the KPI is measured by the same pinned metric version before and after".into(),
            "the latest observation in each window represents that window".into(),
        ],
        caveats: Vec::new(),
        evidence: Vec::new(),
        markings: spec.markings.clone(),
        clearance: Classification::Public,
    };
    let Some(first) = completed.first() else {
        out.caveats.push("no completed action is linked to this outcome: nothing is attributed".into());
        return out;
    };
    let t0 = first.event.occurred_at;
    out.intervention_at = Some(t0);
    let before = latest_in(&obs, Series::Kpi, t0 - window, t0, true);
    let after = latest_in(&obs, Series::Kpi, t0, t0 + window, false);
    let c_before = latest_in(&obs, Series::Control, t0 - window, t0, true);
    let c_after = latest_in(&obs, Series::Control, t0, t0 + window, false);
    let in_window: Vec<&ActionTaken> = completed.iter().copied().filter(|a| a.event.occurred_at <= t0 + window).collect();
    for a in &in_window {
        out.markings.extend(a.event.markings.iter().cloned());
        out.clearance = out.clearance.max(a.clearance);
        out.evidence.extend(a.event.evidence.iter().copied());
    }
    let (Some(b), Some(a)) = (before, after) else {
        out.method = Method::BeforeAfter;
        out.caveats.push("a KPI observation is needed both before and after the first completed action".into());
        return out;
    };
    let used: Vec<&Observation> = [Some(b), Some(a), c_before, c_after].into_iter().flatten().collect();
    for o in &used {
        out.markings.extend(o.markings.iter().cloned());
        out.clearance = out.clearance.max(o.clearance);
        out.evidence.extend(o.evidence.iter().copied());
    }
    out.before = Some(Point::of(b));
    out.after = Some(Point::of(a));
    out.measured_change = a.value.checked_sub(b.value).ok();
    let measured = improvement(spec, b.value, a.value);
    out.measured_improvement = measured;
    let measured_label = b.label.weakest(a.label).weakest(Label::Derived);
    out.measured_label = Some(measured_label);
    out.measured_exact = Some(b.exact && a.exact);
    if !(b.exact && a.exact) {
        out.caveats.push("a measured point is not an exact integer value (M4 returned a floating-point number)".into());
    }
    if !(b.complete && a.complete) {
        out.caveats.push("an observation had incomplete (withheld) inputs".into());
    }
    let mut label = measured_label.weakest(Label::Inferred);
    let control = match (c_before, c_after) {
        (Some(cb), Some(ca)) if spec.direction != MetricDirection::Maintain => {
            out.control_before = Some(Point::of(cb));
            out.control_after = Some(Point::of(ca));
            label = label.weakest(cb.label).weakest(ca.label);
            improvement(spec, cb.value, ca.value)
        }
        _ => None,
    };
    out.control_improvement = control;
    out.method = if control.is_some() { Method::BeforeAfterControl } else { Method::BeforeAfter };
    if control.is_none() {
        out.caveats.push("no control series: the change is not separated from other causes (seasonality, other initiatives)".into());
    } else {
        out.assumptions.push("the control population would have moved like the treated one without the actions (parallel trends)".into());
    }
    let attributed = match measured {
        Some(m) if m.is_positive() => {
            let raw = match control {
                Some(c) => m.checked_sub(c).ok(),
                None => Some(m),
            };
            raw.map(|r| r.max(Decimal::ZERO).min(m))
        }
        Some(_) => {
            out.caveats.push("the KPI did not improve: nothing is attributed".into());
            Some(Decimal::ZERO)
        }
        None => None,
    };
    out.attributed_improvement = attributed;
    out.attributed_label = attributed.map(|_| label);
    out.confidence = match out.method {
        Method::BeforeAfterControl if used.iter().all(|o| fact_based(o)) => Confidence::High,
        Method::BeforeAfter if fact_based(a) && fact_based(b) => Confidence::Medium,
        _ => Confidence::Low,
    };
    if in_window.len() > 1 {
        out.caveats.push(format!("{} actions in the window share the attributed improvement equally", in_window.len()));
    }
    if let Some(total) = attributed {
        let n = i128::try_from(in_window.len()).unwrap_or(i128::MAX).max(1);
        let share = total.checked_div_int(n).unwrap_or(Decimal::ZERO);
        for act in &in_window {
            let rec = act.event.recommendation_id.and_then(|id| recs.iter().find(|r| r.id == id));
            if let Some(r) = rec {
                out.markings.extend(r.markings.iter().cloned());
                out.clearance = out.clearance.max(r.clearance);
            }
            out.shares.push(ActionShare {
                action_id: act.id,
                action_type: act.event.action_type.clone(),
                occurred_at: act.event.occurred_at,
                recommendation_id: rec.map(|r| r.id),
                insight_id: act.event.insight_id.clone().or_else(|| rec.map(|r| r.insight_id.clone())),
                share,
                label,
            });
        }
    }
    out.evidence.sort();
    out.evidence.dedup();
    out
}
