//! Outcome status: completed activities are counted, verified business outcomes are judged —
//! and the two never mix. The status depends ONLY on visible KPI observations, the definition
//! and the date; the number of actions taken is reported beside it and cannot change it
//! (property-tested).
//!
//! Rules (`axiom.outcome_status/v1`):
//! * Only KPI-series observations dated inside the measurement window count; the latest one
//!   (by time, then id) is "latest".
//! * `verified`: latest meets the target AND its label is FACT or DERIVED AND no visible input
//!   was incomplete AND at least `acceptance.min_observations` in-window observations exist AND
//!   (when `acceptance.evidence_required`) it cites evidence.
//! * `target_met_unverified`: latest meets the target but one of those conditions fails
//!   (`reasons` says which).
//! * `breached`: the target date has passed and the target is not met (also with no observation).
//! * `at_risk`: latest is worse than the declared baseline (for `maintain`: outside tolerance).
//! * `in_progress`: otherwise; `not_measured`: no in-window observation yet.

use std::collections::BTreeSet;

use axiom_authorization::Classification;
use axiom_contracts::MetricDirection;
use axiom_intelligence::Label;
use chrono::{DateTime, NaiveDate, Utc};
use serde::Serialize;
use uuid::Uuid;

use crate::actions::{ActionStatus, ActionTaken, attested};
use crate::money::Decimal;
use crate::observe::{Observation, Series};
use crate::spec::OutcomeSpec;

pub const STATUS_RULES_VERSION: &str = "axiom.outcome_status/v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OutcomeStatus {
    NotMeasured,
    InProgress,
    AtRisk,
    Breached,
    TargetMetUnverified,
    Verified,
}

impl OutcomeStatus {
    /// Statuses that need a human (become Signal feed items).
    pub fn is_breach(self) -> bool {
        matches!(self, OutcomeStatus::AtRisk | OutcomeStatus::Breached)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Point {
    pub observation_id: Uuid,
    pub value: Decimal,
    pub label: Label,
    pub complete: bool,
    pub observed_at: DateTime<Utc>,
}

impl Point {
    pub fn of(o: &Observation) -> Point {
        Point { observation_id: o.id, value: o.value, label: o.label, complete: o.complete, observed_at: o.observed_at }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DeclaredValue {
    pub value: Decimal,
    /// Stated by the outcome's author, not measured: INFERRED.
    pub label: Label,
}

/// The progress report of one outcome for one reader.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Progress {
    pub rules: &'static str,
    pub status: OutcomeStatus,
    pub baseline: DeclaredValue,
    pub target: Decimal,
    pub target_by: NaiveDate,
    pub latest: Option<Point>,
    /// Earliest in-window KPI observation (a measured baseline, when there is one).
    pub first_observed: Option<Point>,
    /// Change from the first in-window observation to the latest (or, with a single
    /// observation, from the declared baseline), signed so that positive is better (`maintain`:
    /// reduction of the distance to target). Measured-to-measured is at best DERIVED; against the
    /// declared baseline it is INFERRED.
    pub improvement: Option<Decimal>,
    pub improvement_label: Option<Label>,
    /// `observed` or `declared_baseline`.
    pub improvement_from: Option<&'static str>,
    /// (latest - baseline) / (target - baseline) in basis points, truncated.
    pub progress_bp: Option<i64>,
    pub observations_in_window: usize,
    /// Activities: completed / failed actions attested for this outcome. NOT outcomes. The
    /// result's markings / clearance include these actions'.
    pub actions_completed: usize,
    pub actions_failed: usize,
    pub reasons: Vec<String>,
    pub markings: BTreeSet<String>,
    pub clearance: Classification,
}

fn fact_based(l: Label) -> bool {
    matches!(l, Label::Fact | Label::Derived)
}

/// Signed improvement from `from` to `to` (positive = better).
pub fn improvement(spec: &OutcomeSpec, from: Decimal, to: Decimal) -> Option<Decimal> {
    match spec.direction {
        MetricDirection::Increase => to.checked_sub(from).ok(),
        MetricDirection::Decrease => from.checked_sub(to).ok(),
        MetricDirection::Maintain => {
            let d_from = from.checked_sub(spec.target.value).and_then(Decimal::checked_abs).ok()?;
            let d_to = to.checked_sub(spec.target.value).and_then(Decimal::checked_abs).ok()?;
            d_from.checked_sub(d_to).ok()
        }
    }
}

/// Evaluate an outcome for a reader. `obs` and `actions` MUST already be the reader-visible
/// records of this outcome.
pub fn evaluate(spec: &OutcomeSpec, obs: &[&Observation], actions: &[&ActionTaken], today: NaiveDate) -> Progress {
    let mut in_window: Vec<&Observation> = obs
        .iter()
        .copied()
        .filter(|o| o.series == Series::Kpi && o.outcome == spec.name && spec.measurement.contains(o.observed_at.date_naive()))
        .collect();
    in_window.sort_by(|a, b| a.observed_at.cmp(&b.observed_at).then(a.id.cmp(&b.id)));
    let latest = in_window.last().copied();
    let mut reasons = Vec::new();
    let mut markings = spec.markings.clone();
    let mut clearance = Classification::Public;
    for o in &in_window {
        markings.extend(o.markings.iter().cloned());
        clearance = clearance.max(o.clearance);
    }
    let status = match latest {
        None if today > spec.target.by => {
            reasons.push("target date passed with no observation in the measurement window".into());
            OutcomeStatus::Breached
        }
        None => OutcomeStatus::NotMeasured,
        Some(l) if spec.met(l.value) => {
            if !fact_based(l.label) {
                reasons.push(format!("latest observation is {}; verification needs FACT or DERIVED", l.label.as_str()));
            }
            if !l.complete {
                reasons.push("latest observation had incomplete (withheld) inputs".into());
            }
            if in_window.len() < spec.acceptance.min_observations as usize {
                reasons.push(format!("{} of {} required observations", in_window.len(), spec.acceptance.min_observations));
            }
            if spec.acceptance.evidence_required && l.evidence.is_empty() {
                reasons.push("evidence required but the observation cites none the reader may see".into());
            }
            if reasons.is_empty() { OutcomeStatus::Verified } else { OutcomeStatus::TargetMetUnverified }
        }
        Some(_) if today > spec.target.by => {
            reasons.push("target date passed and the target is not met".into());
            OutcomeStatus::Breached
        }
        Some(l) => {
            let worse = match spec.direction {
                MetricDirection::Increase => l.value < spec.baseline.value,
                MetricDirection::Decrease => l.value > spec.baseline.value,
                MetricDirection::Maintain => true,
            };
            if worse {
                reasons.push("latest observation is worse than the baseline".into());
                OutcomeStatus::AtRisk
            } else {
                OutcomeStatus::InProgress
            }
        }
    };
    let first = in_window.first().copied();
    let (improvement_v, improvement_label, improvement_from) = match (first, latest) {
        (Some(f), Some(l)) if in_window.len() >= 2 => {
            (improvement(spec, f.value, l.value), Some(f.label.weakest(l.label).weakest(Label::Derived)), Some("observed"))
        }
        (_, Some(l)) => (improvement(spec, spec.baseline.value, l.value), Some(Label::Inferred), Some("declared_baseline")),
        _ => (None, None, None),
    };
    let progress_bp = latest.and_then(|l| {
        let num = l.value.checked_sub(spec.baseline.value).ok()?;
        let den = spec.target.value.checked_sub(spec.baseline.value).ok()?;
        num.ratio_bp(den)
    });
    let linked: Vec<&&ActionTaken> = actions.iter().filter(|a| attested(a, &spec.name, &spec.markings)).collect();
    // The counts below are read from these actions, so the result carries their markings too.
    for a in &linked {
        markings.extend(a.event.markings.iter().cloned());
        clearance = clearance.max(a.clearance);
    }
    Progress {
        rules: STATUS_RULES_VERSION,
        status,
        baseline: DeclaredValue { value: spec.baseline.value, label: Label::Inferred },
        target: spec.target.value,
        target_by: spec.target.by,
        latest: latest.map(Point::of),
        first_observed: first.map(Point::of),
        improvement: improvement_v,
        improvement_label: improvement_v.and(improvement_label),
        improvement_from: improvement_v.and(improvement_from),
        progress_bp,
        observations_in_window: in_window.len(),
        actions_completed: linked.iter().filter(|a| a.event.status == ActionStatus::Completed).count(),
        actions_failed: linked.iter().filter(|a| a.event.status == ActionStatus::Failed).count(),
        reasons,
        markings,
        clearance,
    }
}
