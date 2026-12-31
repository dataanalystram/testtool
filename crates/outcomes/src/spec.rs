//! Outcome definitions (`axiom.outcome/v1`): what a business wants to achieve, bound to a
//! versioned M4 metric, with a baseline, a target, a measurement window, an owner, acceptance
//! criteria, evidence requirements and the (explicitly labelled) financial value assumption.
//!
//! A definition is data: it is validated here, hashed, and stored as an immutable version by the
//! store. Nothing in it is a measurement; measurements are [`crate::observe::Observation`]s.

use std::collections::{BTreeMap, BTreeSet};

use axiom_contracts::MetricDirection;
use chrono::NaiveDate;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::money::{Decimal, currency_exponent};

/// Schema identifier of an outcome definition.
pub const OUTCOME_SCHEMA: &str = "axiom.outcome/v1";
/// Largest accepted definition document (JSON bytes).
pub const MAX_SPEC_BYTES: usize = 64 * 1024;

/// One validation problem: a JSON path and a message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Issue {
    pub path: String,
    pub message: String,
}

impl Issue {
    pub fn new(path: impl Into<String>, message: impl Into<String>) -> Self {
        Issue { path: path.into(), message: message.into() }
    }
}

/// The business area an outcome belongs to (directive examples).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    CustomerRetention,
    RevenueGrowth,
    FinancialRisk,
    OperationalEfficiency,
    CustomerOnboarding,
    ProductAdoption,
    EnterpriseMigration,
    DataGovernance,
    RegulatoryReadiness,
    CostReduction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskClass {
    Low,
    Medium,
    High,
}

/// The KPI: one measure of one PINNED version of an M4 metric definition, restricted to one row
/// by naming a value for every dimension of the metric.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KpiBinding {
    pub metric: String,
    pub metric_version: i32,
    pub measure: String,
    #[serde(default)]
    pub dimensions: BTreeMap<String, Value>,
    /// When no row matches but the caller could see source objects and none was incomplete, the
    /// KPI reads as zero (only meaningful for SUM / COUNT measures; the store checks that).
    #[serde(default)]
    pub empty_as_zero: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Baseline {
    pub value: Decimal,
    pub as_of: NaiveDate,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub value: Decimal,
    /// The date by which the target should be met (a breach is reported after it).
    pub by: NaiveDate,
    /// For `maintain`: allowed absolute deviation from the target.
    #[serde(default)]
    pub tolerance: Decimal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Window {
    pub start: NaiveDate,
    pub end: NaiveDate,
}

impl Window {
    pub fn contains(&self, d: NaiveDate) -> bool {
        self.start <= d && d <= self.end
    }
}

fn one() -> u32 {
    1
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Acceptance {
    /// Observations inside the measurement window needed before the target can be verified.
    #[serde(default = "one")]
    pub min_observations: u32,
    /// The verifying observation must cite at least one evidence record.
    #[serde(default)]
    pub evidence_required: bool,
}

impl Default for Acceptance {
    fn default() -> Self {
        Acceptance { min_observations: 1, evidence_required: false }
    }
}

/// The author's estimate of what one KPI unit of improvement is worth. Always reported as an
/// INFERRED assumption; never a fact and never part of a fact-only total.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValueAssumption {
    pub per_unit: Decimal,
    pub currency: String,
    pub rationale: String,
}

fn thirty() -> u32 {
    30
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttributionConfig {
    /// Days before and after the first completed action that form the comparison windows.
    #[serde(default = "thirty")]
    pub window_days: u32,
}

impl Default for AttributionConfig {
    fn default() -> Self {
        AttributionConfig { window_days: 30 }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanStep {
    pub action_type: String,
    pub description: String,
    #[serde(default)]
    pub requires_approval: bool,
}

/// An outcome definition.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutcomeSpec {
    pub format: String,
    pub name: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub objective: String,
    pub category: Category,
    pub kpi: KpiBinding,
    /// Optional control series (a comparable population the actions did not touch).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control: Option<KpiBinding>,
    pub direction: MetricDirection,
    pub unit: String,
    pub baseline: Baseline,
    pub target: Target,
    pub measurement: Window,
    pub owner: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subjects: Vec<Uuid>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relevant_systems: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_capabilities: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub constraints: Vec<String>,
    pub risk_class: RiskClass,
    #[serde(default)]
    pub acceptance: Acceptance,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_requirements: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_assumption: Option<ValueAssumption>,
    #[serde(default)]
    pub attribution: AttributionConfig,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub execution_plan: Vec<PlanStep>,
    /// Markings a reader must hold to see this outcome at all (hidden == missing otherwise).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub markings: BTreeSet<String>,
}

/// `^[a-z][a-z0-9_]{0,62}$` (the same rule as metric and ontology names).
pub fn valid_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && b[0].is_ascii_lowercase()
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

fn text(issues: &mut Vec<Issue>, path: &str, v: &str, min: usize, max: usize) {
    let n = v.chars().count();
    if n < min || n > max {
        issues.push(Issue::new(path, format!("must be {min}..={max} characters")));
    }
    if v.chars().any(|c| c.is_control() && c != '\n') {
        issues.push(Issue::new(path, "must not contain control characters"));
    }
}

fn list(issues: &mut Vec<Issue>, path: &str, v: &[String]) {
    if v.len() > 32 {
        issues.push(Issue::new(path, "at most 32 entries"));
    }
    for (i, s) in v.iter().enumerate() {
        text(issues, &format!("{path}[{i}]"), s, 1, 200);
    }
}

pub(crate) fn kpi_issues(issues: &mut Vec<Issue>, path: &str, k: &KpiBinding) {
    if !valid_name(&k.metric) {
        issues.push(Issue::new(format!("{path}.metric"), "must be a metric name"));
    }
    if k.metric_version < 1 {
        issues.push(Issue::new(format!("{path}.metric_version"), "must pin a metric version >= 1"));
    }
    if !valid_name(&k.measure) {
        issues.push(Issue::new(format!("{path}.measure"), "must be a measure name"));
    }
    if k.dimensions.len() > 16 {
        issues.push(Issue::new(format!("{path}.dimensions"), "at most 16 dimensions"));
    }
    for (d, v) in &k.dimensions {
        if !valid_name(d) {
            issues.push(Issue::new(format!("{path}.dimensions"), "dimension names must be metric dimension names"));
        }
        let scalar = matches!(v, Value::String(s) if s.chars().count() <= 200) || v.is_boolean() || v.is_i64() || v.is_null();
        if !scalar {
            issues.push(Issue::new(format!("{path}.dimensions.{d}"), "must be a string (<= 200), integer, boolean or null"));
        }
    }
}

/// Markings use the authorization layer's label rule.
pub fn valid_marking(m: &str) -> bool {
    axiom_authorization::valid_marking(m)
}

impl OutcomeSpec {
    /// Parse a JSON document (size-capped; unknown keys rejected).
    pub fn parse_json(bytes: &[u8]) -> Result<OutcomeSpec, Vec<Issue>> {
        if bytes.len() > MAX_SPEC_BYTES {
            return Err(vec![Issue::new("$", format!("definition larger than {MAX_SPEC_BYTES} bytes"))]);
        }
        let spec: OutcomeSpec = serde_json::from_slice(bytes).map_err(|e| vec![Issue::new("$", e.to_string())])?;
        spec.validate()?;
        Ok(spec)
    }

    /// Structural validation (references to metrics are checked by the store).
    pub fn validate(&self) -> Result<(), Vec<Issue>> {
        let mut is = Vec::new();
        if self.format != OUTCOME_SCHEMA {
            is.push(Issue::new("format", format!("must be {OUTCOME_SCHEMA}")));
        }
        if !valid_name(&self.name) {
            is.push(Issue::new("name", "must match ^[a-z][a-z0-9_]{0,62}$"));
        }
        text(&mut is, "title", &self.title, 1, 200);
        text(&mut is, "objective", &self.objective, 0, 2000);
        text(&mut is, "unit", &self.unit, 1, 32);
        text(&mut is, "owner", &self.owner, 1, 256);
        kpi_issues(&mut is, "kpi", &self.kpi);
        if let Some(c) = &self.control {
            kpi_issues(&mut is, "control", c);
            if c.metric == self.kpi.metric && c.metric_version == self.kpi.metric_version && c.dimensions == self.kpi.dimensions {
                is.push(Issue::new("control", "the control series must differ from the KPI series"));
            }
            if self.direction == MetricDirection::Maintain {
                is.push(Issue::new("control", "a control series is not supported for `maintain` outcomes"));
            }
        }
        if self.measurement.start > self.measurement.end {
            is.push(Issue::new("measurement", "start must not be after end"));
        }
        if self.target.by < self.measurement.start {
            is.push(Issue::new("target.by", "must not be before the measurement window starts"));
        }
        if self.target.tolerance.is_negative() {
            is.push(Issue::new("target.tolerance", "must not be negative"));
        }
        if self.baseline.as_of > self.measurement.end {
            is.push(Issue::new("baseline.as_of", "must not be after the measurement window"));
        }
        text(&mut is, "baseline.note", &self.baseline.note, 0, 500);
        match self.direction {
            MetricDirection::Increase if self.target.value <= self.baseline.value => {
                is.push(Issue::new("target.value", "an `increase` outcome needs a target above the baseline"));
            }
            MetricDirection::Decrease if self.target.value >= self.baseline.value => {
                is.push(Issue::new("target.value", "a `decrease` outcome needs a target below the baseline"));
            }
            _ => {}
        }
        if self.subjects.len() > 64 {
            is.push(Issue::new("subjects", "at most 64 objects"));
        }
        list(&mut is, "relevant_systems", &self.relevant_systems);
        list(&mut is, "required_capabilities", &self.required_capabilities);
        list(&mut is, "constraints", &self.constraints);
        list(&mut is, "evidence_requirements", &self.evidence_requirements);
        if !(1..=1000).contains(&self.acceptance.min_observations) {
            is.push(Issue::new("acceptance.min_observations", "must be 1..=1000"));
        }
        if !(1..=366).contains(&self.attribution.window_days) {
            is.push(Issue::new("attribution.window_days", "must be 1..=366"));
        }
        if let Some(v) = &self.value_assumption {
            if currency_exponent(&v.currency).is_none() {
                is.push(Issue::new("value_assumption.currency", "unsupported currency"));
            }
            if v.per_unit.is_negative() {
                is.push(Issue::new("value_assumption.per_unit", "must not be negative"));
            }
            text(&mut is, "value_assumption.rationale", &v.rationale, 1, 1000);
        }
        if self.execution_plan.len() > 32 {
            is.push(Issue::new("execution_plan", "at most 32 steps"));
        }
        for (i, s) in self.execution_plan.iter().enumerate() {
            if !valid_name(&s.action_type) {
                is.push(Issue::new(format!("execution_plan[{i}].action_type"), "must be an action type name"));
            }
            text(&mut is, &format!("execution_plan[{i}].description"), &s.description, 1, 500);
        }
        if self.markings.len() > 16 || !self.markings.iter().all(|m| valid_marking(m)) {
            is.push(Issue::new("markings", "at most 16 marking labels matching [a-z0-9_-]{1,64}"));
        }
        if is.is_empty() { Ok(()) } else { Err(is) }
    }

    /// SHA-256 (hex) of the canonical JSON of the definition.
    pub fn sha256(&self) -> String {
        sha256_json(self)
    }

    /// +1 when a higher value is better, -1 when lower is better, 0 for `maintain`.
    pub fn sign(&self) -> i128 {
        match self.direction {
            MetricDirection::Increase => 1,
            MetricDirection::Decrease => -1,
            MetricDirection::Maintain => 0,
        }
    }

    /// Whether `v` meets the target.
    pub fn met(&self, v: Decimal) -> bool {
        match self.direction {
            MetricDirection::Increase => v >= self.target.value,
            MetricDirection::Decrease => v <= self.target.value,
            MetricDirection::Maintain => {
                v.checked_sub(self.target.value).and_then(Decimal::checked_abs).is_ok_and(|d| d <= self.target.tolerance)
            }
        }
    }
}

/// SHA-256 hex of the canonical (serde, struct-order, sorted-map) JSON of a value.
pub fn sha256_json<T: Serialize>(v: &T) -> String {
    let bytes = serde_json::to_vec(v).unwrap_or_default();
    hex::encode(Sha256::digest(&bytes))
}
