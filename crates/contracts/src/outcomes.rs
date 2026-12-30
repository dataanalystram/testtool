//! Business outcome contracts (M6): objectives, metrics and measured outcomes.

use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::ids::{PrincipalId, TenantId};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(transparent)]
pub struct ObjectiveId(pub Uuid);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(transparent)]
pub struct MetricId(pub Uuid);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(transparent)]
pub struct OutcomeId(pub Uuid);

/// Which direction of change is an improvement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MetricDirection {
    Increase,
    Decrease,
    Maintain,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Metric {
    pub id: MetricId,
    pub tenant_id: TenantId,
    pub name: String,
    /// Unit, e.g. `EUR`, `percent`, `days`.
    pub unit: String,
    pub direction: MetricDirection,
    /// Human-readable definition of how the metric is computed.
    pub definition: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Objective {
    pub id: ObjectiveId,
    pub tenant_id: TenantId,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub owner: PrincipalId,
    #[serde(default)]
    pub metrics: Vec<MetricId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub due: Option<DateTime<Utc>>,
}

/// A measured outcome of an objective on one metric. Measurements cite evidence; an outcome
/// without an observation is not reported as achieved.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Outcome {
    pub id: OutcomeId,
    pub tenant_id: TenantId,
    pub objective_id: ObjectiveId,
    pub metric_id: MetricId,
    pub baseline: f64,
    pub target: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub measured_at: Option<DateTime<Utc>>,
    /// References to evidence records or audit events supporting the observation.
    #[serde(default)]
    pub evidence_refs: Vec<String>,
}

impl Outcome {
    /// Fraction of the way from baseline to target (1.0 = target met). `None` when nothing has
    /// been observed or baseline equals target.
    pub fn progress(&self) -> Option<f64> {
        let observed = self.observed?;
        let span = self.target - self.baseline;
        if span.abs() < f64::EPSILON { None } else { Some((observed - self.baseline) / span) }
    }
}
