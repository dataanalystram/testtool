//! The pluggable prediction interface. No model is called in this milestone: the default
//! [`NoModel`] predicts nothing, and the model gateway (a later workstream) will provide real
//! implementations. Whatever a model returns is labelled PREDICTED, reported separately and never
//! added to amounts or risk scores.

use serde::Serialize;
use uuid::Uuid;

/// Features handed to a model: only values the caller could see (computed from the secure
/// snapshot), so a model can never become a side channel for hidden data.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CustomerFeatures {
    pub customer_id: Uuid,
    pub health_score: Option<i64>,
    pub utilisation_bp: Option<i64>,
    pub open_severe_tickets: u32,
    pub days_to_renewal: Option<i64>,
    pub delivery_risk: bool,
}

/// One model output.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Prediction {
    /// What is predicted, e.g. `churn`.
    pub kind: String,
    /// Probability in basis points (0..=10000).
    pub probability_bp: u32,
    pub model_id: String,
    pub model_version: String,
}

/// A prediction model. Implementations must be deterministic for equal features within one model
/// version and must not perform I/O from this interface (the gateway owns transport and audit).
pub trait PredictionModel: Send + Sync + std::fmt::Debug {
    fn model_id(&self) -> &str;
    fn model_version(&self) -> &str;
    fn predict(&self, features: &CustomerFeatures) -> Option<Prediction>;
}

/// The production default: no model, no predictions.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoModel;

impl PredictionModel for NoModel {
    fn model_id(&self) -> &str {
        "none"
    }
    fn model_version(&self) -> &str {
        "0"
    }
    fn predict(&self, _features: &CustomerFeatures) -> Option<Prediction> {
        None
    }
}
