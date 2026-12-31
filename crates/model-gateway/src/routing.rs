//! Policy-based model routing: capability, data classification, data residency, tenant allow
//! list and approved failover order. Pure and deterministic.

use std::collections::BTreeSet;

use axiom_authorization::Classification;
use serde::{Deserialize, Serialize};

use crate::types::Capability;

/// A model the gateway may route to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelEntry {
    /// Gateway-wide model id (`chat-eu-large`).
    pub model_id: String,
    /// Provider instance serving it.
    pub provider_id: String,
    /// The provider's own model name.
    pub provider_model: String,
    pub capabilities: BTreeSet<Capability>,
    /// Region the model processes data in.
    pub region: String,
    /// Highest data classification this model is approved to receive.
    pub max_classification: Classification,
    /// Cost per 1000 input / output tokens in micro-units of the tenant's billing currency.
    pub input_cost_micros_per_1k: u64,
    pub output_cost_micros_per_1k: u64,
    /// Approved for use (a model can be registered but not yet approved).
    pub approved: bool,
}

/// A tenant's routing policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutingPolicy {
    /// Models the tenant allows, in preference order (first = primary, rest = approved failover).
    pub preference: Vec<String>,
    /// When set, only models whose region is in this set may receive data (residency).
    #[serde(default)]
    pub residency: Option<BTreeSet<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RouteError {
    #[error("no approved model satisfies capability, classification and residency")]
    NoEligibleModel,
}

/// Why a candidate was skipped (for the audit record and tests).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Skipped {
    pub model_id: String,
    pub reason: &'static str,
}

/// Eligible models in failover order. A model is eligible only when it is approved, registered,
/// supports every required capability, is approved for the request's classification, and (when
/// the tenant set residency) processes data in an allowed region.
pub fn route<'a>(
    registry: &'a [ModelEntry],
    policy: &RoutingPolicy,
    required: &BTreeSet<Capability>,
    classification: Classification,
) -> (Vec<&'a ModelEntry>, Vec<Skipped>) {
    let mut out = Vec::new();
    let mut skipped = Vec::new();
    for id in &policy.preference {
        let Some(m) = registry.iter().find(|m| &m.model_id == id) else {
            skipped.push(Skipped { model_id: id.clone(), reason: "not_registered" });
            continue;
        };
        let reason = if !m.approved {
            Some("not_approved")
        } else if !required.is_subset(&m.capabilities) {
            Some("missing_capability")
        } else if classification > m.max_classification {
            Some("classification_exceeds_model_approval")
        } else if policy.residency.as_ref().is_some_and(|r| !r.contains(&m.region)) {
            Some("residency")
        } else {
            None
        };
        match reason {
            Some(r) => skipped.push(Skipped { model_id: m.model_id.clone(), reason: r }),
            None => out.push(m),
        }
    }
    (out, skipped)
}

/// Cost of a call in micro-units (saturating).
pub fn cost_micros(m: &ModelEntry, input_tokens: u32, output_tokens: u32) -> u64 {
    let i = u64::from(input_tokens).saturating_mul(m.input_cost_micros_per_1k) / 1000;
    let o = u64::from(output_tokens).saturating_mul(m.output_cost_micros_per_1k) / 1000;
    i.saturating_add(o)
}
