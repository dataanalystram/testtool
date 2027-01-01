//! Commercial contracts (M18; contracts 0.3.0): plans, entitlements, usage meters, outcome-based
//! commercial agreements and invoice drafts. Every amount is an exact [`Decimal`]; no float.
//!
//! Only simulated or sandbox billing providers are allowed until commercial arrangements are
//! approved: an [`InvoiceDraft`] is a draft, never a charge. Estimated business value, measured
//! value and contractually billable value are kept apart ([`ValueBasis`]).

use chrono::{DateTime, NaiveDate, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::decimal::Decimal;
use crate::ids::{PrincipalId, TenantId};
use crate::outcomes::{MetricId, OutcomeId};

fn is_currency(c: &str) -> bool {
    c.len() == 3 && c.bytes().all(|b| b.is_ascii_uppercase())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BillingInterval {
    Monthly,
    Quarterly,
    Annual,
}

/// What a metered quantity counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MeterKind {
    AgentRuns,
    ModelTokens,
    ModelCost,
    StorageBytes,
    ConnectorSyncs,
    ActiveUsers,
    WorkflowExecutions,
}

/// A feature flag or quota granted by a plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Entitlement {
    /// Stable feature key, e.g. `agents.execute`, `connectors.crm`.
    pub feature: String,
    /// `None` = unlimited for a quota; ignored for a pure feature flag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<Decimal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meter: Option<MeterKind>,
}

/// A subscription plan (catalogue entry).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Plan {
    /// `^[a-z][a-z0-9_-]*$`.
    pub id: String,
    pub name: String,
    pub version: u32,
    pub interval: BillingInterval,
    pub base_fee: Decimal,
    pub currency: String,
    pub entitlements: Vec<Entitlement>,
    #[serde(default)]
    pub active: bool,
}

impl Plan {
    pub fn validate(&self) -> Result<(), String> {
        if !is_currency(&self.currency) {
            return Err("currency must be an ISO 4217 alphabetic code".into());
        }
        if self.base_fee.is_negative() {
            return Err("base_fee must not be negative".into());
        }
        let mut seen = std::collections::BTreeSet::new();
        for e in &self.entitlements {
            if !seen.insert(e.feature.as_str()) {
                return Err(format!("entitlement {} listed twice", e.feature));
            }
            if e.limit.is_some_and(Decimal::is_negative) {
                return Err(format!("entitlement {} has a negative limit", e.feature));
            }
        }
        Ok(())
    }
}

/// Aggregated usage of one meter for one tenant and period. Idempotent per `idempotency_key`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct UsageMeter {
    pub tenant_id: TenantId,
    pub meter: MeterKind,
    pub period_start: NaiveDate,
    /// Exclusive.
    pub period_end: NaiveDate,
    pub quantity: Decimal,
    /// Unit of `quantity` (`runs`, `tokens`, `bytes`, `EUR`, ...).
    pub unit: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<Decimal>,
    pub idempotency_key: String,
    pub recorded_at: DateTime<Utc>,
}

impl UsageMeter {
    pub fn validate(&self) -> Result<(), String> {
        if self.period_end <= self.period_start {
            return Err("period_end must be after period_start".into());
        }
        if self.quantity.is_negative() {
            return Err("quantity must not be negative".into());
        }
        if self.idempotency_key.trim().is_empty() {
            return Err("idempotency_key must not be empty".into());
        }
        Ok(())
    }

    /// True when a limit exists and the quantity exceeds it.
    pub fn over_limit(&self) -> bool {
        self.limit.is_some_and(|l| self.quantity > l)
    }
}

/// How a fee component is computed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FeeKind {
    FixedImplementation,
    Subscription,
    OutcomeBased,
}

/// Distinguishes estimated business value from measured and contractually billable value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ValueBasis {
    Estimated,
    Measured,
    Billable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OutcomeContractState {
    Draft,
    PendingCustomerAcceptance,
    Active,
    Disputed,
    Closed,
}

/// The outcome-based part of a commercial agreement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OutcomeTerm {
    pub outcome_id: OutcomeId,
    pub metric_id: MetricId,
    /// Agreed baseline and target in the metric's unit.
    pub baseline: Decimal,
    pub target: Decimal,
    pub measurement_start: NaiveDate,
    /// Exclusive.
    pub measurement_end: NaiveDate,
    /// Fee per unit of verified improvement over the baseline.
    pub fee_per_unit: Decimal,
    /// Cap on the outcome fee for the whole measurement period.
    pub max_fee: Decimal,
    /// Attribution rule reference (human-readable, agreed with the customer).
    pub attribution_rule: String,
    /// Evidence that must exist before the improvement is billable.
    pub evidence_requirements: Vec<String>,
}

/// A commercial agreement: fixed, subscription, outcome-based or hybrid.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OutcomeContract {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub currency: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub implementation_fee: Option<Decimal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_id: Option<String>,
    #[serde(default)]
    pub outcome_terms: Vec<OutcomeTerm>,
    pub state: OutcomeContractState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub customer_accepted_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub customer_accepted_at: Option<DateTime<Utc>>,
    pub created_by: PrincipalId,
    pub created_at: DateTime<Utc>,
}

impl OutcomeContract {
    pub fn validate(&self) -> Result<(), String> {
        if !is_currency(&self.currency) {
            return Err("currency must be an ISO 4217 alphabetic code".into());
        }
        if self.implementation_fee.is_none() && self.plan_id.is_none() && self.outcome_terms.is_empty() {
            return Err("a contract needs at least one fee component".into());
        }
        if self.implementation_fee.is_some_and(Decimal::is_negative) {
            return Err("implementation_fee must not be negative".into());
        }
        for t in &self.outcome_terms {
            if t.measurement_end <= t.measurement_start {
                return Err("measurement_end must be after measurement_start".into());
            }
            if t.fee_per_unit.is_negative() || t.max_fee.is_negative() {
                return Err("outcome fees must not be negative".into());
            }
            if t.evidence_requirements.is_empty() {
                return Err("an outcome term names its evidence requirements".into());
            }
        }
        if self.state == OutcomeContractState::Active && (self.customer_accepted_by.is_none() || self.customer_accepted_at.is_none()) {
            return Err("an active contract records customer acceptance".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum InvoiceState {
    Draft,
    PendingApproval,
    Approved,
    Disputed,
    Voided,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct InvoiceLine {
    pub description: String,
    pub fee_kind: FeeKind,
    pub basis: ValueBasis,
    pub quantity: Decimal,
    pub unit_price: Decimal,
    /// Exact `quantity * unit_price`, truncated toward zero to 6 decimals, as computed by the
    /// billing engine; [`InvoiceDraft::validate`] checks the totals add up.
    pub amount: Decimal,
    /// Evidence records backing an outcome-based line.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_refs: Vec<String>,
}

/// A draft invoice. Never a charge: issuing goes through approval and a simulated provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct InvoiceDraft {
    pub id: Uuid,
    pub tenant_id: TenantId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contract_id: Option<Uuid>,
    pub period_start: NaiveDate,
    /// Exclusive.
    pub period_end: NaiveDate,
    pub currency: String,
    pub lines: Vec<InvoiceLine>,
    pub total: Decimal,
    pub state: InvoiceState,
    /// Makes generation idempotent: one draft per key.
    pub idempotency_key: String,
    pub created_at: DateTime<Utc>,
}

impl InvoiceDraft {
    pub fn validate(&self) -> Result<(), String> {
        if !is_currency(&self.currency) {
            return Err("currency must be an ISO 4217 alphabetic code".into());
        }
        if self.period_end <= self.period_start {
            return Err("period_end must be after period_start".into());
        }
        let mut sum = Decimal::ZERO;
        for l in &self.lines {
            if l.basis == ValueBasis::Estimated {
                return Err("estimated value is never invoiced".into());
            }
            if l.fee_kind == FeeKind::OutcomeBased && l.evidence_refs.is_empty() {
                return Err("an outcome-based line cites evidence".into());
            }
            sum = sum.checked_add(l.amount).map_err(|e| e.to_string())?;
        }
        if sum != self.total {
            return Err(format!("total {} does not equal the sum of lines {sum}", self.total));
        }
        Ok(())
    }
}
