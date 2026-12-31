//! Outcome contracts (`axiom.outcome_contract/v1`): commercial outcome-based pricing terms as
//! versioned definitions. A version is immutable once saved and becomes binding only when it is
//! approved by a human other than its author, with MFA (enforced by the application AND the
//! database). Fees are computed from the MEASURED improvement of the pinned outcome version, the
//! basis both parties agreed, never from an attributed (causal) estimate.

use serde::{Deserialize, Serialize};

use crate::money::{Decimal, MoneyError, currency_exponent};
use crate::spec::{Issue, Window, valid_name};

pub const CONTRACT_SCHEMA: &str = "axiom.outcome_contract/v1";
pub const MAX_CONTRACT_BYTES: usize = 32 * 1024;

/// The only basis in v1: the measured KPI improvement (before/after observations).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Basis {
    MeasuredImprovement,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SuccessFee {
    /// Share of the improvement's value billed (0..=1).
    pub rate: Decimal,
    /// Currency major units per KPI unit (for a KPI in EUR minor units: `0.01`).
    pub kpi_unit_value: Decimal,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutcomeContractSpec {
    pub format: String,
    pub name: String,
    pub title: String,
    pub outcome: String,
    pub outcome_version: i32,
    pub currency: String,
    #[serde(default)]
    pub base_fee: Decimal,
    pub success_fee: SuccessFee,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cap: Option<Decimal>,
    pub basis: Basis,
    pub billing_period: Window,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub terms: String,
}

impl OutcomeContractSpec {
    pub fn parse_json(bytes: &[u8]) -> Result<OutcomeContractSpec, Vec<Issue>> {
        if bytes.len() > MAX_CONTRACT_BYTES {
            return Err(vec![Issue::new("$", format!("contract larger than {MAX_CONTRACT_BYTES} bytes"))]);
        }
        let c: OutcomeContractSpec = serde_json::from_slice(bytes).map_err(|e| vec![Issue::new("$", e.to_string())])?;
        c.validate()?;
        Ok(c)
    }

    pub fn validate(&self) -> Result<(), Vec<Issue>> {
        let mut is = Vec::new();
        if self.format != CONTRACT_SCHEMA {
            is.push(Issue::new("format", format!("must be {CONTRACT_SCHEMA}")));
        }
        if !valid_name(&self.name) {
            is.push(Issue::new("name", "must match ^[a-z][a-z0-9_]{0,62}$"));
        }
        if !valid_name(&self.outcome) || self.outcome_version < 1 {
            is.push(Issue::new("outcome", "must name an outcome and pin a version >= 1"));
        }
        let n = self.title.chars().count();
        if n == 0 || n > 200 || self.title.chars().any(char::is_control) {
            is.push(Issue::new("title", "1..=200 printable characters"));
        }
        if self.terms.chars().count() > 4000 {
            is.push(Issue::new("terms", "at most 4000 characters"));
        }
        if currency_exponent(&self.currency).is_none() {
            is.push(Issue::new("currency", "unsupported currency"));
        }
        if self.base_fee.is_negative() {
            is.push(Issue::new("base_fee", "must not be negative"));
        }
        if self.success_fee.rate.is_negative() || self.success_fee.rate > Decimal::from_int(1) {
            is.push(Issue::new("success_fee.rate", "must be 0..=1"));
        }
        if !self.success_fee.kpi_unit_value.is_positive() {
            is.push(Issue::new("success_fee.kpi_unit_value", "must be positive"));
        }
        if self.cap.is_some_and(|c| c.is_negative()) {
            is.push(Issue::new("cap", "must not be negative"));
        }
        if self.billing_period.start > self.billing_period.end {
            is.push(Issue::new("billing_period", "start must not be after end"));
        }
        if is.is_empty() { Ok(()) } else { Err(is) }
    }

    /// Success fee for a measured improvement (KPI units): improvement * kpi_unit_value * rate,
    /// truncated to the currency's minor unit, capped. No improvement, no fee.
    pub fn success_fee_for(&self, improvement: Decimal) -> Result<Decimal, MoneyError> {
        if !improvement.is_positive() {
            return Ok(Decimal::ZERO);
        }
        let value = improvement.checked_mul(self.success_fee.kpi_unit_value)?;
        let fee = value.checked_mul(self.success_fee.rate)?.truncate_to(currency_exponent(&self.currency).unwrap_or(0));
        Ok(match self.cap {
            Some(cap) => fee.min(cap),
            None => fee,
        })
    }

    pub fn sha256(&self) -> String {
        crate::spec::sha256_json(self)
    }
}
