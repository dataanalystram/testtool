//! Outcome contracts (`axiom.outcome_contract/v1`): commercial outcome-based pricing terms as
//! versioned definitions. A version is immutable once saved and becomes binding only when it is
//! approved by a human other than its author, with MFA (enforced by the application AND the
//! database). Fees are computed from the MEASURED improvement of the pinned outcome version, the
//! basis both parties agreed, never from an attributed (causal) estimate.

use serde::{Deserialize, Serialize};

use crate::money::{Decimal, MoneyError, currency_exponent};
use crate::spec::{Issue, OutcomeSpec, Window, valid_name};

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
    /// Fixed fee per billing period (whole minor units), added to the success share and capped
    /// together with it.
    #[serde(default)]
    pub base_fee: Decimal,
    pub success_fee: SuccessFee,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cap: Option<Decimal>,
    pub basis: Basis,
    /// The one billing period of this contract version: only observations and completed
    /// actions dated inside it form the contracted basis, and at most one live contracted entry
    /// is recorded for it.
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
        let exp = currency_exponent(&self.currency).unwrap_or(0);
        if self.base_fee.is_negative() || !self.base_fee.is_whole_in(exp) {
            is.push(Issue::new("base_fee", "must be a non-negative whole number of the currency's minor unit"));
        }
        if self.success_fee.rate.is_negative() || self.success_fee.rate > Decimal::from_int(1) {
            is.push(Issue::new("success_fee.rate", "must be 0..=1"));
        }
        if !self.success_fee.kpi_unit_value.is_positive() {
            is.push(Issue::new("success_fee.kpi_unit_value", "must be positive"));
        }
        if self.cap.is_some_and(|c| c.is_negative() || !c.is_whole_in(exp)) {
            is.push(Issue::new("cap", "must be a non-negative whole number of the currency's minor unit"));
        }
        if let Some(c) = self.cap
            && c < self.base_fee
        {
            is.push(Issue::new("cap", "must not be below base_fee"));
        }
        if self.billing_period.start > self.billing_period.end {
            is.push(Issue::new("billing_period", "start must not be after end"));
        }
        if is.is_empty() { Ok(()) } else { Err(is) }
    }

    /// Fee for one billing period on a measured improvement (KPI units):
    /// `base_fee + improvement * kpi_unit_value * rate` (the share only when the KPI improved),
    /// then the cap (at full precision), then truncation toward zero to the currency's minor
    /// unit. Because `base_fee` and `cap` are whole minor units (validated), the fee is always a
    /// whole number of minor units and never above the cap.
    pub fn fee_for(&self, improvement: Decimal) -> Result<Fee, MoneyError> {
        let exp = currency_exponent(&self.currency).ok_or_else(|| MoneyError::Currency(self.currency.chars().take(8).collect()))?;
        let share = if improvement.is_positive() {
            improvement.checked_mul(self.success_fee.kpi_unit_value)?.checked_mul(self.success_fee.rate)?
        } else {
            Decimal::ZERO
        };
        let uncapped = self.base_fee.checked_add(share)?;
        let (capped, cap_applied) = match self.cap {
            Some(cap) if uncapped > cap => (cap, true),
            _ => (uncapped, false),
        };
        Ok(Fee { base_fee: self.base_fee, success_share: share, uncapped, cap_applied, fee: capped.truncate_to(exp) })
    }

    /// Reconcile the contract with the outcome it pins: the outcome's name and version, and the
    /// currency. When the KPI unit declares a currency (`EUR` or `EUR_minor`), the contract must
    /// be in that same currency and `kpi_unit_value` must be the exact unit conversion (`1` for
    /// major units, `10^-exponent` for minor units): no exchange rate is ever applied. A KPI unit
    /// that names an unsupported currency is refused. For a non-monetary KPI (`days`, `count`)
    /// `kpi_unit_value` is the agreed price of one KPI unit (a commercial term).
    pub fn check_outcome(&self, outcome: &OutcomeSpec, outcome_version: i32) -> Result<(), Vec<Issue>> {
        let mut is = Vec::new();
        if self.outcome != outcome.name || self.outcome_version != outcome_version {
            is.push(Issue::new("outcome", "the contract does not pin this outcome version"));
        }
        match unit_currency(&outcome.unit) {
            UnitCurrency::None => {}
            UnitCurrency::Unsupported => is.push(Issue::new("currency", "the KPI unit names an unsupported currency")),
            UnitCurrency::Currency { code, minor } => {
                if code != self.currency {
                    is.push(Issue::new("currency", "the contract currency must equal the KPI unit currency; conversion is refused"));
                } else {
                    let exp = currency_exponent(&code).unwrap_or(0);
                    let expected = if minor { Decimal::from_raw(10_i128.pow(crate::money::SCALE - exp)) } else { Decimal::from_int(1) };
                    if self.success_fee.kpi_unit_value != expected {
                        is.push(Issue::new(
                            "success_fee.kpi_unit_value",
                            format!("for a KPI in {} it must be {expected} (unit conversion, never an exchange rate)", outcome.unit),
                        ));
                    }
                }
            }
        }
        if is.is_empty() { Ok(()) } else { Err(is) }
    }

    pub fn sha256(&self) -> String {
        crate::spec::sha256_json(self)
    }
}

/// The computation of one period's fee (kept in the ledger entry's basis).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Fee {
    pub base_fee: Decimal,
    /// improvement x kpi_unit_value x rate (zero when the KPI did not improve), full precision.
    pub success_share: Decimal,
    pub uncapped: Decimal,
    pub cap_applied: bool,
    /// What is billed: capped, then truncated to whole minor units.
    pub fee: Decimal,
}

/// The currency a KPI unit declares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnitCurrency {
    /// Not a monetary unit.
    None,
    /// Looks like a currency code (`XXX` / `XXX_minor`) that this milestone does not support.
    Unsupported,
    Currency {
        code: String,
        minor: bool,
    },
}

/// Read the currency a KPI unit declares: `EUR` (major units) or `EUR_minor` (minor units).
pub fn unit_currency(unit: &str) -> UnitCurrency {
    let (code, minor) = match unit.strip_suffix("_minor") {
        Some(c) => (c, true),
        None => (unit, false),
    };
    if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_uppercase()) {
        return UnitCurrency::None;
    }
    if currency_exponent(code).is_none() {
        return UnitCurrency::Unsupported;
    }
    UnitCurrency::Currency { code: code.to_string(), minor }
}
