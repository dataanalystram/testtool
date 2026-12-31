//! The registry of deterministic formulas. A formula's id and version appear in every
//! explanation it produces; changing what a formula computes means a new version here.
//!
//! The formulas are bound to the object and link type names of the published customer-exposure
//! ontology ([`bind`]); every name the engine reads is in that one place.

use serde::Serialize;

use crate::label::Label;

/// Object and link type names the formulas read (the synthetic multi-system use case of M1).
pub mod bind {
    pub const CUSTOMER: &str = "customer";
    pub const CONTRACT: &str = "contract";
    pub const INVOICE: &str = "invoice";
    pub const PROJECT: &str = "project";
    pub const USAGE: &str = "product_usage";
    pub const TICKET: &str = "support_ticket";
    pub const RISK: &str = "risk";
    pub const CONTRACT_WITH: &str = "contract_with";
    pub const INVOICE_FOR: &str = "invoice_for";
    pub const DELIVERS: &str = "delivers";
    pub const DEPENDS_ON: &str = "depends_on";
    pub const USAGE_OF: &str = "usage_of";
    pub const TICKET_FOR: &str = "ticket_for";
    pub const TICKET_AFFECTS: &str = "ticket_affects";
    pub const RISK_ON: &str = "risk_on";
    /// Object types a full analysis reads.
    pub const TYPES: &[&str] = &[CUSTOMER, CONTRACT, INVOICE, PROJECT, USAGE, TICKET, RISK];
    /// Link types a full analysis follows.
    pub const LINKS: &[&str] = &[CONTRACT_WITH, INVOICE_FOR, DELIVERS, DEPENDS_ON, USAGE_OF, TICKET_FOR, TICKET_AFFECTS, RISK_ON];
}

/// Parameters of the version-1 formulas. They are deterministic heuristics, NOT calibrated
/// estimates; each explanation lists the ones it used.
pub mod params {
    /// A contract ending within this many days of `as_of` is in its renewal window.
    pub const RENEWAL_WINDOW_DAYS: i64 = 120;
    /// Health scores below this are "low health".
    pub const LOW_HEALTH_BELOW: i64 = 60;
    /// Utilisation (active / licensed users, basis points) below this is "low utilisation".
    pub const LOW_UTILISATION_BELOW_BP: i64 = 5_000;
    pub const W_RENEWAL_WINDOW: u32 = 25;
    pub const W_LOW_HEALTH: u32 = 25;
    pub const W_LOW_UTILISATION: u32 = 20;
    pub const W_SEVERE_TICKET: u32 = 15;
    pub const W_SEVERE_TICKET_MAX: u32 = 30;
    pub const W_DELIVERY_RISK: u32 = 20;
    pub const BAND_HIGH_FROM: u32 = 60;
    pub const BAND_MEDIUM_FROM: u32 = 30;
    /// Margin overrun assumption by project status (percent of contract value).
    pub const OVERRUN_PCT_DELAYED: u32 = 10;
    pub const OVERRUN_PCT_AT_RISK: u32 = 5;
    /// Extra overrun assumption when the customer has an open sev1 ticket (support cost).
    pub const OVERRUN_PCT_SEV1_SUPPORT: u32 = 5;
    /// Expansion signal: utilisation at or above (basis points) and health at or above.
    pub const EXPANSION_UTILISATION_FROM_BP: i64 = 7_000;
    pub const EXPANSION_HEALTH_FROM: i64 = 65;
    /// Maximum dependency hops followed from a delivering project (same ceiling as M1 traversal).
    pub const MAX_DEPENDENCY_HOPS: usize = 6;
}

/// One registered formula.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct FormulaInfo {
    pub id: &'static str,
    pub version: u32,
    pub label: Label,
    pub title: &'static str,
    pub definition: &'static str,
}

pub const OVERDUE_EXPOSURE: FormulaInfo = FormulaInfo {
    id: "F-EXP-OVERDUE",
    version: 1,
    label: Label::Derived,
    title: "Overdue exposure",
    definition: "Per customer and currency: sum of `amount` (minor units) of visible invoices with paid = false and days_overdue > 0, \
                 linked invoice -invoice_for-> contract -contract_with-> customer, active contracts only. Each invoice amount is a FACT; the sum is DERIVED.",
};

pub const CONTRACT_VALUE_AT_RISK: FormulaInfo = FormulaInfo {
    id: "F-EXP-CVAR",
    version: 1,
    label: Label::Inferred,
    title: "Contract value at risk",
    definition: "Per customer and currency: sum of `contract_value` of visible active contracts that meet rule R2 (ends within the renewal window \
                 and the customer's health score is below the threshold) or rule R3 (delivered by a project that is at_risk or delayed, \
                 directly or through depends_on). The rules are deterministic; their premise is a judgement, so the result is INFERRED.",
};

pub const REVENUE_CONCENTRATION: FormulaInfo = FormulaInfo {
    id: "F-REV-CONC",
    version: 1,
    label: Label::Derived,
    title: "Revenue concentration",
    definition: "Per currency over visible customers with a visible `arr`: total ARR, top customer share = floor(top * 10000 / total) bp, \
                 Herfindahl-Hirschman index = floor(sum(arr_i^2) * 10000 / total^2) bp. No currency conversion is applied.",
};

pub const RENEWAL_RISK: FormulaInfo = FormulaInfo {
    id: "F-RISK-RENEWAL",
    version: 1,
    label: Label::Inferred,
    title: "Renewal / churn risk signals",
    definition: "Per visible customer: points for renewal window (25), health below threshold (25), utilisation below threshold (20), \
                 open sev1/sev2 tickets (15 each, max 30) and delivery risk on an active contract (20); score = min(100, sum); \
                 band high >= 60, medium >= 30, else low. Predictions are listed separately and never change the score.",
};

pub const MARGIN_RISK: FormulaInfo = FormulaInfo {
    id: "F-RISK-MARGIN",
    version: 1,
    label: Label::Inferred,
    title: "Margin risk",
    definition: "Per visible active contract with at least one contributing at_risk / delayed project: overrun % = max over those projects \
                 (delayed 10, at_risk 5) + 5 when the customer has an open sev1 ticket; margin at risk = floor(contract_value * overrun% / 100) \
                 in the contract currency. The overrun percentages are documented heuristic parameters, not cost data.",
};

pub const EXPANSION_SIGNAL: FormulaInfo = FormulaInfo {
    id: "F-OPP-EXPANSION",
    version: 1,
    label: Label::Inferred,
    title: "Expansion signal",
    definition: "Per visible customer: latest utilisation >= 7000 bp and health score >= 65 and no open sev1/sev2 ticket.",
};

/// Every registered formula.
pub const ALL: &[FormulaInfo] =
    &[OVERDUE_EXPOSURE, CONTRACT_VALUE_AT_RISK, REVENUE_CONCENTRATION, RENEWAL_RISK, MARGIN_RISK, EXPANSION_SIGNAL];

#[cfg(test)]
mod tests {
    #[test]
    fn formula_ids_are_unique() {
        let mut ids: Vec<_> = super::ALL.iter().map(|f| f.id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), super::ALL.len());
    }
}
