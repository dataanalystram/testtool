//! Value realisation ledger: append-only, per tenant, money as exact decimals with a currency,
//! markings = union of every input, immutable once certified; a correction is a new entry
//! (an exact reversal), never an edit.
//!
//! Entry kinds:
//! * `contracted` - base fee + success fee of an APPROVED contract on the MEASURED improvement
//!   inside the contract's billing period; label = the measurement's label (DERIVED when both
//!   observations are FACT/DERIVED). At most one live (non-reversed) entry per contract version
//!   (= per billing period) and one per outcome version for `estimated` (database-enforced).
//! * `estimated` - attributed improvement x the outcome's value assumption: an estimate built on
//!   a causal claim and an assumption, always INFERRED (or weaker).
//! * `reversal` - the exact negation of an earlier entry (same currency, label, markings).
//!
//! Totals are reported per currency in three separate buckets: fact-based certified,
//! fact-based not yet certified, and estimated (INFERRED / PREDICTED). Estimates are never added
//! to a fact-based bucket.

use std::collections::{BTreeMap, BTreeSet};

use axiom_authorization::Classification;
use axiom_intelligence::Label;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::attribution::Attribution;
use crate::contract::OutcomeContractSpec;
use crate::money::{Decimal, MoneyError, currency_exponent};
use crate::spec::OutcomeSpec;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    Contracted,
    Estimated,
    Reversal,
}

impl EntryKind {
    pub fn as_str(self) -> &'static str {
        match self {
            EntryKind::Contracted => "contracted",
            EntryKind::Estimated => "estimated",
            EntryKind::Reversal => "reversal",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "contracted" => Some(EntryKind::Contracted),
            "estimated" => Some(EntryKind::Estimated),
            "reversal" => Some(EntryKind::Reversal),
            _ => None,
        }
    }
}

/// What a new entry will hold (computed; the store adds id, sequence, author and time).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct EntryDraft {
    pub kind: EntryKind,
    pub outcome: String,
    pub outcome_version: i32,
    pub contract: Option<(String, i32)>,
    pub currency: String,
    pub amount: Decimal,
    pub label: Label,
    /// The computation behind the amount (attribution report / reversed entry id).
    pub basis: serde_json::Value,
    pub evidence: Vec<Uuid>,
    pub markings: BTreeSet<String>,
    pub clearance: Classification,
    pub reverses: Option<Uuid>,
}

/// A stored entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LedgerEntry {
    pub id: Uuid,
    pub seq: i64,
    pub kind: EntryKind,
    pub outcome: String,
    pub outcome_version: i32,
    pub contract: Option<String>,
    pub contract_version: Option<i32>,
    pub currency: String,
    pub amount: Decimal,
    pub label: Label,
    pub basis: serde_json::Value,
    pub evidence: Vec<Uuid>,
    pub markings: BTreeSet<String>,
    pub clearance: Classification,
    pub reverses: Option<Uuid>,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub certified: bool,
    pub certified_by: Option<String>,
    pub certified_at: Option<DateTime<Utc>>,
}

/// Why an entry cannot be drafted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LedgerError {
    #[error("nothing to record: {0}")]
    NothingToRecord(String),
    #[error("the contract does not cover this outcome version")]
    ContractMismatch,
    #[error("the outcome has no value assumption")]
    NoValueAssumption,
    #[error("the contract terms do not reconcile with the outcome: {0}")]
    Terms(String),
    #[error("a measured point is not an exact value (floating-point metric output); contracted fees need exact integer KPI values")]
    Inexact,
    #[error(transparent)]
    Money(#[from] MoneyError),
}

/// The contracted fee entry of one billing period: `base_fee + rate x measured improvement x
/// kpi_unit_value`, capped, in whole minor units (see [`OutcomeContractSpec::fee_for`]).
///
/// `a` MUST be the attribution computed from the reader-visible observations and attested
/// actions dated inside `contract.billing_period` (the store does that). Refused when the
/// contract does not reconcile with the outcome (version, currency), when no measured
/// before/after pair exists in the period, or when a measured point is not exact (a
/// floating-point M4 value never becomes a billed amount).
pub fn contracted(
    spec: &OutcomeSpec,
    outcome_version: i32,
    contract: &OutcomeContractSpec,
    contract_version: i32,
    a: &Attribution,
) -> Result<EntryDraft, LedgerError> {
    if contract.outcome != spec.name || contract.outcome_version != outcome_version {
        return Err(LedgerError::ContractMismatch);
    }
    contract
        .check_outcome(spec, outcome_version)
        .map_err(|is| LedgerError::Terms(is.iter().map(|i| format!("{}: {}", i.path, i.message)).collect::<Vec<_>>().join("; ")))?;
    let (Some(m), Some(label)) = (a.measured_improvement, a.measured_label) else {
        return Err(LedgerError::NothingToRecord("no measured before/after pair is visible inside the billing period".into()));
    };
    if a.measured_exact != Some(true) {
        return Err(LedgerError::Inexact);
    }
    let fee = contract.fee_for(m)?;
    if !fee.fee.is_positive() {
        return Err(LedgerError::NothingToRecord("the contracted fee for this period is zero".into()));
    }
    Ok(EntryDraft {
        kind: EntryKind::Contracted,
        outcome: spec.name.clone(),
        outcome_version,
        contract: Some((contract.name.clone(), contract_version)),
        currency: contract.currency.clone(),
        amount: fee.fee,
        label,
        basis: serde_json::json!({
            "basis": "measured_improvement",
            "billing_period": contract.billing_period,
            "measured_improvement": m,
            "kpi_unit_value": contract.success_fee.kpi_unit_value,
            "rate": contract.success_fee.rate,
            "base_fee": contract.base_fee,
            "cap": contract.cap,
            "fee": fee,
            "attribution": a,
        }),
        evidence: a.evidence.clone(),
        markings: a.markings.clone(),
        clearance: a.clearance,
        reverses: None,
    })
}

/// An estimated-value entry from the attributed improvement and the value assumption.
pub fn estimated(spec: &OutcomeSpec, outcome_version: i32, a: &Attribution) -> Result<EntryDraft, LedgerError> {
    let v = spec.value_assumption.as_ref().ok_or(LedgerError::NoValueAssumption)?;
    let (Some(attr), Some(label)) = (a.attributed_improvement, a.attributed_label) else {
        return Err(LedgerError::NothingToRecord("no attributed improvement is visible".into()));
    };
    if !attr.is_positive() {
        return Err(LedgerError::NothingToRecord("nothing was attributed".into()));
    }
    let amount = attr.checked_mul(v.per_unit)?.truncate_to(currency_exponent(&v.currency).unwrap_or(0));
    if !amount.is_positive() {
        return Err(LedgerError::NothingToRecord("the estimated value is zero".into()));
    }
    Ok(EntryDraft {
        kind: EntryKind::Estimated,
        outcome: spec.name.clone(),
        outcome_version,
        contract: None,
        currency: v.currency.clone(),
        amount,
        label: label.weakest(Label::Inferred),
        basis: serde_json::json!({
            "basis": "attributed_improvement_x_value_assumption",
            "attributed_improvement": attr,
            "per_unit": v.per_unit,
            "rationale": v.rationale,
            "attribution": a,
        }),
        evidence: a.evidence.clone(),
        markings: a.markings.clone(),
        clearance: a.clearance,
        reverses: None,
    })
}

/// The exact reversal of an entry (same currency, label, markings, clearance).
pub fn reversal(e: &LedgerEntry, reason: &str) -> Result<EntryDraft, LedgerError> {
    if e.kind == EntryKind::Reversal {
        return Err(LedgerError::NothingToRecord("a reversal is not reversed; record a new entry instead".into()));
    }
    Ok(EntryDraft {
        kind: EntryKind::Reversal,
        outcome: e.outcome.clone(),
        outcome_version: e.outcome_version,
        contract: e.contract.clone().zip(e.contract_version),
        currency: e.currency.clone(),
        amount: e.amount.checked_neg()?,
        label: e.label,
        basis: serde_json::json!({"reverses": e.id, "reason": reason}),
        evidence: e.evidence.clone(),
        markings: e.markings.clone(),
        clearance: e.clearance,
        reverses: Some(e.id),
    })
}

/// Totals of one currency.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct CurrencyTotals {
    pub fact_certified: Decimal,
    pub fact_uncertified: Decimal,
    pub estimated: Decimal,
    pub entries: usize,
}

/// Sum entries per currency into separate buckets (checked arithmetic).
pub fn totals<'a>(entries: impl IntoIterator<Item = &'a LedgerEntry>) -> Result<BTreeMap<String, CurrencyTotals>, MoneyError> {
    let mut out: BTreeMap<String, CurrencyTotals> = BTreeMap::new();
    for e in entries {
        let t = out.entry(e.currency.clone()).or_default();
        t.entries += 1;
        let bucket = match (e.label, e.certified) {
            (Label::Fact | Label::Derived, true) => &mut t.fact_certified,
            (Label::Fact | Label::Derived, false) => &mut t.fact_uncertified,
            _ => &mut t.estimated,
        };
        *bucket = bucket.checked_add(e.amount)?;
    }
    Ok(out)
}

/// An in-memory append-only ledger with the same rules as the PostgreSQL one (used by the
/// property tests and as the reference model). It has no method that edits or removes an entry.
#[derive(Debug, Default, Clone)]
pub struct MemLedger {
    entries: Vec<LedgerEntry>,
}

/// Why a ledger operation was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LedgerRefusal {
    #[error("not found")]
    NotFound,
    #[error("separation of duties: the author cannot certify their own entry")]
    SelfCertification,
    #[error("certification requires multi-factor authentication")]
    MfaRequired,
    #[error("already certified")]
    AlreadyCertified,
}

impl MemLedger {
    pub fn entries(&self) -> &[LedgerEntry] {
        &self.entries
    }

    pub fn append(&mut self, d: &EntryDraft, author: &str, at: DateTime<Utc>) -> &LedgerEntry {
        let seq = i64::try_from(self.entries.len()).unwrap_or(i64::MAX).saturating_add(1);
        self.entries.push(LedgerEntry {
            id: Uuid::from_u128(u128::try_from(seq).unwrap_or(0)),
            seq,
            kind: d.kind,
            outcome: d.outcome.clone(),
            outcome_version: d.outcome_version,
            contract: d.contract.as_ref().map(|c| c.0.clone()),
            contract_version: d.contract.as_ref().map(|c| c.1),
            currency: d.currency.clone(),
            amount: d.amount,
            label: d.label,
            basis: d.basis.clone(),
            evidence: d.evidence.clone(),
            markings: d.markings.clone(),
            clearance: d.clearance,
            reverses: d.reverses,
            created_by: author.to_string(),
            created_at: at,
            certified: false,
            certified_by: None,
            certified_at: None,
        });
        &self.entries[self.entries.len() - 1]
    }

    /// Certify once, by someone other than the author, with MFA.
    pub fn certify(&mut self, id: Uuid, actor: &str, mfa: bool, at: DateTime<Utc>) -> Result<(), LedgerRefusal> {
        let e = self.entries.iter_mut().find(|e| e.id == id).ok_or(LedgerRefusal::NotFound)?;
        if !mfa {
            return Err(LedgerRefusal::MfaRequired);
        }
        if e.created_by == actor {
            return Err(LedgerRefusal::SelfCertification);
        }
        if e.certified {
            return Err(LedgerRefusal::AlreadyCertified);
        }
        e.certified = true;
        e.certified_by = Some(actor.to_string());
        e.certified_at = Some(at);
        Ok(())
    }
}
