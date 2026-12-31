//! `axiom.insight/v1`: the deterministic feed record. Insights are produced from an
//! [`Analysis`](crate::calc::Analysis) on read (never stored with a wider audience than the
//! caller who computed them), carry evidence references and the union of their inputs'
//! markings, and are the input contract for Outcomes (M6, workstream H) and the Home feed
//! (workstream J).

use std::collections::BTreeSet;

use chrono::NaiveDate;
use serde::Serialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::calc::{Analysis, Band, MoneyByCurrency};
use crate::explain::EvidenceRef;
use crate::formulas;
use crate::label::Label;

/// Schema identifier of the record.
pub const INSIGHT_SCHEMA: &str = "axiom.insight/v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InsightKind {
    Risk,
    Opportunity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Low,
    Medium,
    High,
}

/// The object an insight is about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SubjectRef {
    pub object_id: Uuid,
    pub object_type: String,
    pub name: String,
}

/// One feed item.
#[derive(Debug, Clone, Serialize)]
pub struct Insight {
    pub schema: &'static str,
    /// Stable for equal (category, subject, formula version, as_of): a feed can de-duplicate on it.
    pub id: String,
    pub kind: InsightKind,
    /// `financial_exposure`, `renewal_risk`, `margin_risk`, `revenue_concentration`, `expansion`.
    pub category: &'static str,
    pub severity: Severity,
    pub label: Label,
    pub title: String,
    pub summary: String,
    pub subject: SubjectRef,
    /// Amounts in minor units per currency (empty when the insight has none).
    pub amounts: MoneyByCurrency,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub score: Option<u32>,
    pub evidence: Vec<EvidenceRef>,
    pub related_objects: Vec<Uuid>,
    pub formula_id: &'static str,
    pub formula_version: u32,
    /// Union of the markings of every input: who may see this insight.
    pub markings: BTreeSet<String>,
    pub as_of: NaiveDate,
    /// Ontology action type a reviewer could start (validated by the action layer, not here).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suggested_action: Option<String>,
    pub synthetic: bool,
}

fn insight_id(category: &str, subject: Uuid, formula_id: &str, version: u32, as_of: NaiveDate) -> String {
    let mut h = Sha256::new();
    h.update(format!("{INSIGHT_SCHEMA}|{category}|{subject}|{formula_id}|{version}|{as_of}").as_bytes());
    format!("ins_{}", &hex::encode(h.finalize())[..32])
}

fn money_text(m: &MoneyByCurrency) -> String {
    m.iter().map(|(c, v)| format!("{v} {c}")).collect::<Vec<_>>().join(", ")
}

/// Derive the feed items of an analysis. `action` is the ontology action type to suggest for
/// exposure reviews when the published ontology defines one.
pub fn insights(a: &Analysis, action: Option<&str>) -> Vec<Insight> {
    let mut out = Vec::new();
    let base = |category: &'static str, kind, severity, label, subject: SubjectRef, f: formulas::FormulaInfo| Insight {
        schema: INSIGHT_SCHEMA,
        id: insight_id(category, subject.object_id, f.id, f.version, a.as_of),
        kind,
        category,
        severity,
        label,
        title: String::new(),
        summary: String::new(),
        subject,
        amounts: MoneyByCurrency::new(),
        score: None,
        evidence: Vec::new(),
        related_objects: Vec::new(),
        formula_id: f.id,
        formula_version: f.version,
        markings: BTreeSet::new(),
        as_of: a.as_of,
        suggested_action: None,
        synthetic: a.synthetic_data,
    };
    // An exposure entry with no affected contract only carries non-fact link annotations: it is
    // not a fact-based risk, so it does not become a feed item.
    for e in a.exposure.iter().filter(|e| !e.affected_contracts.is_empty()) {
        let has_overdue = e.overdue.value.values().any(|v| *v > 0);
        let has_cvar = e.contract_value_at_risk.value.values().any(|v| *v > 0);
        let severity = if has_overdue && has_cvar { Severity::High } else { Severity::Medium };
        let label = if has_cvar { Label::Inferred } else { Label::Derived };
        let mut i = base(
            "financial_exposure",
            InsightKind::Risk,
            severity,
            label,
            SubjectRef { object_id: e.customer_id, object_type: formulas::bind::CUSTOMER.into(), name: e.customer.clone() },
            formulas::CONTRACT_VALUE_AT_RISK,
        );
        i.title = format!("Financial exposure: {}", e.customer);
        i.summary = format!(
            "{} affected contract(s); overdue {}; contract value at risk {}",
            e.affected_contracts.len(),
            if has_overdue { money_text(&e.overdue.value) } else { "none visible".into() },
            if has_cvar { money_text(&e.contract_value_at_risk.value) } else { "none".into() },
        );
        // Amounts are reported per measure in the analysis; the feed shows the larger of the two
        // per currency so it never double counts overdue invoices on an at-risk contract.
        i.amounts = e
            .overdue
            .value
            .keys()
            .chain(e.contract_value_at_risk.value.keys())
            .map(|c| {
                let o = e.overdue.value.get(c).copied().unwrap_or(0);
                let k = e.contract_value_at_risk.value.get(c).copied().unwrap_or(0);
                (c.clone(), o.max(k))
            })
            .collect();
        i.evidence = e.evidence.clone();
        i.related_objects = e
            .affected_contracts
            .iter()
            .map(|k| k.contract_id)
            .chain(e.contributing_projects.iter().map(|p| p.project_id))
            .chain(e.overdue_invoices.iter().map(|v| v.invoice_id))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        i.markings = e.markings.clone();
        i.suggested_action = action.map(str::to_string);
        out.push(i);
    }
    for r in a.renewal.iter().filter(|r| r.band != Band::Low) {
        let mut i = base(
            "renewal_risk",
            InsightKind::Risk,
            if r.band == Band::High { Severity::High } else { Severity::Medium },
            Label::Inferred,
            SubjectRef { object_id: r.customer_id, object_type: formulas::bind::CUSTOMER.into(), name: r.customer.clone() },
            formulas::RENEWAL_RISK,
        );
        i.title = format!("Renewal risk {}: {}", if r.band == Band::High { "high" } else { "medium" }, r.customer);
        i.summary = r.signals.iter().map(|s| s.statement.clone()).collect::<Vec<_>>().join("; ");
        i.score = Some(r.score);
        i.evidence = r.explanation.evidence.clone();
        i.related_objects = r.signals.iter().flat_map(|s| s.object_ids.iter().copied()).collect::<BTreeSet<_>>().into_iter().collect();
        i.markings = r.markings.clone();
        out.push(i);
    }
    for m in &a.margin {
        let mut i = base(
            "margin_risk",
            InsightKind::Risk,
            if m.overrun_pct >= 10 { Severity::High } else { Severity::Medium },
            Label::Inferred,
            SubjectRef { object_id: m.contract_id, object_type: formulas::bind::CONTRACT.into(), name: m.contract.clone() },
            formulas::MARGIN_RISK,
        );
        i.title = format!("Margin risk: {} ({})", m.contract, m.customer);
        i.summary = format!("{}% overrun assumption on {} {}", m.overrun_pct, m.contract_value_minor, m.currency);
        i.amounts.insert(m.currency.clone(), m.margin_at_risk_minor);
        i.evidence = m.explanation.evidence.clone();
        i.related_objects = m.drivers.iter().flat_map(|d| d.object_ids.iter().copied()).collect::<BTreeSet<_>>().into_iter().collect();
        i.markings = m.markings.clone();
        out.push(i);
    }
    for c in a.concentration.by_currency.iter().filter(|c| c.customers > 1 && c.top_share_bp >= 5_000) {
        let mut i = base(
            "revenue_concentration",
            InsightKind::Risk,
            if c.top_share_bp >= 7_500 { Severity::High } else { Severity::Medium },
            Label::Derived,
            SubjectRef { object_id: c.top_customer_id, object_type: formulas::bind::CUSTOMER.into(), name: c.top_customer.clone() },
            formulas::REVENUE_CONCENTRATION,
        );
        i.title = format!("Revenue concentration in {}: {}", c.currency, c.top_customer);
        i.summary = format!("top customer {} bp of {} ARR; HHI {} bp over {} customers", c.top_share_bp, c.currency, c.hhi_bp, c.customers);
        i.amounts.insert(c.currency.clone(), c.total_arr_minor);
        i.evidence = c.explanation.evidence.clone();
        i.related_objects = c.explanation.object_ids().into_iter().collect();
        i.markings = c.markings.clone();
        out.push(i);
    }
    for x in &a.expansion {
        let mut i = base(
            "expansion",
            InsightKind::Opportunity,
            Severity::Medium,
            Label::Inferred,
            SubjectRef { object_id: x.customer_id, object_type: formulas::bind::CUSTOMER.into(), name: x.customer.clone() },
            formulas::EXPANSION_SIGNAL,
        );
        i.title = format!("Expansion candidate: {}", x.customer);
        i.summary = format!("utilisation {} bp, health {}", x.utilisation_bp, x.health_score);
        i.evidence = x.explanation.evidence.clone();
        i.related_objects = x.explanation.object_ids().into_iter().collect();
        i.markings = x.markings.clone();
        out.push(i);
    }
    out.sort_by(|a, b| {
        b.severity.cmp(&a.severity).then(a.category.cmp(b.category)).then(a.subject.name.cmp(&b.subject.name)).then(a.id.cmp(&b.id))
    });
    out
}
