//! Deterministic calculations over the secure snapshot.
//!
//! Every function reads only [`Snapshot`] (visible objects, visible property values, links whose
//! two endpoints are visible). Iteration is in id order and every map is a `BTreeMap`, so equal
//! snapshots give byte-equal results. Money is integer minor units per currency (no floats, no
//! currency conversion); sums are checked and fail with [`IntelError::Overflow`] instead of
//! wrapping.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use axiom_ontology::{LinkRecord, OntologyDefinition, SecurityContext, VisibleObject};
use chrono::{Duration, NaiveDate};
use serde::Serialize;
use serde_json::json;
use uuid::Uuid;

use crate::IntelError;
use crate::explain::{EvidenceRef, Explanation, InputRef};
use crate::formulas::{self, bind, params};
use crate::label::Label;
use crate::model::{CustomerFeatures, Prediction, PredictionModel};
use crate::snapshot::{Props, Snapshot};

/// Amounts in minor units, per ISO 4217 currency.
pub type MoneyByCurrency = BTreeMap<String, i64>;

fn add_money(m: &mut MoneyByCurrency, currency: &str, amount: i64, what: &str) -> Result<(), IntelError> {
    let e = m.entry(currency.to_string()).or_insert(0);
    *e = e.checked_add(amount).ok_or_else(|| IntelError::Overflow(what.to_string()))?;
    Ok(())
}

/// The evaluation context: the caller's snapshot, security context (for derived markings), the
/// published definition and the business date the rules are evaluated at.
#[derive(Debug, Clone, Copy)]
pub struct Ctx<'a> {
    pub snap: &'a Snapshot,
    pub sec: &'a SecurityContext,
    pub def: Option<&'a OntologyDefinition>,
    pub as_of: NaiveDate,
}

impl Ctx<'_> {
    /// Markings a result derived from `ids` must carry: the union of the markings of every input
    /// object and of every visible property / value it holds (M1 `derived_markings`).
    pub fn markings(&self, ids: &BTreeSet<Uuid>) -> BTreeSet<String> {
        self.sec.derived_markings(ids.iter().filter_map(|i| self.snap.get(*i)), self.def)
    }
}

/// A value with its label, markings and explanation.
#[derive(Debug, Clone, Serialize)]
pub struct Measured<T> {
    pub value: T,
    pub label: Label,
    pub markings: BTreeSet<String>,
    pub explanation: Explanation,
}

/// A rule outcome cited by a result.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Finding {
    pub rule: String,
    pub label: Label,
    pub statement: String,
    pub object_ids: Vec<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f64>,
}

fn input(o: &VisibleObject, property: Option<&str>, label: Label) -> InputRef {
    InputRef {
        object_id: o.object.id,
        object_type: o.object.object_type.clone(),
        property: property.map(str::to_string),
        value: property.and_then(|p| o.prop(p).cloned()),
        label,
    }
}

// ---------------------------------------------------------------------------------------------
// Link assertions and read tracking
// ---------------------------------------------------------------------------------------------

/// A structural link (contract_with, invoice_for, ticket_for, usage_of, delivers, depends_on) that
/// the engine saw but did NOT follow, because its M1 assertion level is not `fact`. It is
/// reported separately, labelled INFERRED or PREDICTED, and never contributes to an amount, a
/// score, a model feature or the label of a FACT / DERIVED result.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct LinkAnnotation {
    pub link_id: Uuid,
    pub link_type: String,
    pub label: Label,
    pub source_id: Uuid,
    pub target_id: Uuid,
    pub statement: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f64>,
}

/// Whether a structural link may feed amounts, scores and features. Only `fact` links do: an
/// `inferred` or `predicted` link (or an unknown assertion level) is reported as a
/// [`LinkAnnotation`] instead, so FACT / DERIVED totals are computed from fact links only and
/// predictions never reach an amount or a score.
pub fn counts(l: &LinkRecord) -> bool {
    l.assertion == "fact"
}

/// Everything one calculation READ: the id of every object examined (including objects that
/// were checked and scored 0, objects that only fed a feature, and both endpoints of every
/// non-fact link seen), so the result's markings are the union over all of them; and the
/// non-fact links seen.
#[derive(Debug, Clone, Default)]
pub struct Reads {
    pub ids: BTreeSet<Uuid>,
    pub notes: Vec<LinkAnnotation>,
}

impl Reads {
    fn with(id: Uuid) -> Reads {
        Reads { ids: BTreeSet::from([id]), notes: Vec::new() }
    }

    fn note(&mut self, l: &LinkRecord, src: &VisibleObject, tgt: &VisibleObject) {
        self.ids.insert(src.object.id);
        self.ids.insert(tgt.object.id);
        let label = Label::of_assertion(&l.assertion).weakest(Label::Inferred);
        self.notes.push(LinkAnnotation {
            link_id: l.id,
            link_type: l.link_type.clone(),
            label,
            source_id: src.object.id,
            target_id: tgt.object.id,
            statement: format!(
                "{} link {} -> {} is {}: reported separately, not counted in any total or score",
                l.link_type,
                src.name(),
                tgt.name(),
                label.as_str()
            ),
            confidence: l.confidence,
        });
    }

    fn merge(&mut self, other: &Reads) {
        self.ids.extend(other.ids.iter().copied());
        self.notes.extend(other.notes.iter().cloned());
    }

    /// The non-fact links seen, once each, in link-id order.
    fn annotations(&self) -> Vec<LinkAnnotation> {
        let mut n = self.notes.clone();
        n.sort_by_key(|a| a.link_id);
        n.dedup_by_key(|a| a.link_id);
        n
    }
}

/// Fact-linked sources of `link_type` into `id`. Every source is recorded as read; non-fact links
/// become annotations and are not returned.
fn fact_incoming<'a>(snap: &'a Snapshot, id: Uuid, link_type: &str, r: &mut Reads) -> Vec<(&'a LinkRecord, &'a VisibleObject)> {
    let Some(target) = snap.get(id) else { return Vec::new() };
    let mut out = Vec::new();
    for (l, o) in snap.incoming(id, link_type) {
        r.ids.insert(o.object.id);
        if counts(l) {
            out.push((l, o));
        } else {
            r.note(l, o, target);
        }
    }
    out
}

/// Fact-linked targets of `link_type` out of `id` (see [`fact_incoming`]).
fn fact_outgoing<'a>(snap: &'a Snapshot, id: Uuid, link_type: &str, r: &mut Reads) -> Vec<(&'a LinkRecord, &'a VisibleObject)> {
    let Some(source) = snap.get(id) else { return Vec::new() };
    let mut out = Vec::new();
    for (l, o) in snap.outgoing(id, link_type) {
        r.ids.insert(o.object.id);
        if counts(l) {
            out.push((l, o));
        } else {
            r.note(l, source, o);
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Delivery dependencies (shared by exposure, renewal and margin risk)
// ---------------------------------------------------------------------------------------------

/// A project that contributes delivery risk to a contract.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ProjectContribution {
    pub project_id: Uuid,
    pub project: String,
    pub status: String,
    pub contract_id: Uuid,
    /// Project ids from the delivering project to this one (length 1 = delivers directly).
    pub via: Vec<Uuid>,
    /// Links traversed (delivers, then depends_on hops).
    pub link_ids: Vec<Uuid>,
    /// Assertion of the chain: always FACT, because only fact delivers / depends_on links are
    /// followed (non-fact ones are reported as [`LinkAnnotation`]s).
    pub label: Label,
    /// Support tickets inferred to affect this project.
    pub linked_tickets: Vec<Finding>,
}

fn is_risky_status(s: &str) -> bool {
    s == "at_risk" || s == "delayed"
}

/// Projects delivering `contract` that are at_risk / delayed, directly or through depends_on
/// (breadth-first, visible FACT links only, at most [`params::MAX_DEPENDENCY_HOPS`] hops). Every
/// project visited and every ticket examined is recorded in `r`; non-fact delivers / depends_on
/// links are recorded as annotations and not followed.
pub fn delivery_risks(snap: &Snapshot, contract: Uuid, r: &mut Reads) -> Vec<ProjectContribution> {
    struct Step {
        id: Uuid,
        via: Vec<Uuid>,
        links: Vec<Uuid>,
        label: Label,
    }
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let mut queue: VecDeque<Step> = fact_incoming(snap, contract, bind::DELIVERS, r)
        .into_iter()
        .filter(|(_, p)| p.object.object_type == bind::PROJECT)
        .map(|(l, p)| Step { id: p.object.id, via: vec![p.object.id], links: vec![l.id], label: Label::Fact })
        .collect();
    while let Some(step) = queue.pop_front() {
        if !seen.insert(step.id) {
            continue;
        }
        let Some(p) = snap.get(step.id) else { continue };
        r.ids.insert(step.id);
        let status = p.str_prop("status").unwrap_or_default().to_string();
        if is_risky_status(&status) {
            let linked_tickets = snap
                .incoming(step.id, bind::TICKET_AFFECTS)
                .inspect(|(_, t)| {
                    r.ids.insert(t.object.id);
                })
                .map(|(l, t)| Finding {
                    rule: "TA-1".into(),
                    label: Label::of_assertion(&l.assertion).weakest(Label::Inferred),
                    statement: format!("support ticket {} is linked to project {}", t.name(), p.name()),
                    object_ids: vec![t.object.id, step.id],
                    confidence: l.confidence,
                })
                .collect();
            out.push(ProjectContribution {
                project_id: step.id,
                project: p.name(),
                status,
                contract_id: contract,
                via: step.via.clone(),
                link_ids: step.links.clone(),
                label: step.label,
                linked_tickets,
            });
        }
        if step.via.len() > params::MAX_DEPENDENCY_HOPS {
            continue;
        }
        for (l, dep) in fact_outgoing(snap, step.id, bind::DEPENDS_ON, r) {
            if seen.contains(&dep.object.id) {
                continue;
            }
            let mut via = step.via.clone();
            via.push(dep.object.id);
            let mut links = step.links.clone();
            links.push(l.id);
            queue.push_back(Step { id: dep.object.id, via, links, label: step.label });
        }
    }
    out
}

/// Active contracts joined to `customer` by a FACT contract_with link (every contract examined is
/// recorded in `r`).
fn active_contracts<'a>(snap: &'a Snapshot, customer: Uuid, r: &mut Reads) -> Vec<&'a VisibleObject> {
    fact_incoming(snap, customer, bind::CONTRACT_WITH, r)
        .into_iter()
        .map(|(_, k)| k)
        .filter(|k| k.object.object_type == bind::CONTRACT && k.str_prop("status") == Some("active"))
        .collect()
}

/// Open sev1 / sev2 tickets joined by a FACT ticket_for link (every ticket examined is recorded).
fn open_severe_tickets<'a>(snap: &'a Snapshot, customer: Uuid, r: &mut Reads) -> Vec<&'a VisibleObject> {
    fact_incoming(snap, customer, bind::TICKET_FOR, r)
        .into_iter()
        .map(|(_, t)| t)
        .filter(|t| t.str_prop("status") == Some("open") && matches!(t.str_prop("severity"), Some("sev1") | Some("sev2")))
        .collect()
}

/// Latest visible usage record joined by a FACT usage_of link (greatest period, then smallest id)
/// and its utilisation in bp. Every usage record compared is recorded in `r`.
fn latest_utilisation<'a>(snap: &'a Snapshot, customer: Uuid, r: &mut Reads) -> Option<(&'a VisibleObject, i64)> {
    let mut usages: Vec<&VisibleObject> = fact_incoming(snap, customer, bind::USAGE_OF, r).into_iter().map(|(_, u)| u).collect();
    usages.sort_by(|a, b| b.date_prop("period").cmp(&a.date_prop("period")).then(a.object.id.cmp(&b.object.id)));
    let u = usages.into_iter().next()?;
    let active = u.int_prop("active_users")?;
    let licensed = u.int_prop("licensed_users").filter(|l| *l > 0)?;
    let bp = i64::try_from(i128::from(active) * 10_000 / i128::from(licensed)).ok()?;
    Some((u, bp))
}

// ---------------------------------------------------------------------------------------------
// Financial exposure
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct OverdueInvoice {
    pub invoice_id: Uuid,
    pub invoice: String,
    pub contract_id: Uuid,
    pub amount_minor: i64,
    pub currency: String,
    pub days_overdue: i64,
    pub label: Label,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<EvidenceRef>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ContractRisk {
    pub contract_id: Uuid,
    pub contract: String,
    pub customer_id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub currency: Option<String>,
    /// None when withheld from the caller (then not added to any total).
    pub contract_value_minor: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_date: Option<NaiveDate>,
    pub reasons: Vec<Finding>,
    pub label: Label,
}

#[derive(Debug, Clone, Serialize)]
pub struct CustomerExposure {
    pub customer_id: Uuid,
    pub customer: String,
    /// F-EXP-OVERDUE (DERIVED from FACT invoice amounts).
    pub overdue: Measured<MoneyByCurrency>,
    /// F-EXP-CVAR (INFERRED).
    pub contract_value_at_risk: Measured<MoneyByCurrency>,
    pub overdue_invoices: Vec<OverdueInvoice>,
    pub affected_contracts: Vec<ContractRisk>,
    pub contributing_projects: Vec<ProjectContribution>,
    pub evidence: Vec<EvidenceRef>,
    /// Union of the markings of every input (the result is at least as sensitive as its inputs).
    pub markings: BTreeSet<String>,
    /// Visible inputs that could not be used because a needed value is withheld or missing.
    pub incomplete_inputs: Vec<String>,
    /// Inferred / predicted structural links seen and NOT counted (labelled, reported separately).
    pub non_fact_links: Vec<LinkAnnotation>,
}

/// Financial exposure per visible customer: customers with at least one affected contract, plus
/// customers where a non-fact link was seen (zero totals, annotations only). Only FACT
/// contract_with / invoice_for / delivers / depends_on links feed the totals.
pub fn financial_exposure(ctx: &Ctx<'_>) -> Result<Vec<CustomerExposure>, IntelError> {
    let snap = ctx.snap;
    let mut out = Vec::new();
    for c in snap.of_type(bind::CUSTOMER) {
        let health = c.int_prop("health_score");
        let mut overdue = MoneyByCurrency::new();
        let mut cvar = MoneyByCurrency::new();
        let mut ov_exp = Explanation::new(formulas::OVERDUE_EXPOSURE.id, formulas::OVERDUE_EXPOSURE.version, Label::Derived, "");
        let mut cv_exp =
            Explanation::new(formulas::CONTRACT_VALUE_AT_RISK.id, formulas::CONTRACT_VALUE_AT_RISK.version, Label::Inferred, "")
                .param("renewal_window_days", params::RENEWAL_WINDOW_DAYS)
                .param("low_health_below", params::LOW_HEALTH_BELOW);
        let mut invoices = Vec::new();
        let mut affected = Vec::new();
        let mut projects = Vec::new();
        let mut incomplete = Vec::new();
        // Everything each measure reads (markings = union over all of it).
        let mut ov = Reads::with(c.object.id);
        let mut cv = Reads::with(c.object.id);
        let contracts = active_contracts(snap, c.object.id, &mut ov);
        cv.merge(&ov);
        for k in contracts {
            let mut reasons = Vec::new();
            let link_to_customer: Vec<Uuid> = snap
                .outgoing(k.object.id, bind::CONTRACT_WITH)
                .filter(|(l, x)| x.object.id == c.object.id && counts(l))
                .map(|(l, _)| l.id)
                .collect();
            // R1: overdue invoices (FACT amounts over FACT invoice_for links).
            for (l, inv) in fact_incoming(snap, k.object.id, bind::INVOICE_FOR, &mut ov) {
                let paid = inv.bool_prop("paid");
                let days = inv.int_prop("days_overdue");
                let (Some(paid), Some(days)) = (paid, days) else {
                    incomplete.push(format!("invoice {}: paid / days_overdue not visible", inv.object.id));
                    continue;
                };
                if paid || days <= 0 {
                    continue;
                }
                let (Some(amount), Some(cur)) = (inv.int_prop("amount"), inv.str_prop("currency")) else {
                    incomplete.push(format!("invoice {}: amount / currency not visible", inv.object.id));
                    continue;
                };
                add_money(&mut overdue, cur, amount, "overdue exposure")?;
                ov_exp.inputs.push(input(inv, Some("amount"), Label::Fact));
                ov_exp.inputs.push(input(inv, Some("days_overdue"), Label::Fact));
                ov_exp.link_ids.push(l.id);
                ov_exp.link_ids.extend(link_to_customer.iter().copied());
                ov_exp.evidence.extend(inv.evidence_ref());
                invoices.push(OverdueInvoice {
                    invoice_id: inv.object.id,
                    invoice: inv.name(),
                    contract_id: k.object.id,
                    amount_minor: amount,
                    currency: cur.to_string(),
                    days_overdue: days,
                    label: Label::Fact,
                    evidence: inv.evidence_ref(),
                });
                reasons.push(Finding {
                    rule: "R1".into(),
                    label: Label::Fact,
                    statement: format!("{} unpaid, {days} days overdue: {amount} {cur} (minor units)", inv.name()),
                    object_ids: vec![inv.object.id, k.object.id],
                    confidence: None,
                });
            }
            // R2: renewal window and low health.
            let end = k.date_prop("end_date");
            let mut at_risk = false;
            if let (Some(end), Some(h)) = (end, health)
                && end >= ctx.as_of
                && end <= ctx.as_of + Duration::days(params::RENEWAL_WINDOW_DAYS)
                && h < params::LOW_HEALTH_BELOW
            {
                at_risk = true;
                cv_exp.inputs.push(input(k, Some("end_date"), Label::Fact));
                cv_exp.inputs.push(input(c, Some("health_score"), Label::Fact));
                reasons.push(Finding {
                    rule: "R2".into(),
                    label: Label::Inferred,
                    statement: format!(
                        "contract ends {end} (within {} days) and health score is {h} (< {})",
                        params::RENEWAL_WINDOW_DAYS,
                        params::LOW_HEALTH_BELOW
                    ),
                    object_ids: vec![k.object.id, c.object.id],
                    confidence: None,
                });
            }
            // R3: delivery risk, including transitive dependencies.
            let risky = delivery_risks(snap, k.object.id, &mut cv);
            if !risky.is_empty() {
                at_risk = true;
                for p in &risky {
                    if let Some(po) = snap.get(p.project_id) {
                        cv_exp.inputs.push(input(po, Some("status"), p.label));
                        cv_exp.evidence.extend(po.evidence_ref());
                    }
                    cv_exp.link_ids.extend(p.link_ids.iter().copied());
                    reasons.push(Finding {
                        rule: "R3".into(),
                        label: Label::Inferred.weakest(p.label),
                        statement: if p.via.len() > 1 {
                            format!("{} is {} and the delivery depends on it ({} hops)", p.project, p.status, p.via.len() - 1)
                        } else {
                            format!("{} is {}", p.project, p.status)
                        },
                        object_ids: vec![p.project_id, k.object.id],
                        confidence: None,
                    });
                    reasons.extend(p.linked_tickets.iter().cloned());
                }
                projects.extend(risky);
            }
            let value = k.int_prop("contract_value");
            let currency = k.str_prop("currency").map(str::to_string);
            if at_risk {
                cv_exp.link_ids.extend(link_to_customer.iter().copied());
                cv_exp.evidence.extend(k.evidence_ref());
                match (value, currency.as_deref()) {
                    (Some(v), Some(cur)) => {
                        add_money(&mut cvar, cur, v, "contract value at risk")?;
                        cv_exp.inputs.push(input(k, Some("contract_value"), Label::Fact));
                    }
                    _ => incomplete.push(format!("contract {}: contract_value / currency not visible", k.object.id)),
                }
            }
            if !reasons.is_empty() {
                // TA-1 ticket links are annotations on a project; they do not weaken the contract.
                let label = reasons.iter().filter(|r| r.rule != "TA-1").map(|r| r.label).fold(Label::Fact, Label::weakest);
                affected.push(ContractRisk {
                    contract_id: k.object.id,
                    contract: k.name(),
                    customer_id: c.object.id,
                    currency,
                    contract_value_minor: value,
                    end_date: end,
                    reasons,
                    label,
                });
            }
        }
        let mut all = ov.clone();
        all.merge(&cv);
        let non_fact_links = all.annotations();
        if affected.is_empty() && non_fact_links.is_empty() {
            continue;
        }
        ov_exp.inputs.push(input(c, None, Label::Fact));
        cv_exp.inputs.push(input(c, None, Label::Fact));
        ov_exp.statement = format!("sum of overdue unpaid invoice amounts on active contracts of {}: {overdue:?}", c.name());
        cv_exp.statement = format!("sum of contract_value of active contracts of {} meeting R2 or R3: {cvar:?}", c.name());
        ov_exp.normalise();
        cv_exp.normalise();
        let mut evidence: Vec<EvidenceRef> = ov_exp.evidence.iter().chain(cv_exp.evidence.iter()).cloned().collect();
        evidence.extend(c.evidence_ref());
        evidence.sort();
        evidence.dedup();
        projects.sort_by_key(|p| (p.contract_id, p.project_id));
        projects.dedup_by(|a, b| a.contract_id == b.contract_id && a.project_id == b.project_id);
        out.push(CustomerExposure {
            customer_id: c.object.id,
            customer: c.name(),
            overdue: Measured { value: overdue, label: Label::Derived, markings: ctx.markings(&ov.ids), explanation: ov_exp },
            contract_value_at_risk: Measured { value: cvar, label: Label::Inferred, markings: ctx.markings(&cv.ids), explanation: cv_exp },
            overdue_invoices: invoices,
            affected_contracts: affected,
            contributing_projects: projects,
            evidence,
            markings: ctx.markings(&all.ids),
            incomplete_inputs: incomplete,
            non_fact_links,
        });
    }
    out.sort_by(|a, b| (&a.customer, a.customer_id).cmp(&(&b.customer, b.customer_id)));
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// Revenue concentration
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct ConcentrationByCurrency {
    pub currency: String,
    pub customers: usize,
    pub total_arr_minor: i64,
    pub top_customer_id: Uuid,
    pub top_customer: String,
    pub top_share_bp: u32,
    pub hhi_bp: u32,
    pub label: Label,
    pub markings: BTreeSet<String>,
    pub explanation: Explanation,
}

#[derive(Debug, Clone, Serialize)]
pub struct RevenueConcentration {
    pub by_currency: Vec<ConcentrationByCurrency>,
    /// Visible customers whose `arr` or `currency` is withheld or missing (not included).
    pub incomplete_inputs: usize,
    pub note: &'static str,
}

/// F-REV-CONC over visible customers with visible ARR.
pub fn revenue_concentration(ctx: &Ctx<'_>) -> Result<RevenueConcentration, IntelError> {
    let mut groups: BTreeMap<String, Vec<(&VisibleObject, i64)>> = BTreeMap::new();
    let mut incomplete = 0usize;
    for c in ctx.snap.of_type(bind::CUSTOMER) {
        match (c.int_prop("arr"), c.str_prop("currency")) {
            (Some(a), Some(cur)) if a >= 0 => groups.entry(cur.to_string()).or_default().push((c, a)),
            _ => incomplete += 1,
        }
    }
    let mut by_currency = Vec::new();
    for (cur, mut members) in groups {
        let total: i128 = members.iter().map(|(_, a)| i128::from(*a)).sum();
        let total_i64 = i64::try_from(total).map_err(|_| IntelError::Overflow("revenue concentration total".into()))?;
        members.sort_by(|(a, x), (b, y)| y.cmp(x).then(a.name().cmp(&b.name())).then(a.object.id.cmp(&b.object.id)));
        let Some((top, top_arr)) = members.first().copied() else { continue };
        let (top_share_bp, hhi_bp) = if total == 0 {
            (0, 0)
        } else {
            let sq: i128 = members.iter().map(|(_, a)| i128::from(*a) * i128::from(*a)).sum();
            let share = i128::from(top_arr) * 10_000 / total;
            let hhi = sq.checked_mul(10_000).ok_or_else(|| IntelError::Overflow("hhi".into()))? / (total * total);
            (u32::try_from(share).unwrap_or(10_000), u32::try_from(hhi).unwrap_or(10_000))
        };
        let ids: BTreeSet<Uuid> = members.iter().map(|(c, _)| c.object.id).collect();
        let mut exp = Explanation::new(
            formulas::REVENUE_CONCENTRATION.id,
            formulas::REVENUE_CONCENTRATION.version,
            Label::Derived,
            format!(
                "{cur}: total {total_i64}, top {} = {top_share_bp} bp, HHI {hhi_bp} bp over {} visible customers",
                top.name(),
                members.len()
            ),
        );
        for (c, _) in &members {
            exp.inputs.push(input(c, Some("arr"), Label::Fact));
            exp.evidence.extend(c.evidence_ref());
        }
        exp.normalise();
        by_currency.push(ConcentrationByCurrency {
            currency: cur,
            customers: members.len(),
            total_arr_minor: total_i64,
            top_customer_id: top.object.id,
            top_customer: top.name(),
            top_share_bp,
            hhi_bp,
            label: Label::Derived,
            markings: ctx.markings(&ids),
            explanation: exp,
        });
    }
    Ok(RevenueConcentration {
        by_currency,
        incomplete_inputs: incomplete,
        note: "computed over the customers visible to the caller; no currency conversion",
    })
}

// ---------------------------------------------------------------------------------------------
// Renewal / churn risk
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Band {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Signal {
    pub id: &'static str,
    pub points: u32,
    pub label: Label,
    pub statement: String,
    pub object_ids: Vec<Uuid>,
}

/// A prediction attached to a customer (never part of the score).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PredictionFinding {
    /// `stored` (a predicted / inferred link already in the ontology) or `model`.
    pub source: &'static str,
    pub label: Label,
    pub statement: String,
    pub object_ids: Vec<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prediction: Option<Prediction>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RenewalRisk {
    pub customer_id: Uuid,
    pub customer: String,
    pub score: u32,
    pub band: Band,
    pub label: Label,
    pub signals: Vec<Signal>,
    pub predictions: Vec<PredictionFinding>,
    pub features: CustomerFeatures,
    /// Union of the markings of every object read: all contracts examined (they feed
    /// `days_to_renewal`), every usage record compared (`utilisation_bp`), every ticket and
    /// project examined, prediction inputs, and both endpoints of every non-fact link seen.
    pub markings: BTreeSet<String>,
    /// Inferred / predicted structural links seen and NOT counted in the score or features.
    pub non_fact_links: Vec<LinkAnnotation>,
    pub explanation: Explanation,
}

/// F-RISK-RENEWAL for every visible customer, highest score first.
pub fn renewal_risk(ctx: &Ctx<'_>, model: &dyn PredictionModel) -> Vec<RenewalRisk> {
    let snap = ctx.snap;
    let mut out = Vec::new();
    for c in snap.of_type(bind::CUSTOMER) {
        let mut signals = Vec::new();
        let mut rd = Reads::with(c.object.id);
        let mut exp = Explanation::new(formulas::RENEWAL_RISK.id, formulas::RENEWAL_RISK.version, Label::Inferred, "")
            .param("renewal_window_days", params::RENEWAL_WINDOW_DAYS)
            .param("low_health_below", params::LOW_HEALTH_BELOW)
            .param("low_utilisation_below_bp", params::LOW_UTILISATION_BELOW_BP)
            .param(
                "weights",
                json!({"renewal_window": params::W_RENEWAL_WINDOW, "low_health": params::W_LOW_HEALTH, "low_utilisation": params::W_LOW_UTILISATION,
                       "severe_ticket": params::W_SEVERE_TICKET, "severe_ticket_max": params::W_SEVERE_TICKET_MAX, "delivery_risk": params::W_DELIVERY_RISK}),
            );
        exp.inputs.push(input(c, None, Label::Fact));
        exp.evidence.extend(c.evidence_ref());
        let contracts = active_contracts(snap, c.object.id, &mut rd);
        // Renewal window: earliest active contract end within the window. Every active contract
        // feeds the `days_to_renewal` feature, so every one is an input.
        let mut days_to_renewal: Option<i64> = None;
        for k in &contracts {
            exp.inputs.push(input(k, Some("end_date"), Label::Fact));
            if let Some(end) = k.date_prop("end_date").filter(|e| *e >= ctx.as_of) {
                let d = (end - ctx.as_of).num_days();
                days_to_renewal = Some(days_to_renewal.map_or(d, |x: i64| x.min(d)));
            }
        }
        if let Some(d) = days_to_renewal.filter(|d| *d <= params::RENEWAL_WINDOW_DAYS) {
            let ks: Vec<Uuid> = contracts.iter().map(|k| k.object.id).collect();
            signals.push(Signal {
                id: "renewal_window",
                points: params::W_RENEWAL_WINDOW,
                label: Label::Inferred,
                statement: format!("an active contract ends in {d} days"),
                object_ids: ks,
            });
        }
        let health = c.int_prop("health_score");
        if let Some(h) = health.filter(|h| *h < params::LOW_HEALTH_BELOW) {
            exp.inputs.push(input(c, Some("health_score"), Label::Fact));
            signals.push(Signal {
                id: "low_health",
                points: params::W_LOW_HEALTH,
                label: Label::Inferred,
                statement: format!("health score {h} is below {}", params::LOW_HEALTH_BELOW),
                object_ids: vec![c.object.id],
            });
        }
        let util = latest_utilisation(snap, c.object.id, &mut rd);
        if let Some((u, _)) = util {
            // Feeds the `utilisation_bp` feature whether or not the signal fires.
            exp.inputs.push(input(u, Some("active_users"), Label::Fact));
            exp.inputs.push(input(u, Some("licensed_users"), Label::Fact));
            exp.evidence.extend(u.evidence_ref());
        }
        if let Some((u, bp)) = util.filter(|(_, bp)| *bp < params::LOW_UTILISATION_BELOW_BP) {
            signals.push(Signal {
                id: "low_utilisation",
                points: params::W_LOW_UTILISATION,
                label: Label::Inferred,
                statement: format!("utilisation {bp} bp is below {} bp", params::LOW_UTILISATION_BELOW_BP),
                object_ids: vec![u.object.id],
            });
        }
        let tickets = open_severe_tickets(snap, c.object.id, &mut rd);
        if !tickets.is_empty() {
            let n = u32::try_from(tickets.len()).unwrap_or(u32::MAX);
            let points = n.saturating_mul(params::W_SEVERE_TICKET).min(params::W_SEVERE_TICKET_MAX);
            for t in &tickets {
                exp.inputs.push(input(t, Some("severity"), Label::Fact));
                exp.evidence.extend(t.evidence_ref());
            }
            signals.push(Signal {
                id: "open_severe_tickets",
                points,
                label: Label::Inferred,
                statement: format!("{n} open sev1/sev2 ticket(s)"),
                object_ids: tickets.iter().map(|t| t.object.id).collect(),
            });
        }
        let mut risky: Vec<ProjectContribution> = Vec::new();
        for k in &contracts {
            risky.extend(delivery_risks(snap, k.object.id, &mut rd));
        }
        if !risky.is_empty() {
            for p in &risky {
                if let Some(po) = snap.get(p.project_id) {
                    exp.inputs.push(input(po, Some("status"), p.label));
                }
                exp.link_ids.extend(p.link_ids.iter().copied());
            }
            let label = risky.iter().map(|p| p.label).fold(Label::Inferred, Label::weakest);
            signals.push(Signal {
                id: "delivery_risk",
                points: params::W_DELIVERY_RISK,
                label,
                statement: format!("{} contributing project(s) at_risk / delayed", risky.len()),
                object_ids: risky.iter().map(|p| p.project_id).collect(),
            });
        }
        let score = signals.iter().map(|s| s.points).sum::<u32>().min(100);
        let band = if score >= params::BAND_HIGH_FROM {
            Band::High
        } else if score >= params::BAND_MEDIUM_FROM {
            Band::Medium
        } else {
            Band::Low
        };
        let features = CustomerFeatures {
            customer_id: c.object.id,
            health_score: health,
            utilisation_bp: util.map(|(_, bp)| bp),
            open_severe_tickets: u32::try_from(tickets.len()).unwrap_or(u32::MAX),
            days_to_renewal,
            delivery_risk: !risky.is_empty(),
        };
        let mut predictions: Vec<PredictionFinding> = snap
            .incoming(c.object.id, bind::RISK_ON)
            .map(|(l, r)| PredictionFinding {
                source: "stored",
                label: Label::of_assertion(&l.assertion).weakest(Label::Inferred),
                statement: format!("{}: {} ({})", c.name(), r.name(), r.str_prop("severity").unwrap_or("unknown severity")),
                object_ids: vec![r.object.id, c.object.id],
                confidence: l.confidence,
                prediction: None,
            })
            .collect();
        if let Some(p) = model.predict(&features) {
            predictions.push(PredictionFinding {
                source: "model",
                label: Label::Predicted,
                statement: format!("{} predicted by {} {} at {} bp", p.kind, p.model_id, p.model_version, p.probability_bp),
                object_ids: vec![c.object.id],
                confidence: None,
                prediction: Some(p),
            });
        }
        rd.ids.extend(predictions.iter().flat_map(|p| p.object_ids.iter().copied()));
        exp.statement = format!("{}: score {score} ({band:?}) from {} signal(s)", c.name(), signals.len());
        exp.normalise();
        out.push(RenewalRisk {
            customer_id: c.object.id,
            customer: c.name(),
            score,
            band,
            label: Label::Inferred,
            signals,
            predictions,
            features,
            markings: ctx.markings(&rd.ids),
            non_fact_links: rd.annotations(),
            explanation: exp,
        });
    }
    out.sort_by(|a, b| b.score.cmp(&a.score).then(a.customer.cmp(&b.customer)).then(a.customer_id.cmp(&b.customer_id)));
    out
}

// ---------------------------------------------------------------------------------------------
// Margin risk
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct MarginRisk {
    pub contract_id: Uuid,
    pub contract: String,
    pub customer_id: Uuid,
    pub customer: String,
    pub currency: String,
    pub contract_value_minor: i64,
    pub overrun_pct: u32,
    pub margin_at_risk_minor: i64,
    pub label: Label,
    pub drivers: Vec<Finding>,
    /// Union over everything read: customer, contract, every ticket examined, every project visited.
    pub markings: BTreeSet<String>,
    /// Inferred / predicted structural links seen and NOT counted.
    pub non_fact_links: Vec<LinkAnnotation>,
    pub explanation: Explanation,
}

/// F-RISK-MARGIN per visible active (FACT-linked) contract with a contributing project.
pub fn margin_risk(ctx: &Ctx<'_>) -> Result<Vec<MarginRisk>, IntelError> {
    let snap = ctx.snap;
    let mut out = Vec::new();
    for c in snap.of_type(bind::CUSTOMER) {
        let mut tickets_read = Reads::with(c.object.id);
        let sev1: Vec<&VisibleObject> = open_severe_tickets(snap, c.object.id, &mut tickets_read)
            .into_iter()
            .filter(|t| t.str_prop("severity") == Some("sev1"))
            .collect();
        let mut contracts_read = Reads::default();
        for k in active_contracts(snap, c.object.id, &mut contracts_read) {
            let mut rd = tickets_read.clone();
            rd.ids.insert(k.object.id);
            let risky = delivery_risks(snap, k.object.id, &mut rd);
            if risky.is_empty() {
                continue;
            }
            let (Some(value), Some(cur)) = (k.int_prop("contract_value"), k.str_prop("currency")) else { continue };
            let mut drivers = Vec::new();
            let mut pct = 0u32;
            let mut exp = Explanation::new(formulas::MARGIN_RISK.id, formulas::MARGIN_RISK.version, Label::Inferred, "")
                .param("overrun_pct_delayed", params::OVERRUN_PCT_DELAYED)
                .param("overrun_pct_at_risk", params::OVERRUN_PCT_AT_RISK)
                .param("overrun_pct_sev1_support", params::OVERRUN_PCT_SEV1_SUPPORT);
            exp.inputs.push(input(k, Some("contract_value"), Label::Fact));
            exp.evidence.extend(k.evidence_ref());
            for p in &risky {
                let p_pct = if p.status == "delayed" { params::OVERRUN_PCT_DELAYED } else { params::OVERRUN_PCT_AT_RISK };
                pct = pct.max(p_pct);
                if let Some(po) = snap.get(p.project_id) {
                    exp.inputs.push(input(po, Some("status"), p.label));
                    exp.evidence.extend(po.evidence_ref());
                }
                exp.link_ids.extend(p.link_ids.iter().copied());
                drivers.push(Finding {
                    rule: "M1".into(),
                    label: Label::Inferred.weakest(p.label),
                    statement: format!("{} is {} (overrun assumption {p_pct}%)", p.project, p.status),
                    object_ids: vec![p.project_id, k.object.id],
                    confidence: None,
                });
            }
            if !sev1.is_empty() {
                pct += params::OVERRUN_PCT_SEV1_SUPPORT;
                for t in &sev1 {
                    exp.inputs.push(input(t, Some("severity"), Label::Fact));
                }
                drivers.push(Finding {
                    rule: "M2".into(),
                    label: Label::Inferred,
                    statement: format!(
                        "{} open sev1 ticket(s): +{}% support cost assumption",
                        sev1.len(),
                        params::OVERRUN_PCT_SEV1_SUPPORT
                    ),
                    object_ids: sev1.iter().map(|t| t.object.id).collect(),
                    confidence: None,
                });
            }
            let m = i128::from(value) * i128::from(pct) / 100;
            let margin = i64::try_from(m).map_err(|_| IntelError::Overflow("margin at risk".into()))?;
            exp.statement = format!("floor({value} * {pct} / 100) = {margin} {cur}");
            exp.normalise();
            out.push(MarginRisk {
                contract_id: k.object.id,
                contract: k.name(),
                customer_id: c.object.id,
                customer: c.name(),
                currency: cur.to_string(),
                contract_value_minor: value,
                overrun_pct: pct,
                margin_at_risk_minor: margin,
                label: Label::Inferred,
                drivers,
                markings: ctx.markings(&rd.ids),
                non_fact_links: rd.annotations(),
                explanation: exp,
            });
        }
    }
    out.sort_by(|a, b| (&a.customer, &a.contract, a.contract_id).cmp(&(&b.customer, &b.contract, b.contract_id)));
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// Expansion (opportunity)
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct ExpansionSignal {
    pub customer_id: Uuid,
    pub customer: String,
    pub utilisation_bp: i64,
    pub health_score: i64,
    pub label: Label,
    /// Union over everything read: customer, every usage record compared, every ticket examined
    /// for the veto.
    pub markings: BTreeSet<String>,
    /// Inferred / predicted structural links seen and NOT counted.
    pub non_fact_links: Vec<LinkAnnotation>,
    pub explanation: Explanation,
}

/// F-OPP-EXPANSION per visible customer (FACT usage_of / ticket_for links only).
pub fn expansion_signals(ctx: &Ctx<'_>) -> Vec<ExpansionSignal> {
    let snap = ctx.snap;
    let mut out = Vec::new();
    for c in snap.of_type(bind::CUSTOMER) {
        let Some(h) = c.int_prop("health_score") else { continue };
        let mut rd = Reads::with(c.object.id);
        let Some((u, bp)) = latest_utilisation(snap, c.object.id, &mut rd) else { continue };
        if bp < params::EXPANSION_UTILISATION_FROM_BP
            || h < params::EXPANSION_HEALTH_FROM
            || !open_severe_tickets(snap, c.object.id, &mut rd).is_empty()
        {
            continue;
        }
        let mut exp = Explanation::new(
            formulas::EXPANSION_SIGNAL.id,
            formulas::EXPANSION_SIGNAL.version,
            Label::Inferred,
            format!(
                "{}: utilisation {bp} bp >= {} and health {h} >= {}; no open sev1/sev2",
                c.name(),
                params::EXPANSION_UTILISATION_FROM_BP,
                params::EXPANSION_HEALTH_FROM
            ),
        )
        .param("utilisation_from_bp", params::EXPANSION_UTILISATION_FROM_BP)
        .param("health_from", params::EXPANSION_HEALTH_FROM);
        exp.inputs.push(input(c, Some("health_score"), Label::Fact));
        exp.inputs.push(input(u, Some("active_users"), Label::Fact));
        exp.inputs.push(input(u, Some("licensed_users"), Label::Fact));
        exp.evidence.extend(c.evidence_ref());
        exp.evidence.extend(u.evidence_ref());
        exp.normalise();
        out.push(ExpansionSignal {
            customer_id: c.object.id,
            customer: c.name(),
            utilisation_bp: bp,
            health_score: h,
            label: Label::Inferred,
            markings: ctx.markings(&rd.ids),
            non_fact_links: rd.annotations(),
            explanation: exp,
        });
    }
    out.sort_by(|a, b| (&a.customer, a.customer_id).cmp(&(&b.customer, b.customer_id)));
    out
}

// ---------------------------------------------------------------------------------------------
// Full analysis
// ---------------------------------------------------------------------------------------------

/// Every calculation over one snapshot.
#[derive(Debug, Clone, Serialize)]
pub struct Analysis {
    pub as_of: NaiveDate,
    /// True when every object the caller can see is synthetic.
    pub synthetic_data: bool,
    pub objects_considered: usize,
    pub exposure: Vec<CustomerExposure>,
    pub concentration: RevenueConcentration,
    pub renewal: Vec<RenewalRisk>,
    pub margin: Vec<MarginRisk>,
    pub expansion: Vec<ExpansionSignal>,
}

pub fn analyse(ctx: &Ctx<'_>, model: &dyn PredictionModel) -> Result<Analysis, IntelError> {
    Ok(Analysis {
        as_of: ctx.as_of,
        synthetic_data: ctx.snap.all_synthetic(),
        objects_considered: ctx.snap.len(),
        exposure: financial_exposure(ctx)?,
        concentration: revenue_concentration(ctx)?,
        renewal: renewal_risk(ctx, model),
        margin: margin_risk(ctx)?,
        expansion: expansion_signals(ctx),
    })
}

impl Analysis {
    /// Drop evidence references the caller may not see (decided by the storage layer).
    pub fn retain_evidence(&mut self, visible: &BTreeSet<Uuid>) {
        for e in &mut self.exposure {
            e.overdue.explanation.retain_evidence(visible);
            e.contract_value_at_risk.explanation.retain_evidence(visible);
            e.evidence.retain(|r| visible.contains(&r.evidence_id));
            for inv in &mut e.overdue_invoices {
                if inv.evidence.as_ref().is_some_and(|r| !visible.contains(&r.evidence_id)) {
                    inv.evidence = None;
                }
            }
        }
        for c in &mut self.concentration.by_currency {
            c.explanation.retain_evidence(visible);
        }
        for r in &mut self.renewal {
            r.explanation.retain_evidence(visible);
        }
        for m in &mut self.margin {
            m.explanation.retain_evidence(visible);
        }
        for x in &mut self.expansion {
            x.explanation.retain_evidence(visible);
        }
    }

    /// Every evidence id cited anywhere in the analysis.
    pub fn evidence_ids(&self) -> BTreeSet<Uuid> {
        let mut out = BTreeSet::new();
        let mut add = |e: &Explanation| out.extend(e.evidence.iter().map(|r| r.evidence_id));
        for e in &self.exposure {
            add(&e.overdue.explanation);
            add(&e.contract_value_at_risk.explanation);
        }
        for c in &self.concentration.by_currency {
            add(&c.explanation);
        }
        for r in &self.renewal {
            add(&r.explanation);
        }
        for m in &self.margin {
            add(&m.explanation);
        }
        for x in &self.expansion {
            add(&x.explanation);
        }
        for e in &self.exposure {
            out.extend(e.evidence.iter().map(|r| r.evidence_id));
        }
        out
    }
}
