//! Golden numbers, explanations, labels, markings and metric definitions of the M4 engine on an
//! in-memory copy of the M1 synthetic multi-system dataset (same customers, contracts, invoices,
//! projects, tickets and predictions as `axiom_ontology_store_pg::usecase::seed`, at a fixed date).

// Test helpers outside #[test] fns: panicking on setup failure is the intent.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axiom_authorization::{Classification, Subject, SubjectKind, default_policy};
use axiom_intelligence::calc::{self, Band, Ctx};
use axiom_intelligence::insight::{InsightKind, insights};
use axiom_intelligence::metric::{self, eval};
use axiom_intelligence::model::{CustomerFeatures, NoModel, Prediction, PredictionModel};
use axiom_intelligence::questions;
use axiom_intelligence::{IntelError, Label, Snapshot};
use axiom_ontology::{LinkRecord, ObjectRecord, OntologyDefinition, SecurityContext};
use axiom_ontology_store_pg::usecase::definition;
use chrono::{DateTime, Duration, NaiveDate, TimeZone, Utc};
use serde_json::{Value, json};
use uuid::Uuid;

const TENANT: Uuid = Uuid::from_u128(0xA11A);

fn as_of() -> NaiveDate {
    NaiveDate::from_ymd_opt(2027, 1, 15).unwrap()
}
fn now() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2027, 1, 15, 12, 0, 0).unwrap()
}
fn day(offset: i64) -> String {
    (as_of() + Duration::days(offset)).format("%Y-%m-%d").to_string()
}

fn sec(clearance: Classification, markings: &[&str]) -> SecurityContext {
    let s = Subject {
        tenant_id: TENANT,
        id: "u".into(),
        kind: SubjectKind::Human,
        roles: ["analyst".to_string()].into_iter().collect(),
        attributes: BTreeMap::new(),
        clearance,
        mfa: true,
        agent_id: None,
        on_behalf_of: None,
    };
    let mut c = SecurityContext::new(s, Arc::new(default_policy(TENANT)), markings.iter().map(|m| m.to_string()).collect());
    c.now = now();
    c
}

#[derive(Default)]
struct World {
    objects: Vec<ObjectRecord>,
    links: Vec<LinkRecord>,
    n: u128,
    by_key: BTreeMap<String, Uuid>,
}

impl World {
    fn id(&mut self) -> Uuid {
        self.n += 1;
        Uuid::from_u128(0x1000_0000 + self.n)
    }
    fn obj(&mut self, key: &str, t: &str, class: &str, markings: &[&str], props: Value) -> Uuid {
        let id = self.id();
        let ev = Uuid::from_u128(0xE000_0000 + self.n);
        self.objects.push(ObjectRecord {
            id,
            object_type: t.into(),
            classification: class.into(),
            markings: markings.iter().map(|m| m.to_string()).collect(),
            owner: None,
            properties: props.as_object().unwrap().iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
            provenance: json!({"evidence_id": ev.to_string()}),
            valid_from: now() - Duration::days(365),
            valid_to: None,
            synthetic: true,
            version: 1,
        });
        self.by_key.insert(key.into(), id);
        id
    }
    fn link(&mut self, t: &str, s: Uuid, d: Uuid, assertion: &str, conf: Option<f64>) -> Uuid {
        let id = self.id();
        self.links.push(LinkRecord {
            id,
            link_type: t.into(),
            source: s,
            target: d,
            assertion: assertion.into(),
            confidence: conf,
            evidence_ids: vec![],
            provenance: json!({}),
            synthetic: true,
        });
        id
    }
    fn k(&self, key: &str) -> Uuid {
        self.by_key[key]
    }
}

/// The M1 synthetic dataset at [`as_of`].
fn dataset() -> World {
    let mut w = World::default();
    let customers = [
        ("n", "Customer November (synthetic)", "enterprise", 48_000_000, "EUR", 42),
        ("c", "Customer Charlie (synthetic)", "enterprise", 61_000_000, "USD", 81),
        ("f", "Customer Foxtrot (synthetic)", "mid_market", 9_500_000, "GBP", 55),
        ("t", "Customer Tango (synthetic)", "mid_market", 12_000_000, "GBP", 70),
        ("a", "Customer Alfa (synthetic)", "smb", 3_200_000, "EUR", 66),
    ];
    for (i, (k, name, seg, arr, cur, health)) in customers.iter().enumerate() {
        let i = i as i64;
        let c = w.obj(
            &format!("cust-{k}"),
            "customer",
            "internal",
            &[],
            json!({"name": name, "segment": seg, "arr": arr, "currency": cur, "health_score": health, "renewal_date": day(60 + 30 * i)}),
        );
        let end = match *k {
            "n" => 60,
            "f" => 90,
            _ => 300,
        };
        let kid = w.obj(
            &format!("contract-{k}"),
            "contract",
            "internal",
            &[],
            json!({"name": format!("C-{k}-2026 (synthetic)"), "contract_value": arr, "currency": cur, "start_date": day(-300), "end_date": day(end), "status": "active"}),
        );
        w.link("contract_with", kid, c, "fact", None);
        let u = w.obj(
            &format!("usage-{k}"),
            "product_usage",
            "internal",
            &[],
            json!({"name": format!("Usage {k} (synthetic)"), "period": day(-30), "active_users": 40 + 10 * i, "licensed_users": 100}),
        );
        w.link("usage_of", u, c, "fact", None);
    }
    for (k, n, amount, overdue, paid) in [
        ("n", 1, 4_800_000, 45, false),
        ("n", 2, 1_200_000, 0, true),
        ("c", 1, 6_100_000, 0, true),
        ("t", 1, 1_250_000, 10, false),
        ("f", 1, 900_000, 0, true),
    ] {
        let cur = match k {
            "n" => "EUR",
            "c" => "USD",
            _ => "GBP",
        };
        let inv = w.obj(
            &format!("inv-{k}-{n}"),
            "invoice",
            "confidential",
            &["finance"],
            json!({"name": format!("INV-{k}-{n} (synthetic)"), "amount": amount, "currency": cur, "due_date": day(-overdue), "paid": paid, "days_overdue": if paid { 0 } else { overdue }}),
        );
        let contract = w.k(&format!("contract-{k}"));
        w.link("invoice_for", inv, contract, "fact", None);
    }
    let mig = w.obj(
        "prj-mig",
        "project",
        "internal",
        &[],
        json!({"name": "Customer N data migration (synthetic)", "status": "at_risk", "contractual_milestone": false}),
    );
    let live = w.obj(
        "prj-live",
        "project",
        "internal",
        &[],
        json!({"name": "Customer N go-live (synthetic)", "status": "delayed", "go_live_date": day(30), "contractual_milestone": true}),
    );
    let cn = w.k("contract-n");
    w.link("delivers", live, cn, "fact", None);
    w.link("delivers", mig, cn, "fact", None);
    w.link("depends_on", live, mig, "fact", None);
    let cp = w.obj(
        "prj-c",
        "project",
        "internal",
        &[],
        json!({"name": "Customer C rollout (synthetic)", "status": "on_track", "contractual_milestone": true}),
    );
    let cc = w.k("contract-c");
    w.link("delivers", cp, cc, "fact", None);
    let t1 = w.obj(
        "tck-1",
        "support_ticket",
        "internal",
        &[],
        json!({"name": "Sync failures (synthetic)", "severity": "sev1", "status": "open", "opened_at": day(-5)}),
    );
    let custn = w.k("cust-n");
    w.link("ticket_for", t1, custn, "fact", None);
    w.link("ticket_affects", t1, mig, "inferred", Some(0.8));
    let r = w.obj(
        "risk-a",
        "risk",
        "internal",
        &[],
        json!({"name": "Churn risk (synthetic prediction)", "category": "adoption", "severity": "medium"}),
    );
    let custa = w.k("cust-a");
    w.link("risk_on", r, custa, "predicted", Some(0.72));
    w
}

fn snap(w: &World, s: &SecurityContext, def: &OntologyDefinition) -> Snapshot {
    Snapshot::secure(w.objects.clone(), w.links.clone(), s, Some(def))
}

fn money(pairs: &[(&str, i64)]) -> BTreeMap<String, i64> {
    pairs.iter().map(|(c, v)| (c.to_string(), *v)).collect()
}

#[derive(Debug)]
struct LowHealthModel;
impl PredictionModel for LowHealthModel {
    fn model_id(&self) -> &str {
        "test-low-health"
    }
    fn model_version(&self) -> &str {
        "1"
    }
    fn predict(&self, f: &CustomerFeatures) -> Option<Prediction> {
        (f.health_score? < 50).then(|| Prediction {
            kind: "churn".into(),
            probability_bp: 7_000,
            model_id: self.model_id().into(),
            model_version: self.model_version().into(),
        })
    }
}

#[test]
fn golden_financial_exposure_finance_reader() {
    let def = definition();
    let w = dataset();
    let fiona = sec(Classification::Confidential, &["finance"]);
    let s = snap(&w, &fiona, &def);
    let ctx = Ctx { snap: &s, sec: &fiona, def: Some(&def), as_of: as_of() };
    let ex = calc::financial_exposure(&ctx).unwrap();
    let names: Vec<&str> = ex.iter().map(|e| e.customer.as_str()).collect();
    assert_eq!(names, ["Customer Foxtrot (synthetic)", "Customer November (synthetic)", "Customer Tango (synthetic)"]);
    let n = &ex[1];
    assert_eq!(n.overdue.value, money(&[("EUR", 4_800_000)]));
    assert_eq!(n.overdue.label, Label::Derived);
    assert_eq!(n.contract_value_at_risk.value, money(&[("EUR", 48_000_000)]));
    assert_eq!(n.contract_value_at_risk.label, Label::Inferred);
    assert_eq!(n.overdue_invoices.len(), 1);
    assert_eq!(n.overdue_invoices[0].label, Label::Fact);
    assert_eq!(n.overdue_invoices[0].days_overdue, 45);
    assert_eq!(n.affected_contracts.len(), 1);
    let rules: BTreeSet<&str> = n.affected_contracts[0].reasons.iter().map(|r| r.rule.as_str()).collect();
    assert_eq!(rules, BTreeSet::from(["R1", "R2", "R3", "TA-1"]));
    let projects: BTreeSet<Uuid> = n.contributing_projects.iter().map(|p| p.project_id).collect();
    assert_eq!(projects, BTreeSet::from([w.k("prj-mig"), w.k("prj-live")]));
    // The overdue sum carries the finance marking of its invoice input; explanation is typed.
    assert_eq!(n.overdue.markings, BTreeSet::from(["finance".to_string()]));
    assert_eq!(n.overdue.explanation.formula_id, "F-EXP-OVERDUE");
    assert_eq!(n.overdue.explanation.formula_version, 1);
    assert!(n.overdue.explanation.inputs.iter().any(|i| i.object_id == w.k("inv-n-1") && i.property.as_deref() == Some("amount")));
    assert!(n.overdue.explanation.evidence.iter().any(|e| e.object_id == w.k("inv-n-1")));
    assert_eq!(n.contract_value_at_risk.explanation.parameters.get("renewal_window_days"), Some(&json!(120)));
    let t = &ex[2];
    assert_eq!(t.overdue.value, money(&[("GBP", 1_250_000)]));
    assert!(t.contract_value_at_risk.value.is_empty());
    let f = &ex[0];
    assert!(f.overdue.value.is_empty());
    assert_eq!(f.contract_value_at_risk.value, money(&[("GBP", 9_500_000)]));
}

#[test]
fn golden_exposure_without_finance_marking_and_with_internal_clearance() {
    let def = definition();
    let w = dataset();
    // No finance marking: invoices are invisible, so no overdue exposure and Tango disappears.
    let alice = sec(Classification::Confidential, &[]);
    let s = snap(&w, &alice, &def);
    let ctx = Ctx { snap: &s, sec: &alice, def: Some(&def), as_of: as_of() };
    let ex = calc::financial_exposure(&ctx).unwrap();
    let names: Vec<&str> = ex.iter().map(|e| e.customer.as_str()).collect();
    assert_eq!(names, ["Customer Foxtrot (synthetic)", "Customer November (synthetic)"]);
    assert!(ex.iter().all(|e| e.overdue.value.is_empty() && e.overdue_invoices.is_empty()));
    assert!(ex.iter().all(|e| !e.markings.contains("finance")));
    assert_eq!(ex[1].contract_value_at_risk.value, money(&[("EUR", 48_000_000)]));
    let json = serde_json::to_string(&ex).unwrap();
    for inv in ["inv-n-1", "inv-n-2", "inv-t-1"] {
        assert!(!json.contains(&w.k(inv).to_string()), "hidden invoice {inv} leaked");
    }
    // Internal clearance: contract_value (confidential) is withheld, so the contract is listed
    // as affected but contributes no amount, and the gap is reported, not guessed.
    let viewer = sec(Classification::Internal, &[]);
    let s = snap(&w, &viewer, &def);
    let ctx = Ctx { snap: &s, sec: &viewer, def: Some(&def), as_of: as_of() };
    let ex = calc::financial_exposure(&ctx).unwrap();
    assert_eq!(ex.len(), 2);
    assert!(ex.iter().all(|e| e.contract_value_at_risk.value.is_empty()));
    assert!(ex.iter().all(|e| e.incomplete_inputs.iter().any(|m| m.contains("contract_value"))));
    let conc = calc::revenue_concentration(&ctx).unwrap();
    assert!(conc.by_currency.is_empty());
    assert_eq!(conc.incomplete_inputs, 5);
}

#[test]
fn golden_concentration_renewal_margin_expansion() {
    let def = definition();
    let w = dataset();
    let fiona = sec(Classification::Confidential, &["finance"]);
    let s = snap(&w, &fiona, &def);
    let ctx = Ctx { snap: &s, sec: &fiona, def: Some(&def), as_of: as_of() };

    let conc = calc::revenue_concentration(&ctx).unwrap();
    let by: BTreeMap<&str, (i64, u32, u32, usize)> =
        conc.by_currency.iter().map(|c| (c.currency.as_str(), (c.total_arr_minor, c.top_share_bp, c.hhi_bp, c.customers))).collect();
    assert_eq!(by["EUR"], (51_200_000, 9_375, 8_828, 2));
    assert_eq!(by["GBP"], (21_500_000, 5_581, 5_067, 2));
    assert_eq!(by["USD"], (61_000_000, 10_000, 10_000, 1));
    assert!(conc.by_currency.iter().all(|c| c.label == Label::Derived));

    let rr = calc::renewal_risk(&ctx, &NoModel);
    let order: Vec<(&str, u32, Band)> = rr.iter().map(|r| (r.customer.as_str(), r.score, r.band)).collect();
    assert_eq!(
        order,
        [
            ("Customer November (synthetic)", 100, Band::High),
            ("Customer Foxtrot (synthetic)", 50, Band::Medium),
            ("Customer Alfa (synthetic)", 0, Band::Low),
            ("Customer Charlie (synthetic)", 0, Band::Low),
            ("Customer Tango (synthetic)", 0, Band::Low),
        ]
    );
    let n_signals: BTreeSet<&str> = rr[0].signals.iter().map(|s| s.id).collect();
    assert_eq!(n_signals, BTreeSet::from(["renewal_window", "low_health", "low_utilisation", "open_severe_tickets", "delivery_risk"]));
    // Stored prediction on Alfa is labelled PREDICTED and does not move the score.
    let alfa = rr.iter().find(|r| r.customer.starts_with("Customer Alfa")).unwrap();
    assert_eq!(alfa.score, 0);
    assert_eq!(alfa.predictions.len(), 1);
    assert_eq!(alfa.predictions[0].label, Label::Predicted);
    assert_eq!(alfa.predictions[0].confidence, Some(0.72));
    // A pluggable model adds PREDICTED findings and never changes scores.
    let rr2 = calc::renewal_risk(&ctx, &LowHealthModel);
    assert_eq!(rr2.iter().map(|r| r.score).collect::<Vec<_>>(), rr.iter().map(|r| r.score).collect::<Vec<_>>());
    let n2 = &rr2[0];
    assert!(n2.predictions.iter().any(|p| p.source == "model" && p.label == Label::Predicted));

    let mr = calc::margin_risk(&ctx).unwrap();
    assert_eq!(mr.len(), 1);
    assert_eq!((mr[0].overrun_pct, mr[0].margin_at_risk_minor, mr[0].currency.as_str()), (15, 7_200_000, "EUR"));
    assert_eq!(mr[0].label, Label::Inferred);

    let xs = calc::expansion_signals(&ctx);
    let names: Vec<&str> = xs.iter().map(|x| x.customer.as_str()).collect();
    assert_eq!(names, ["Customer Alfa (synthetic)", "Customer Tango (synthetic)"]);
}

#[test]
fn analysis_is_deterministic_and_insights_are_stable() {
    let def = definition();
    let w = dataset();
    let fiona = sec(Classification::Confidential, &["finance"]);
    let s = snap(&w, &fiona, &def);
    let ctx = Ctx { snap: &s, sec: &fiona, def: Some(&def), as_of: as_of() };
    let a = calc::analyse(&ctx, &NoModel).unwrap();
    // Reversed input order gives byte-identical output.
    let mut rev = w.objects.clone();
    rev.reverse();
    let mut rl = w.links.clone();
    rl.reverse();
    let s2 = Snapshot::secure(rev, rl, &fiona, Some(&def));
    let ctx2 = Ctx { snap: &s2, sec: &fiona, def: Some(&def), as_of: as_of() };
    let b = calc::analyse(&ctx2, &NoModel).unwrap();
    assert_eq!(serde_json::to_string(&a).unwrap(), serde_json::to_string(&b).unwrap());
    assert!(a.synthetic_data);

    let feed = insights(&a, Some("open_exposure_review"));
    let cats: Vec<(&str, InsightKind)> = feed.iter().map(|i| (i.category, i.kind)).collect();
    assert_eq!(feed.len(), 10, "{cats:?}");
    assert_eq!(feed.iter().filter(|i| i.kind == InsightKind::Opportunity).count(), 2);
    assert!(feed.iter().all(|i| i.schema == "axiom.insight/v1" && i.id.starts_with("ins_") && i.synthetic));
    let ids: BTreeSet<&str> = feed.iter().map(|i| i.id.as_str()).collect();
    assert_eq!(ids.len(), feed.len(), "insight ids are unique");
    let again = insights(&b, Some("open_exposure_review"));
    assert_eq!(feed.iter().map(|i| &i.id).collect::<Vec<_>>(), again.iter().map(|i| &i.id).collect::<Vec<_>>());
    let n = feed.iter().find(|i| i.category == "financial_exposure" && i.subject.name.starts_with("Customer November")).unwrap();
    assert_eq!(n.amounts, money(&[("EUR", 48_000_000)]), "the larger of overdue / at-risk per currency, never double counted");
    assert!(n.markings.contains("finance"));
    assert!(!n.evidence.is_empty());
    assert_eq!(n.suggested_action.as_deref(), Some("open_exposure_review"));
}

#[test]
fn five_questions() {
    let def = definition();
    let w = dataset();
    for (who, s_ctx, exposed, evidence_has_invoice) in [
        ("fiona", sec(Classification::Confidential, &["finance"]), 3usize, true),
        ("alice", sec(Classification::Confidential, &[]), 2usize, false),
    ] {
        let s = snap(&w, &s_ctx, &def);
        let ctx = Ctx { snap: &s, sec: &s_ctx, def: Some(&def), as_of: as_of() };
        let a = calc::analyse(&ctx, &NoModel).unwrap();
        let ans = questions::answer(&a, &s, &s_ctx, Some(&def));
        assert_eq!(ans.q1_customers_with_financial_exposure.len(), exposed, "{who}");
        assert!(!ans.q2_affected_contracts.is_empty(), "{who}");
        assert_eq!(ans.q3_contributing_projects.len(), 2, "{who}");
        let inv = w.k("inv-n-1");
        assert_eq!(ans.q4_evidence.iter().any(|e| e.object_id == inv), evidence_has_invoice, "{who}");
        if who == "alice" {
            assert_eq!(ans.q5_visibility.not_visible_types, vec!["invoice".to_string()]);
            assert!(!serde_json::to_string(&ans).unwrap().contains(&inv.to_string()));
        } else {
            assert!(ans.q5_visibility.not_visible_types.is_empty());
        }
        assert_eq!(ans.q5_visibility.objects_considered, s.len());
    }
}

fn metric_yaml(filter: &str) -> String {
    format!(
        "format: axiom.metric/v1\nname: overdue_by_segment\nsource: invoice\nfilter: {filter}\ndimensions:\n  - name: currency\n    expr: currency\n  - name: segment\n    expr: contract.customer.segment\nmeasures:\n  - name: overdue_amount\n    expr: SUM(amount)\n    unit: minor_units\n  - name: invoices\n    expr: COUNT()\n  - name: worst_days\n    expr: MAX(days_overdue)\n"
    )
}

#[test]
fn metric_definition_golden_and_secure() {
    let def = definition();
    let w = dataset();
    let spec = metric::parse_yaml(&metric_yaml("paid = false AND days_overdue > 0")).unwrap();
    let m = metric::compile(&spec, &def).unwrap();
    assert_eq!(m.object_types, BTreeSet::from(["invoice".to_string(), "contract".to_string(), "customer".to_string()]));
    assert_eq!(m.link_types, BTreeSet::from(["invoice_for".to_string(), "contract_with".to_string()]));
    let fiona = sec(Classification::Confidential, &["finance"]);
    let s = snap(&w, &fiona, &def);
    let ctx = Ctx { snap: &s, sec: &fiona, def: Some(&def), as_of: as_of() };
    let r = eval::evaluate(&m, &ctx, 1, false).unwrap();
    let rows: Vec<(Value, Value, Value, Value, Value)> = r
        .rows
        .iter()
        .map(|x| {
            (
                x.dimensions["currency"].clone(),
                x.dimensions["segment"].clone(),
                x.measures["overdue_amount"].clone(),
                x.measures["invoices"].clone(),
                x.measures["worst_days"].clone(),
            )
        })
        .collect();
    assert_eq!(
        rows,
        vec![
            (json!("EUR"), json!("enterprise"), json!(4_800_000), json!(1), json!(45)),
            (json!("GBP"), json!("mid_market"), json!(1_250_000), json!(1), json!(10)),
        ]
    );
    assert_eq!((r.inputs_considered, r.inputs_matched, r.incomplete_inputs), (5, 2, 0));
    assert_eq!(r.label, Label::Derived);
    assert!(r.markings.contains("finance"));
    assert_eq!(r.explanation.formula_id, "metric:overdue_by_segment");
    // Without the finance marking the same metric sees nothing (and says so with exact zeros).
    let alice = sec(Classification::Confidential, &[]);
    let s = snap(&w, &alice, &def);
    let ctx = Ctx { snap: &s, sec: &alice, def: Some(&def), as_of: as_of() };
    let r = eval::evaluate(&m, &ctx, 1, false).unwrap();
    assert!(r.rows.is_empty());
    assert_eq!((r.inputs_considered, r.inputs_matched), (0, 0));
    assert!(r.markings.is_empty());

    // A withheld measure input is not a zero: internal clearance cannot see arr.
    let arr = metric::parse_yaml(
        "format: axiom.metric/v1\nname: arr_by_segment\nsource: customer\ndimensions:\n  - {name: segment, expr: segment}\nmeasures:\n  - {name: arr, expr: SUM(arr)}\n  - {name: customers, expr: COUNT()}\n",
    )
    .unwrap();
    let am = metric::compile(&arr, &def).unwrap();
    let viewer = sec(Classification::Internal, &[]);
    let s = snap(&w, &viewer, &def);
    let ctx = Ctx { snap: &s, sec: &viewer, def: Some(&def), as_of: as_of() };
    let r = eval::evaluate(&am, &ctx, 3, true).unwrap();
    assert_eq!(r.incomplete_inputs, 5);
    assert!(r.rows.iter().all(|x| x.measures["arr"].is_null()));
    assert_eq!(r.rows.iter().map(|x| x.measures["customers"].as_i64().unwrap()).sum::<i64>(), 5);
    assert!(r.certified);
}

fn issues(e: IntelError) -> String {
    match e {
        IntelError::Invalid(v) => v.iter().map(|i| format!("{}: {}", i.path, i.message)).collect::<Vec<_>>().join(" | "),
        other => other.to_string(),
    }
}

#[test]
fn metric_definitions_are_validated_and_reject_sql_and_joins() {
    let def = definition();
    let base = metric_yaml("paid = false");
    let cases: Vec<(String, &str)> = vec![
        (format!("{base}joins:\n  - {{name: c, source: contract, on: 'invoice.contract_id = c.id'}}\n"), "link paths"),
        (format!("{base}certified: true\n"), "certify operation"),
        (format!("{base}sql: SELECT 1\n"), "raw SQL"),
        (format!("{base}owner: me\n"), "unknown field"),
        (metric_yaml("amount > 0; DROP TABLE axiom.entities"), "raw SQL"),
        (metric_yaml("amount IN (SELECT amount FROM x)"), "raw SQL"),
        (metric_yaml("contract.customer.segment = 'platinum'"), "platinum"),
        (metric_yaml("paid > true"), "ordered"),
        (metric_yaml("amount = 'x'"), "does not fit"),
        (metric_yaml("nope = 1"), "no property"),
        (metric_yaml("amount"), "boolean"),
        (base.replace("source: invoice", "source: customer").replace("contract.customer.segment", "contracts.name"), "many"),
        (base.replace("SUM(amount)", "SUM(currency)"), "numeric"),
        (base.replace("SUM(amount)", "SUM(contract.customer.renewal_date)"), "numeric"),
        (base.replace("name: invoices", "name: currency"), "duplicate"),
        (base.replace("format: axiom.metric/v1", "format: other"), "axiom.metric/v1"),
        (base.replace("source: invoice", "source: ledger"), "not defined"),
        (base.replace("name: overdue_by_segment", "name: Bad-Name"), "snake"),
        (base.replace("expr: currency\n", "expr: currency.code\n"), "no link"),
        ("[1, 2]".to_string(), "mapping"),
        ("a: &a [*a]".to_string(), "YAML"),
        (format!("description: '{}'\n{base}", "x".repeat(70 * 1024)), "bytes"),
    ];
    for (doc, needle) in cases {
        let r = metric::parse_yaml(&doc).and_then(|s| metric::compile(&s, &def).map(|_| ()));
        let msg = match r {
            Ok(()) => panic!("accepted invalid metric (expected {needle}): {doc}"),
            Err(e) => issues(e),
        };
        assert!(msg.contains(needle), "expected '{needle}' in '{msg}'");
    }
    // Valid documents round-trip through canonical form with a stable hash.
    let s1 = metric::parse_yaml(&base).unwrap();
    let s2: metric::MetricSpec = serde_json::from_str(&s1.canonical_sha256().0).unwrap();
    assert_eq!(s1.canonical_sha256().1, s2.canonical_sha256().1);
}

mod non_interference {
    //! Property tests: whatever the caller cannot see (objects with markings they do not hold,
    //! and links touching them) never changes any result: amounts, counts, groups, rankings,
    //! labels, markings, explanations or insight ids.
    use super::*;
    use proptest::prelude::*;

    #[derive(Debug, Clone)]
    struct Gen {
        customers: Vec<(i64, bool, i64, bool)>,       // (arr, gbp?, health, hidden?)
        contracts: Vec<(usize, i64, i64, bool)>,      // (customer idx, value, end offset, hidden?)
        invoices: Vec<(usize, i64, i64, bool, bool)>, // (contract idx, amount, days overdue, paid, hidden?)
        hidden_noise: Vec<i64>,
    }

    fn arb() -> impl Strategy<Value = Gen> {
        (
            prop::collection::vec((0i64..50_000_000, any::<bool>(), 0i64..100, prop::bool::weighted(0.3)), 1..6),
            prop::collection::vec((0usize..6, 0i64..50_000_000, -30i64..400, prop::bool::weighted(0.3)), 0..10),
            prop::collection::vec((0usize..10, 1i64..5_000_000, 0i64..90, any::<bool>(), prop::bool::weighted(0.4)), 0..16),
            prop::collection::vec(0i64..9_000_000, 1..4),
        )
            .prop_map(|(customers, contracts, invoices, hidden_noise)| Gen { customers, contracts, invoices, hidden_noise })
    }

    /// Build the world; `hidden_variant` changes every hidden object's values and adds extra
    /// hidden invoices on visible contracts.
    fn build(g: &Gen, hidden_variant: Option<&[i64]>) -> World {
        let mut w = World::default();
        let mk = |hidden: bool| if hidden { vec!["secret"] } else { vec![] };
        let mut cust = Vec::new();
        for (i, (arr, gbp, health, hidden)) in g.customers.iter().enumerate() {
            let arr = if *hidden { hidden_variant.map_or(*arr, |n| n[0]) } else { *arr };
            let id = w.obj(
                &format!("c{i}"),
                "customer",
                "internal",
                &mk(*hidden),
                json!({"name": format!("Customer {i} (synthetic)"), "segment": "smb", "arr": arr, "currency": if *gbp { "GBP" } else { "EUR" }, "health_score": health}),
            );
            cust.push((id, if *gbp { "GBP" } else { "EUR" }));
        }
        let mut contracts = Vec::new();
        for (j, (ci, value, end, hidden)) in g.contracts.iter().enumerate() {
            let Some((cid, cur)) = cust.get(ci % cust.len()).copied() else { continue };
            let value = if *hidden { hidden_variant.map_or(*value, |n| n[n.len() - 1]) } else { *value };
            let k = w.obj(
                &format!("k{j}"),
                "contract",
                "internal",
                &mk(*hidden),
                json!({"name": format!("K{j}"), "contract_value": value, "currency": cur, "end_date": day(*end), "status": "active"}),
            );
            w.link("contract_with", k, cid, "fact", None);
            contracts.push((k, cur));
        }
        for (v, (ki, amount, overdue, paid, hidden)) in g.invoices.iter().enumerate() {
            if contracts.is_empty() {
                break;
            }
            let (k, cur) = contracts[ki % contracts.len()];
            let amount = if *hidden { hidden_variant.map_or(*amount, |n| n[0] + 1) } else { *amount };
            let marks: Vec<&str> = if *hidden { vec!["finance", "secret"] } else { vec!["finance"] };
            let inv = w.obj(
                &format!("i{v}"),
                "invoice",
                "confidential",
                &marks,
                json!({"name": format!("I{v}"), "amount": amount, "currency": cur, "due_date": day(-overdue), "paid": paid, "days_overdue": if *paid { 0 } else { *overdue }}),
            );
            w.link("invoice_for", inv, k, "fact", None);
        }
        if let Some(noise) = hidden_variant {
            for (z, n) in noise.iter().enumerate() {
                if let Some((k, cur)) = contracts.get(z % contracts.len().max(1)).copied() {
                    // Use ids far from the shared counter so visible ids stay identical.
                    let inv = Uuid::from_u128(0xF000_0000 + z as u128);
                    w.objects.push(ObjectRecord {
                        id: inv,
                        object_type: "invoice".into(),
                        classification: "confidential".into(),
                        markings: vec!["finance".into(), "secret".into()],
                        owner: None,
                        properties:
                            json!({"name": "noise", "amount": n, "currency": cur, "due_date": day(-30), "paid": false, "days_overdue": 30})
                                .as_object()
                                .unwrap()
                                .iter()
                                .map(|(a, b)| (a.clone(), b.clone()))
                                .collect(),
                        provenance: json!({}),
                        valid_from: now() - Duration::days(1),
                        valid_to: None,
                        synthetic: true,
                        version: 1,
                    });
                    w.links.push(LinkRecord {
                        id: Uuid::from_u128(0xF100_0000 + z as u128),
                        link_type: "invoice_for".into(),
                        source: inv,
                        target: k,
                        assertion: "fact".into(),
                        confidence: None,
                        evidence_ids: vec![],
                        provenance: json!({}),
                        synthetic: true,
                    });
                }
            }
        }
        w
    }

    fn results(w: &World, s: &SecurityContext, def: &OntologyDefinition, m: &metric::CompiledMetric) -> String {
        let snap = Snapshot::secure(w.objects.clone(), w.links.clone(), s, Some(def));
        let ctx = Ctx { snap: &snap, sec: s, def: Some(def), as_of: as_of() };
        let a = calc::analyse(&ctx, &NoModel).unwrap();
        let feed = insights(&a, None);
        let r = eval::evaluate(m, &ctx, 1, false).unwrap();
        serde_json::to_string(&(a, feed, r)).unwrap()
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(96))]
        #[test]
        fn hidden_objects_never_change_results(g in arb()) {
            let def = definition();
            let m = metric::compile(&metric::parse_yaml(&metric_yaml("paid = false")).unwrap(), &def).unwrap();
            let reader = sec(Classification::Confidential, &["finance"]);
            let base = results(&build(&g, None), &reader, &def, &m);
            let changed = results(&build(&g, Some(&g.hidden_noise)), &reader, &def, &m);
            prop_assert_eq!(base, changed);
        }

        #[test]
        fn visible_totals_equal_the_sum_over_visible_inputs(g in arb()) {
            let def = definition();
            let reader = sec(Classification::Confidential, &["finance"]);
            let w = build(&g, None);
            let snap = Snapshot::secure(w.objects.clone(), w.links.clone(), &reader, Some(&def));
            let ctx = Ctx { snap: &snap, sec: &reader, def: Some(&def), as_of: as_of() };
            let ex = calc::financial_exposure(&ctx).unwrap();
            for e in &ex {
                let mut want: BTreeMap<String, i64> = BTreeMap::new();
                for inv in &e.overdue_invoices {
                    *want.entry(inv.currency.clone()).or_insert(0) += inv.amount_minor;
                    let rec = w.objects.iter().find(|o| o.id == inv.invoice_id).unwrap();
                    prop_assert!(!rec.markings.contains(&"secret".to_string()), "a hidden invoice was used");
                }
                prop_assert_eq!(&e.overdue.value, &want);
            }
        }
    }
}

/// Benchmark (recorded, generous bound): the secure snapshot gate plus a full analysis over
/// ~14,000 synthetic objects and ~12,000 links in one process, no database. Measured before any
/// additional graph database is considered (directive section 10).
#[test]
fn benchmark_full_analysis_14k_objects() {
    let def = definition();
    let mut w = World::default();
    for i in 0..2_000i64 {
        let cur = if i % 3 == 0 { "EUR" } else { "GBP" };
        let c = w.obj(
            &format!("bc{i}"),
            "customer",
            "internal",
            &[],
            json!({"name": format!("Bench {i} (synthetic)"), "segment": "smb", "arr": 1_000 + i, "currency": cur, "health_score": i % 100}),
        );
        let k = w.obj(
            &format!("bk{i}"),
            "contract",
            "internal",
            &[],
            json!({"name": format!("BK{i}"), "contract_value": 10_000 + i, "currency": cur, "end_date": day(i % 200), "status": "active"}),
        );
        w.link("contract_with", k, c, "fact", None);
        for j in 0..3i64 {
            let inv = w.obj(
                &format!("bi{i}-{j}"),
                "invoice",
                "confidential",
                &["finance"],
                json!({"name": format!("BI{i}-{j}"), "amount": 100 + j, "currency": cur, "due_date": day(-j), "paid": j == 0, "days_overdue": j}),
            );
            w.link("invoice_for", inv, k, "fact", None);
        }
        let u = w.obj(
            &format!("bu{i}"),
            "product_usage",
            "internal",
            &[],
            json!({"name": format!("BU{i}"), "period": day(-30), "active_users": i % 100, "licensed_users": 100}),
        );
        w.link("usage_of", u, c, "fact", None);
        let p = w.obj(
            &format!("bp{i}"),
            "project",
            "internal",
            &[],
            json!({"name": format!("BP{i}"), "status": if i % 7 == 0 { "delayed" } else { "on_track" }}),
        );
        w.link("delivers", p, k, "fact", None);
    }
    let fiona = sec(Classification::Confidential, &["finance"]);
    let started = std::time::Instant::now();
    let s = snap(&w, &fiona, &def);
    let ctx = Ctx { snap: &s, sec: &fiona, def: Some(&def), as_of: as_of() };
    let a = calc::analyse(&ctx, &NoModel).unwrap();
    let feed = insights(&a, None);
    let elapsed = started.elapsed();
    let msg = format!(
        "objects={} links={} exposed={} insights={} elapsed_ms={}",
        s.len(),
        s.link_count(),
        a.exposure.len(),
        feed.len(),
        elapsed.as_millis()
    );
    axiom_evidence::Evidence::new("intelligence-m4-engine", "IE-BENCH-001-full-analysis-14k")
        .controls(&["DIRECTIVE-M4-BENCHMARK"])
        .expected("secure snapshot + full analysis + insights over 14,000 objects / 12,000 links (debug build, shared runner) < 60 s")
        .outcome(elapsed.as_secs() < 60, msg.clone());
    println!("benchmark: {msg}");
    assert_eq!(s.len(), 14_000);
    assert_eq!(s.link_count(), 12_000);
    assert!(elapsed.as_secs() < 60, "analysis took {elapsed:?}");
}

// -------------------------------------------------------------------------------------------
// Link assertion levels (review MAJOR-1, MINOR-2) and markings over everything read (MAJOR-2,
// MINOR-1).
// -------------------------------------------------------------------------------------------

/// Every amount, score, band, feature and label of an analysis (not markings, explanations or
/// annotations). Exposure entries that only carry non-fact annotations are left out.
fn numbers(a: &calc::Analysis) -> Value {
    json!({
        "exposure": a.exposure.iter().filter(|e| !e.affected_contracts.is_empty()).map(|e| json!({
            "customer": e.customer_id,
            "overdue": e.overdue.value, "overdue_label": e.overdue.label,
            "cvar": e.contract_value_at_risk.value, "cvar_label": e.contract_value_at_risk.label,
            "invoices": e.overdue_invoices.iter().map(|i| (i.invoice_id, i.amount_minor, i.label)).collect::<Vec<_>>(),
            "contracts": e.affected_contracts.iter().map(|k| (k.contract_id, k.label, k.reasons.iter().map(|r| (r.rule.clone(), r.label)).collect::<Vec<_>>())).collect::<Vec<_>>(),
            "projects": e.contributing_projects.iter().map(|p| (p.contract_id, p.project_id, p.label)).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
        "renewal": a.renewal.iter().map(|r| json!({"customer": r.customer_id, "score": r.score, "band": r.band, "label": r.label, "signals": r.signals, "features": r.features})).collect::<Vec<_>>(),
        "margin": a.margin.iter().map(|m| (m.contract_id, m.overrun_pct, m.margin_at_risk_minor, m.label)).collect::<Vec<_>>(),
        "expansion": a.expansion.iter().map(|x| (x.customer_id, x.utilisation_bp, x.health_score, x.label)).collect::<Vec<_>>(),
        "concentration": a.concentration.by_currency.iter().map(|c| (c.currency.clone(), c.total_arr_minor, c.top_share_bp, c.hhi_bp)).collect::<Vec<_>>(),
    })
}

/// (insight id, amounts, score, label) per feed item.
type FeedNumbers = Vec<(String, BTreeMap<String, i64>, Option<u32>, Label)>;

fn feed_numbers(a: &calc::Analysis) -> FeedNumbers {
    insights(a, None).into_iter().map(|i| (i.id, i.amounts, i.score, i.label)).collect()
}

fn overdue_invoice(w: &mut World, key: &str, amount: i64, cur: &str) -> Uuid {
    w.obj(
        key,
        "invoice",
        "confidential",
        &["finance"],
        json!({"name": format!("{key} (synthetic)"), "amount": amount, "currency": cur, "due_date": day(-40), "paid": false, "days_overdue": 40}),
    )
}

#[test]
fn inferred_and_predicted_structural_links_never_change_fact_totals_or_scores() {
    let def = definition();
    let fiona = sec(Classification::Confidential, &["finance"]);
    let base_w = dataset();
    let s = snap(&base_w, &fiona, &def);
    let base = calc::analyse(&Ctx { snap: &s, sec: &fiona, def: Some(&def), as_of: as_of() }, &NoModel).unwrap();

    let mut w = dataset();
    let (cn, cc, prjc) = (w.k("contract-n"), w.k("contract-c"), w.k("prj-c"));
    let (custn, custt, custc, custa) = (w.k("cust-n"), w.k("cust-t"), w.k("cust-c"), w.k("cust-a"));
    let mut extra: BTreeMap<&str, Uuid> = BTreeMap::new();
    // contract_with: large in-window contracts with FACT overdue invoices, joined to their
    // customer only by a PREDICTED / INFERRED link.
    for (key, cust, level, tag) in
        [("x", custn, "predicted", "contract_with-predicted"), ("y", custt, "inferred", "contract_with-inferred")]
    {
        let k = w.obj(
            &format!("contract-{key}"),
            "contract",
            "internal",
            &[],
            json!({"name": format!("C-{key} (synthetic)"), "contract_value": 99_000_000, "currency": "EUR", "start_date": day(-100), "end_date": day(20), "status": "active"}),
        );
        extra.insert(tag, w.link("contract_with", k, cust, level, Some(0.6)));
        let inv = overdue_invoice(&mut w, &format!("inv-{key}"), 3_000_000, "EUR");
        w.link("invoice_for", inv, k, "fact", None);
    }
    // invoice_for: overdue invoices joined to FACT contracts by INFERRED / PREDICTED links.
    let inv_i = overdue_invoice(&mut w, "inv-n-inferred", 7_000_000, "EUR");
    extra.insert("invoice_for-inferred", w.link("invoice_for", inv_i, cn, "inferred", Some(0.5)));
    let inv_p = overdue_invoice(&mut w, "inv-c-predicted", 7_000_000, "USD");
    extra.insert("invoice_for-predicted", w.link("invoice_for", inv_p, cc, "predicted", Some(0.5)));
    // delivers / depends_on: delayed projects reachable from Charlie's contract only through
    // non-fact links (directly, and through the on-track project that does deliver it).
    let d1 = w.obj(
        "prj-d1",
        "project",
        "internal",
        &[],
        json!({"name": "Delayed one (synthetic)", "status": "delayed", "contractual_milestone": true}),
    );
    let d2 = w.obj(
        "prj-d2",
        "project",
        "internal",
        &[],
        json!({"name": "Delayed two (synthetic)", "status": "at_risk", "contractual_milestone": true}),
    );
    extra.insert("delivers-predicted", w.link("delivers", d1, cc, "predicted", Some(0.4)));
    extra.insert("delivers-inferred", w.link("delivers", d2, cc, "inferred", Some(0.7)));
    extra.insert("depends_on-inferred", w.link("depends_on", prjc, d1, "inferred", Some(0.7)));
    extra.insert("depends_on-predicted", w.link("depends_on", prjc, d2, "predicted", Some(0.3)));
    // usage_of / ticket_for: a newer, very low usage record on Charlie and an open sev1 on Alfa
    // (which would add renewal points and veto Alfa's expansion if they were followed).
    let u = w.obj(
        "usage-c-new",
        "product_usage",
        "internal",
        &[],
        json!({"name": "Usage c new (synthetic)", "period": day(-1), "active_users": 1, "licensed_users": 100}),
    );
    extra.insert("usage_of-predicted", w.link("usage_of", u, custc, "predicted", Some(0.5)));
    let t = w.obj(
        "tck-a",
        "support_ticket",
        "internal",
        &[],
        json!({"name": "Outage (synthetic)", "severity": "sev1", "status": "open", "opened_at": day(-2)}),
    );
    extra.insert("ticket_for-inferred", w.link("ticket_for", t, custa, "inferred", Some(0.5)));

    let s2 = snap(&w, &fiona, &def);
    let a = calc::analyse(&Ctx { snap: &s2, sec: &fiona, def: Some(&def), as_of: as_of() }, &NoModel).unwrap();
    assert_eq!(numbers(&a), numbers(&base), "a non-fact link changed an amount, score, feature or label");
    assert_eq!(feed_numbers(&a), feed_numbers(&base), "a non-fact link changed the insight feed");

    let n = a.exposure.iter().find(|e| e.customer_id == custn).unwrap();
    assert_eq!(n.overdue.value, money(&[("EUR", 4_800_000)]));
    assert_eq!(n.overdue.label, Label::Derived);
    assert_eq!(n.contract_value_at_risk.value, money(&[("EUR", 48_000_000)]));
    let lbl = |links: &Vec<calc::LinkAnnotation>, key: &str| links.iter().find(|x| x.link_id == extra[key]).map(|x| x.label);
    assert_eq!(lbl(&n.non_fact_links, "contract_with-predicted"), Some(Label::Predicted));
    assert_eq!(lbl(&n.non_fact_links, "invoice_for-inferred"), Some(Label::Inferred));
    let tg = a.exposure.iter().find(|e| e.customer_id == custt).unwrap();
    assert_eq!(tg.overdue.value, money(&[("GBP", 1_250_000)]));
    assert_eq!(lbl(&tg.non_fact_links, "contract_with-inferred"), Some(Label::Inferred));
    // Charlie: annotations only, zero totals, no affected contract, no feed item.
    let c = a.exposure.iter().find(|e| e.customer_id == custc).expect("charlie carries annotations");
    assert!(c.affected_contracts.is_empty() && c.overdue.value.is_empty() && c.contract_value_at_risk.value.is_empty());
    for key in ["invoice_for-predicted", "delivers-predicted", "delivers-inferred", "depends_on-inferred", "depends_on-predicted"] {
        assert!(lbl(&c.non_fact_links, key).is_some(), "{key} not reported");
    }
    assert!(c.markings.contains("finance"), "the predicted invoice was read, so its marking is carried");
    let rc = a.renewal.iter().find(|r| r.customer_id == custc).unwrap();
    assert_eq!(rc.score, 0);
    assert_eq!(lbl(&rc.non_fact_links, "usage_of-predicted"), Some(Label::Predicted));
    let ra = a.renewal.iter().find(|r| r.customer_id == custa).unwrap();
    assert_eq!(ra.score, 0);
    assert_eq!(lbl(&ra.non_fact_links, "ticket_for-inferred"), Some(Label::Inferred));
    assert!(a.expansion.iter().any(|x| x.customer_id == custa), "a non-fact ticket does not veto expansion");
    // The base dataset has no non-fact structural links, so nothing is annotated there.
    assert!(base.exposure.iter().all(|e| e.non_fact_links.is_empty()));
    assert!(base.renewal.iter().all(|r| r.non_fact_links.is_empty()));
}

#[test]
fn markings_cover_every_object_read_not_only_fired_signals() {
    let def = definition();
    let mut w = dataset();
    let custt = w.k("cust-t");
    // Tango: an active contract far outside the renewal window, and a newer healthy usage record;
    // neither fires a signal, both feed features or decide which contracts are active.
    let k = w.obj(
        "contract-t-late",
        "contract",
        "internal",
        &["legal"],
        json!({"name": "C-t-late (synthetic)", "contract_value": 1_000, "currency": "GBP", "start_date": day(-10), "end_date": day(400), "status": "active"}),
    );
    w.link("contract_with", k, custt, "fact", None);
    let u = w.obj(
        "usage-t-new",
        "product_usage",
        "internal",
        &["ops"],
        json!({"name": "Usage t new (synthetic)", "period": day(-1), "active_users": 90, "licensed_users": 100}),
    );
    w.link("usage_of", u, custt, "fact", None);
    let reader = sec(Classification::Confidential, &["finance", "legal", "ops"]);
    let s = snap(&w, &reader, &def);
    let ctx = Ctx { snap: &s, sec: &reader, def: Some(&def), as_of: as_of() };
    let rr = calc::renewal_risk(&ctx, &NoModel);
    let t = rr.iter().find(|r| r.customer_id == custt).unwrap();
    assert_eq!(t.score, 0);
    assert!(t.signals.is_empty());
    assert_eq!(t.features.utilisation_bp, Some(9_000));
    assert_eq!(t.features.days_to_renewal, Some(300));
    assert!(t.markings.contains("legal"), "out-of-window contract was read: {:?}", t.markings);
    assert!(t.markings.contains("ops"), "latest usage record was read: {:?}", t.markings);
    let ex = calc::financial_exposure(&ctx).unwrap();
    let te = ex.iter().find(|e| e.customer_id == custt).unwrap();
    assert!(te.overdue.markings.contains("legal"), "the active-contract scan read the marked contract");
    assert!(te.markings.contains("legal"));
    let xs = calc::expansion_signals(&ctx);
    let tx = xs.iter().find(|x| x.customer_id == custt).unwrap();
    assert_eq!(tx.utilisation_bp, 9_000);
    assert!(tx.markings.contains("ops"));
    let feed = insights(&calc::analyse(&ctx, &NoModel).unwrap(), None);
    let fx = feed.iter().find(|i| i.category == "expansion" && i.subject.object_id == custt).unwrap();
    assert!(fx.markings.contains("ops"));
    let fe = feed.iter().find(|i| i.category == "financial_exposure" && i.subject.object_id == custt).unwrap();
    assert!(fe.markings.contains("legal"));
}

#[test]
fn metric_follows_fact_links_by_default_and_marks_filter_examined_rows() {
    let def = definition();
    let mut w = dataset();
    let (cn, cc) = (w.k("contract-n"), w.k("contract-c"));
    // MINOR-1: a paid invoice the filter excludes carries an extra marking.
    let paid = w.obj(
        "inv-c-audit",
        "invoice",
        "confidential",
        &["finance", "audit"],
        json!({"name": "INV-c-audit (synthetic)", "amount": 10, "currency": "USD", "due_date": day(-5), "paid": true, "days_overdue": 0}),
    );
    w.link("invoice_for", paid, cc, "fact", None);
    // MINOR-2: overdue invoices joined to an enterprise contract by inferred / predicted links.
    let inf = overdue_invoice(&mut w, "inv-n-inf", 700, "EUR");
    w.link("invoice_for", inf, cn, "inferred", Some(0.6));
    let pre = overdue_invoice(&mut w, "inv-n-pre", 900, "EUR");
    w.link("invoice_for", pre, cn, "predicted", Some(0.4));
    let reader = sec(Classification::Confidential, &["finance", "audit"]);
    let s = snap(&w, &reader, &def);
    let ctx = Ctx { snap: &s, sec: &reader, def: Some(&def), as_of: as_of() };
    let amount = |r: &eval::MetricResult, cur: &str, seg: Value| {
        r.rows
            .iter()
            .find(|x| x.dimensions["currency"] == json!(cur) && x.dimensions["segment"] == seg)
            .map(|x| x.measures["overdue_amount"].clone())
    };

    let spec = metric::parse_yaml(&metric_yaml("paid = false AND days_overdue > 0")).unwrap();
    assert!(!spec.include_inferred);
    assert!(!spec.canonical_sha256().0.contains("include_inferred"), "default keeps existing hashes");
    let m = metric::compile(&spec, &def).unwrap();
    let r = eval::evaluate(&m, &ctx, 1, false).unwrap();
    assert!(r.markings.contains("audit"), "filter-excluded row was read: {:?}", r.markings);
    assert_eq!(amount(&r, "EUR", json!("enterprise")), Some(json!(4_800_000)), "non-fact links are not followed by default");
    assert_eq!(amount(&r, "EUR", Value::Null), Some(json!(1_600)));
    assert_eq!(amount(&r, "GBP", json!("mid_market")), Some(json!(1_250_000)));
    assert_eq!(r.non_fact_links_skipped, 2);
    assert_eq!(r.label, Label::Derived);
    assert!(!r.include_inferred);

    let spec = metric::parse_yaml(&format!("{}include_inferred: true\n", metric_yaml("paid = false AND days_overdue > 0"))).unwrap();
    assert!(spec.include_inferred);
    let m = metric::compile(&spec, &def).unwrap();
    let r = eval::evaluate(&m, &ctx, 1, false).unwrap();
    assert_eq!(amount(&r, "EUR", json!("enterprise")), Some(json!(4_800_700)), "opt-in follows inferred links");
    assert_eq!(amount(&r, "EUR", Value::Null), Some(json!(900)), "predicted links are never followed");
    assert_eq!(r.non_fact_links_skipped, 1);
    assert_eq!(r.label, Label::Inferred);
    assert!(r.include_inferred);
}

mod assertion_levels {
    //! Property test: for random assertion levels on every structural link, the analysis equals
    //! the analysis of the same world with every non-fact link removed (amounts, scores, bands,
    //! features, labels, feed amounts); every annotation is INFERRED or PREDICTED and names a
    //! non-fact link.
    use super::*;
    use proptest::prelude::*;

    const LEVELS: [&str; 3] = ["fact", "inferred", "predicted"];

    #[derive(Debug, Clone)]
    struct G {
        customers: Vec<(i64, i64)>,                    // (arr, health)
        contracts: Vec<(usize, i64, i64, usize)>,      // (customer, value, end offset, level)
        invoices: Vec<(usize, i64, i64, bool, usize)>, // (contract, amount, days overdue, paid, level)
        projects: Vec<(usize, u8, usize)>,             // (contract, status, delivers level)
        deps: Vec<(usize, usize, usize)>,              // (project, project, level)
        usages: Vec<(usize, i64, i64, usize)>,         // (customer, active users, period offset, level)
        tickets: Vec<(usize, bool, usize)>,            // (customer, sev1?, level)
    }

    fn arb() -> impl Strategy<Value = G> {
        use prop::collection::vec;
        (
            vec((0i64..50_000_000, 0i64..100), 1..5),
            vec((0usize..5, 0i64..50_000_000, -30i64..300, 0usize..3), 0..8),
            vec((0usize..8, 1i64..5_000_000, 0i64..90, any::<bool>(), 0usize..3), 0..12),
            vec((0usize..8, 0u8..3, 0usize..3), 0..6),
            vec((0usize..6, 0usize..6, 0usize..3), 0..6),
            vec((0usize..5, 0i64..=100, -60i64..0, 0usize..3), 0..6),
            vec((0usize..5, any::<bool>(), 0usize..3), 0..6),
        )
            .prop_map(|(customers, contracts, invoices, projects, deps, usages, tickets)| G {
                customers,
                contracts,
                invoices,
                projects,
                deps,
                usages,
                tickets,
            })
    }

    fn build(g: &G) -> World {
        let mut w = World::default();
        let cust: Vec<Uuid> = g
            .customers
            .iter()
            .enumerate()
            .map(|(i, (arr, health))| {
                w.obj(
                    &format!("c{i}"),
                    "customer",
                    "internal",
                    &[],
                    json!({"name": format!("Customer {i} (synthetic)"), "segment": "smb", "arr": arr, "currency": "EUR", "health_score": health}),
                )
            })
            .collect();
        let mut contracts = Vec::new();
        for (j, (ci, value, end, lv)) in g.contracts.iter().enumerate() {
            let k = w.obj(
                &format!("k{j}"),
                "contract",
                "internal",
                &[],
                json!({"name": format!("K{j}"), "contract_value": value, "currency": "EUR", "end_date": day(*end), "status": "active"}),
            );
            w.link("contract_with", k, cust[ci % cust.len()], LEVELS[*lv], Some(0.5));
            contracts.push(k);
        }
        if !contracts.is_empty() {
            for (v, (ki, amount, overdue, paid, lv)) in g.invoices.iter().enumerate() {
                let inv = w.obj(
                    &format!("i{v}"),
                    "invoice",
                    "confidential",
                    &["finance"],
                    json!({"name": format!("I{v}"), "amount": amount, "currency": "EUR", "due_date": day(-overdue), "paid": paid, "days_overdue": if *paid { 0 } else { *overdue }}),
                );
                w.link("invoice_for", inv, contracts[ki % contracts.len()], LEVELS[*lv], Some(0.5));
            }
            let mut projects = Vec::new();
            for (p, (ki, st, lv)) in g.projects.iter().enumerate() {
                let status = ["on_track", "at_risk", "delayed"][usize::from(*st)];
                let id = w.obj(&format!("p{p}"), "project", "internal", &[], json!({"name": format!("P{p}"), "status": status}));
                w.link("delivers", id, contracts[ki % contracts.len()], LEVELS[*lv], Some(0.5));
                projects.push(id);
            }
            if !projects.is_empty() {
                for (a, b, lv) in &g.deps {
                    let (a, b) = (projects[a % projects.len()], projects[b % projects.len()]);
                    if a != b {
                        w.link("depends_on", a, b, LEVELS[*lv], Some(0.5));
                    }
                }
            }
        }
        for (x, (ci, active, period, lv)) in g.usages.iter().enumerate() {
            let u = w.obj(
                &format!("u{x}"),
                "product_usage",
                "internal",
                &[],
                json!({"name": format!("U{x}"), "period": day(*period), "active_users": active, "licensed_users": 100}),
            );
            w.link("usage_of", u, cust[ci % cust.len()], LEVELS[*lv], Some(0.5));
        }
        for (x, (ci, sev1, lv)) in g.tickets.iter().enumerate() {
            let t = w.obj(
                &format!("t{x}"),
                "support_ticket",
                "internal",
                &[],
                json!({"name": format!("T{x}"), "severity": if *sev1 { "sev1" } else { "sev3" }, "status": "open"}),
            );
            w.link("ticket_for", t, cust[ci % cust.len()], LEVELS[*lv], Some(0.5));
        }
        w
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(96))]
        #[test]
        fn non_fact_links_never_change_fact_or_derived_results(g in arb()) {
            let def = definition();
            let reader = sec(Classification::Confidential, &["finance"]);
            let w = build(&g);
            let full = Snapshot::secure(w.objects.clone(), w.links.clone(), &reader, Some(&def));
            let facts_only = Snapshot::secure(
                w.objects.clone(),
                w.links.iter().filter(|l| l.assertion == "fact").cloned().collect::<Vec<_>>(),
                &reader,
                Some(&def),
            );
            let a = calc::analyse(&Ctx { snap: &full, sec: &reader, def: Some(&def), as_of: as_of() }, &NoModel).unwrap();
            let b = calc::analyse(&Ctx { snap: &facts_only, sec: &reader, def: Some(&def), as_of: as_of() }, &NoModel).unwrap();
            prop_assert_eq!(numbers(&a), numbers(&b));
            prop_assert_eq!(feed_numbers(&a), feed_numbers(&b));
            let non_fact: BTreeSet<Uuid> = w.links.iter().filter(|l| l.assertion != "fact").map(|l| l.id).collect();
            let annotations = a
                .exposure
                .iter()
                .flat_map(|e| e.non_fact_links.iter())
                .chain(a.renewal.iter().flat_map(|r| r.non_fact_links.iter()))
                .chain(a.margin.iter().flat_map(|m| m.non_fact_links.iter()))
                .chain(a.expansion.iter().flat_map(|x| x.non_fact_links.iter()));
            for n in annotations {
                prop_assert!(matches!(n.label, Label::Inferred | Label::Predicted));
                prop_assert!(non_fact.contains(&n.link_id));
            }
            for e in &a.exposure {
                prop_assert_eq!(e.overdue.label, Label::Derived);
                prop_assert!(e.overdue_invoices.iter().all(|i| i.label == Label::Fact));
            }
        }
    }
}
