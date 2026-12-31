//! M6 engine tests: definitions, status rules (activities vs verified outcomes), deterministic
//! attribution (golden numbers + properties), ledger model (golden fee, immutability property),
//! feed rules, and the action-taken event interface. Synthetic values only.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use axiom_authorization::Classification;
use axiom_contracts::{EventEnvelope, MetricDirection, TenantId};
use axiom_intelligence::Label;
use axiom_intelligence::insight::{INSIGHT_SCHEMA, Insight, InsightKind, Severity, SubjectRef};
use axiom_outcomes::actions::{ACTION_TAKEN_EVENT_TYPE, ACTION_TAKEN_SCHEMA, ActionSource, ActionStatus, ActionTaken, ActionTakenEvent};
use axiom_outcomes::attribution::{Confidence, Method, attribute};
use axiom_outcomes::contract::{OutcomeContractSpec, UnitCurrency, unit_currency};
use axiom_outcomes::feed::{self, FeedStatus};
use axiom_outcomes::ledger::{self, EntryKind, MemLedger};
use axiom_outcomes::observe::{Observation, Reader, Series, visible};
use axiom_outcomes::progress::{OutcomeStatus, evaluate};
use axiom_outcomes::spec::OutcomeSpec;
use axiom_outcomes::{Decimal, money};
use chrono::{DateTime, Duration, NaiveDate, TimeZone, Utc};
use proptest::prelude::*;
use serde_json::json;
use uuid::Uuid;

fn d(s: &str) -> Decimal {
    Decimal::parse(s).unwrap()
}

fn t0() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2027, 1, 15, 12, 0, 0).unwrap()
}

fn spec_json() -> serde_json::Value {
    json!({
        "format": "axiom.outcome/v1",
        "name": "reduce_overdue_eur",
        "title": "Reduce overdue EUR invoices (synthetic)",
        "objective": "Recover overdue receivables",
        "category": "financial_risk",
        "kpi": {"metric": "overdue_by_segment", "metric_version": 1, "measure": "overdue_amount",
                "dimensions": {"currency": "EUR", "segment": "enterprise"}, "empty_as_zero": true},
        "direction": "decrease",
        "unit": "EUR_minor",
        "baseline": {"value": "4800000", "as_of": "2027-01-01"},
        "target": {"value": "0", "by": "2027-03-31"},
        "measurement": {"start": "2027-01-01", "end": "2027-03-31"},
        "owner": "finance-ops (synthetic)",
        "risk_class": "medium",
        "value_assumption": {"per_unit": "0.001", "currency": "EUR", "rationale": "1% of recovered amount, minor units (assumption)"},
        "attribution": {"window_days": 30},
        "markings": ["finance"]
    })
}

fn spec() -> OutcomeSpec {
    OutcomeSpec::parse_json(spec_json().to_string().as_bytes()).unwrap()
}

fn obs(series: Series, value: &str, at: DateTime<Utc>, label: Label, markings: &[&str]) -> Observation {
    Observation {
        id: Uuid::from_u128(at.timestamp() as u128 * 10 + if series == Series::Kpi { 1 } else { 2 }),
        outcome: "reduce_overdue_eur".into(),
        outcome_version: 1,
        series,
        value: d(value),
        label,
        complete: true,
        exact: true,
        observed_at: at,
        metric: "overdue_by_segment".into(),
        metric_version: 1,
        metric_sha256: "0".repeat(64),
        markings: markings.iter().map(|m| m.to_string()).collect(),
        clearance: Classification::Confidential,
        evidence: vec![],
        measured_by: "fiona".into(),
    }
}

fn action(at: DateTime<Utc>, status: ActionStatus, n: u128) -> ActionTaken {
    ActionTaken {
        id: Uuid::from_u128(1_000 + n),
        event: ActionTakenEvent {
            schema: ACTION_TAKEN_SCHEMA.into(),
            event_id: Uuid::from_u128(2_000 + n),
            idempotency_key: format!("k-{n}"),
            action_type: "open_exposure_review".into(),
            source: ActionSource::Agent,
            executed_by: "collections-agent (synthetic)".into(),
            status,
            occurred_at: at,
            outcome: Some("reduce_overdue_eur".into()),
            recommendation_id: None,
            insight_id: Some(format!("ins_{}", "a".repeat(32))),
            targets: vec![],
            evidence: vec![],
            markings: ["finance".to_string()].into_iter().collect(),
            approval_ref: None,
        },
        reported_by: "olga".into(),
        recorded_at: at,
        clearance: Classification::Internal,
    }
}

fn fiona() -> Reader {
    Reader { clearance: Classification::Confidential, markings: ["finance".to_string()].into_iter().collect() }
}

fn alice() -> Reader {
    Reader { clearance: Classification::Confidential, markings: BTreeSet::new() }
}

#[test]
fn definitions_validate() {
    assert_eq!(spec().name, "reduce_overdue_eur");
    assert_eq!(spec().sha256(), spec().sha256());
    let bad = |patch: serde_json::Value| {
        let mut v = spec_json();
        for (k, x) in patch.as_object().unwrap() {
            v[k] = x.clone();
        }
        OutcomeSpec::parse_json(v.to_string().as_bytes()).is_err()
    };
    assert!(bad(json!({"format": "axiom.outcome/v2"})));
    assert!(bad(json!({"name": "Bad Name"})));
    assert!(bad(json!({"target": {"value": "9999999", "by": "2027-03-31"}})), "decrease target above baseline");
    assert!(bad(json!({"measurement": {"start": "2027-04-01", "end": "2027-03-31"}})));
    assert!(bad(json!({"markings": ["Not A Label"]})));
    assert!(bad(json!({"baseline": {"value": 4800000.5, "as_of": "2027-01-01"}})), "floats are refused");
    assert!(bad(json!({"sql": "SELECT 1"})), "unknown keys are refused");
    assert!(bad(json!({"kpi": {"metric": "m", "metric_version": 0, "measure": "x"}})), "metric version must be pinned");
    assert!(bad(json!({"value_assumption": {"per_unit": "1", "currency": "XXX", "rationale": "r"}})));
    assert!(OutcomeSpec::parse_json(&[b' '; 70 * 1024]).is_err(), "size cap");
}

#[test]
fn verified_outcome_is_not_completed_activity() {
    let s = spec();
    let day = NaiveDate::from_ymd_opt(2027, 1, 20).unwrap();
    // Two completed actions, no observation after them: activities, not an outcome.
    let acts = [action(t0(), ActionStatus::Completed, 1), action(t0(), ActionStatus::Completed, 2)];
    let acts_ref: Vec<&ActionTaken> = acts.iter().collect();
    let o1 = obs(Series::Kpi, "4800000", t0() - Duration::days(1), Label::Derived, &["finance"]);
    let p = evaluate(&s, &[&o1], &acts_ref, day);
    assert_eq!(p.status, OutcomeStatus::InProgress);
    assert_eq!(p.actions_completed, 2);
    // Target met with a DERIVED, complete observation: verified.
    let o2 = obs(Series::Kpi, "0", t0() + Duration::days(2), Label::Derived, &["finance"]);
    let p = evaluate(&s, &[&o1, &o2], &acts_ref, day);
    assert_eq!(p.status, OutcomeStatus::Verified);
    assert_eq!(p.improvement, Some(d("4800000")));
    assert_eq!(p.improvement_label, Some(Label::Derived));
    assert_eq!(p.progress_bp, Some(10_000));
    // Target met only on an INFERRED observation: not verified.
    let o3 = obs(Series::Kpi, "0", t0() + Duration::days(3), Label::Inferred, &["finance"]);
    let p = evaluate(&s, &[&o1, &o3], &acts_ref, day);
    assert_eq!(p.status, OutcomeStatus::TargetMetUnverified);
    // Worse than baseline: at risk; past the target date unmet: breached.
    let o4 = obs(Series::Kpi, "5000000", t0() + Duration::days(3), Label::Derived, &["finance"]);
    assert_eq!(evaluate(&s, &[&o4], &[], day).status, OutcomeStatus::AtRisk);
    assert_eq!(evaluate(&s, &[&o4], &[], NaiveDate::from_ymd_opt(2027, 4, 1).unwrap()).status, OutcomeStatus::Breached);
    assert_eq!(evaluate(&s, &[], &acts_ref, day).status, OutcomeStatus::NotMeasured);
}

#[test]
fn attribution_golden_before_after() {
    let s = spec();
    let b = obs(Series::Kpi, "4800000", t0() - Duration::hours(1), Label::Derived, &["finance"]);
    let a = obs(Series::Kpi, "0", t0() + Duration::hours(1), Label::Derived, &["finance"]);
    let act = action(t0(), ActionStatus::Completed, 1);
    let r = attribute(&s, &[&b, &a], &[&act], &[]);
    assert_eq!(r.method, Method::BeforeAfter);
    assert_eq!(r.measured_change, Some(d("-4800000")));
    assert_eq!(r.measured_improvement, Some(d("4800000")));
    assert_eq!(r.measured_label, Some(Label::Derived));
    assert_eq!(r.attributed_improvement, Some(d("4800000")));
    assert_eq!(r.attributed_label, Some(Label::Inferred), "a causal claim is never FACT or DERIVED");
    assert_eq!(r.confidence, Confidence::Medium);
    assert_eq!(r.shares.len(), 1);
    assert!(r.caveats.iter().any(|c| c.contains("no control series")));
    assert!(r.markings.contains("finance"));
    // Ledger: estimated entry 4,800,000 * 0.001 = 4800.00 EUR, INFERRED.
    let e = ledger::estimated(&s, 1, &r).unwrap();
    assert_eq!((e.kind, e.amount.to_string(), e.label), (EntryKind::Estimated, "4800.000000".to_string(), Label::Inferred));
    // Contracted: 2% of the measured improvement valued at 0.01 EUR per KPI unit = 960.00 EUR, DERIVED.
    let c = contract();
    let e = ledger::contracted(&s, 1, &c, 1, &r).unwrap();
    assert_eq!(
        (e.kind, e.amount.to_string(), e.label, e.currency.as_str()),
        (EntryKind::Contracted, "960.000000".into(), Label::Derived, "EUR")
    );
    assert!(e.markings.contains("finance"));
}

fn contract() -> OutcomeContractSpec {
    OutcomeContractSpec::parse_json(
        json!({
            "format": "axiom.outcome_contract/v1", "name": "overdue_recovery_fee", "title": "Overdue recovery success fee (synthetic)",
            "outcome": "reduce_overdue_eur", "outcome_version": 1, "currency": "EUR",
            "success_fee": {"rate": "0.02", "kpi_unit_value": "0.01"}, "cap": "5000",
            "basis": "measured_improvement", "billing_period": {"start": "2027-01-01", "end": "2027-03-31"}
        })
        .to_string()
        .as_bytes(),
    )
    .unwrap()
}

#[test]
fn attribution_golden_difference_in_differences() {
    let mut s = spec();
    s.control = Some(axiom_outcomes::spec::KpiBinding {
        metric: "overdue_by_segment".into(),
        metric_version: 1,
        measure: "overdue_amount".into(),
        dimensions: [("currency".to_string(), json!("GBP"))].into_iter().collect(),
        empty_as_zero: false,
    });
    let pts = [
        obs(Series::Kpi, "100", t0() - Duration::days(2), Label::Derived, &[]),
        obs(Series::Kpi, "70", t0() + Duration::days(2), Label::Derived, &[]),
        obs(Series::Control, "100", t0() - Duration::days(2), Label::Derived, &[]),
        obs(Series::Control, "90", t0() + Duration::days(2), Label::Derived, &[]),
    ];
    let refs: Vec<&Observation> = pts.iter().collect();
    let acts = [action(t0(), ActionStatus::Completed, 1), action(t0() + Duration::days(1), ActionStatus::Completed, 2)];
    let r = attribute(&s, &refs, &[&acts[0], &acts[1]], &[]);
    assert_eq!(r.method, Method::BeforeAfterControl);
    assert_eq!(r.measured_improvement, Some(d("30")));
    assert_eq!(r.control_improvement, Some(d("10")));
    assert_eq!(r.attributed_improvement, Some(d("20")));
    assert_eq!(r.confidence, Confidence::High);
    assert_eq!(r.shares.iter().map(|x| x.share).collect::<Vec<_>>(), vec![d("10"), d("10")]);
    // Control improved more than the treated series: nothing attributed.
    let worse = [pts[0].clone(), pts[1].clone(), pts[2].clone(), obs(Series::Control, "50", t0() + Duration::days(2), Label::Derived, &[])];
    let refs: Vec<&Observation> = worse.iter().collect();
    let r = attribute(&s, &refs, &[&acts[0]], &[]);
    assert_eq!(r.attributed_improvement, Some(Decimal::ZERO));
    // A failed action is an activity but not an intervention.
    let failed = action(t0(), ActionStatus::Failed, 9);
    assert_eq!(attribute(&s, &refs, &[&failed], &[]).method, Method::NoIntervention);
}

fn label_strategy() -> impl Strategy<Value = Label> {
    prop_oneof![Just(Label::Fact), Just(Label::Derived), Just(Label::Inferred), Just(Label::Predicted)]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Attribution never exceeds the measured improvement, is never negative, the shares never
    /// sum above it, and the claim is never labelled FACT or DERIVED.
    #[test]
    fn attribution_never_exceeds_measured(
        tb in -1_000_000_000i64..1_000_000_000, ta in -1_000_000_000i64..1_000_000_000,
        cb in -1_000_000_000i64..1_000_000_000, ca in -1_000_000_000i64..1_000_000_000,
        with_control in any::<bool>(), increase in any::<bool>(), n_actions in 1usize..6,
        lb in label_strategy(), la in label_strategy(),
    ) {
        let mut s = spec();
        s.direction = if increase { MetricDirection::Increase } else { MetricDirection::Decrease };
        let mut pts = vec![
            obs(Series::Kpi, &tb.to_string(), t0() - Duration::days(1), lb, &[]),
            obs(Series::Kpi, &ta.to_string(), t0() + Duration::days(1), la, &[]),
        ];
        if with_control {
            s.control = Some(axiom_outcomes::spec::KpiBinding { metric: "c".into(), metric_version: 1, measure: "m".into(), dimensions: BTreeMap::new(), empty_as_zero: false });
            pts.push(obs(Series::Control, &cb.to_string(), t0() - Duration::days(1), Label::Derived, &[]));
            pts.push(obs(Series::Control, &ca.to_string(), t0() + Duration::days(1), Label::Derived, &[]));
        }
        let acts: Vec<ActionTaken> = (0..n_actions).map(|i| action(t0() + Duration::minutes(i as i64), ActionStatus::Completed, i as u128)).collect();
        let refs: Vec<&Observation> = pts.iter().collect();
        let arefs: Vec<&ActionTaken> = acts.iter().collect();
        let r = attribute(&s, &refs, &arefs, &[]);
        let m = r.measured_improvement.unwrap();
        let a = r.attributed_improvement.unwrap();
        prop_assert!(a >= Decimal::ZERO);
        prop_assert!(a <= m.max(Decimal::ZERO));
        let sum = r.shares.iter().try_fold(Decimal::ZERO, |acc, x| acc.checked_add(x.share)).unwrap();
        prop_assert!(sum <= a);
        prop_assert!(!matches!(r.attributed_label, Some(Label::Fact | Label::Derived)));
        prop_assert_eq!(r.measured_label, Some(lb.weakest(la).weakest(Label::Derived)));
    }

    /// Observations, actions and recommendations a reader may not see never change what that
    /// reader is shown: status, progress and attribution are identical with or without them.
    #[test]
    fn hidden_inputs_never_change_visible_outcomes(
        vis in proptest::collection::vec((0i64..60, -5_000_000i64..5_000_000), 0..6),
        hid in proptest::collection::vec((0i64..60, -5_000_000i64..5_000_000, any::<bool>()), 1..6),
    ) {
        let s = spec();
        let base = Utc.with_ymd_and_hms(2027, 1, 1, 0, 0, 0).unwrap();
        let mut visible_obs: Vec<Observation> = vis.iter().map(|(h, v)| obs(Series::Kpi, &v.to_string(), base + Duration::hours(*h * 24 + 1), Label::Derived, &["finance"])).collect();
        for (i, o) in visible_obs.iter_mut().enumerate() { o.id = Uuid::from_u128(10_000 + i as u128); }
        let mut all = visible_obs.clone();
        for (i, (h, v, restricted)) in hid.iter().enumerate() {
            // Hidden from fiona either by a marking she lacks or by a higher clearance.
            let mut o = obs(Series::Kpi, &v.to_string(), base + Duration::hours(*h * 24 + 2), Label::Fact, &["finance", "board"]);
            if *restricted { o.markings = ["finance".to_string()].into_iter().collect(); o.clearance = Classification::Restricted; }
            o.id = Uuid::from_u128(20_000 + i as u128);
            all.push(o);
        }
        let mut hidden_action = action(base + Duration::days(10), ActionStatus::Completed, 77);
        hidden_action.event.markings = ["finance".to_string(), "board".to_string()].into_iter().collect();
        let visible_action = action(base + Duration::days(20), ActionStatus::Completed, 78);
        let acts_all = [hidden_action, visible_action.clone()];
        let acts_vis = [visible_action];
        let r = fiona();
        let only: Vec<&Observation> = visible(&r, &visible_obs);
        let with: Vec<&Observation> = visible(&r, &all);
        let a_all: Vec<&ActionTaken> = acts_all.iter().filter(|a| r.may_see(&a.event.markings, a.clearance)).collect();
        let a_vis: Vec<&ActionTaken> = acts_vis.iter().collect();
        let day = NaiveDate::from_ymd_opt(2027, 2, 15).unwrap();
        prop_assert_eq!(evaluate(&s, &only, &a_vis, day), evaluate(&s, &with, &a_all, day));
        prop_assert_eq!(attribute(&s, &only, &a_vis, &[]), attribute(&s, &with, &a_all, &[]));
    }

    /// Recording actions (an activity) never changes the outcome status.
    #[test]
    fn actions_never_change_status(n in 0usize..8, v in -5_000_000i64..9_000_000) {
        let s = spec();
        let o = obs(Series::Kpi, &v.to_string(), t0(), Label::Derived, &["finance"]);
        let acts: Vec<ActionTaken> = (0..n).map(|i| action(t0(), ActionStatus::Completed, i as u128)).collect();
        let arefs: Vec<&ActionTaken> = acts.iter().collect();
        let day = NaiveDate::from_ymd_opt(2027, 2, 1).unwrap();
        prop_assert_eq!(evaluate(&s, &[&o], &arefs, day).status, evaluate(&s, &[&o], &[], day).status);
    }

    /// Ledger: entries are only ever appended; a certified entry never changes; reversals net
    /// to zero; certification needs MFA and a second person; totals equal the bucket sums.
    #[test]
    fn ledger_is_append_only_and_certified_entries_immutable(
        ops in proptest::collection::vec((0u8..4, 0usize..8, 1i64..10_000_000, any::<bool>(), any::<bool>()), 1..40),
    ) {
        let mut l = MemLedger::default();
        let mut certified: BTreeMap<Uuid, ledger::LedgerEntry> = BTreeMap::new();
        let at = t0();
        for (op, idx, amount, mfa, same_person) in ops {
            let before_len = l.entries().len();
            match op {
                0 | 1 => {
                    let draft = ledger::EntryDraft {
                        kind: if op == 0 { EntryKind::Contracted } else { EntryKind::Estimated },
                        outcome: "reduce_overdue_eur".into(), outcome_version: 1, contract: None, currency: "EUR".into(),
                        amount: Decimal::from_int(amount), label: if op == 0 { Label::Derived } else { Label::Inferred },
                        basis: json!({}), evidence: vec![], markings: BTreeSet::new(), clearance: Classification::Internal, reverses: None,
                    };
                    l.append(&draft, "author", at);
                }
                2 => {
                    if let Some(e) = l.entries().get(idx).cloned() {
                        let actor = if same_person { "author" } else { "approver" };
                        let res = l.certify(e.id, actor, mfa, at);
                        prop_assert_eq!(res.is_ok(), mfa && !same_person && !e.certified);
                    }
                }
                _ => {
                    if let Some(e) = l.entries().get(idx).cloned()
                        && let Ok(d) = ledger::reversal(&e, "correction") {
                        l.append(&d, "author", at);
                    }
                }
            }
            prop_assert!(l.entries().len() >= before_len);
            for e in l.entries() {
                if let Some(old) = certified.get(&e.id) { prop_assert_eq!(old, e); }
                if e.certified { certified.entry(e.id).or_insert_with(|| e.clone()); }
            }
        }
        let t = ledger::totals(l.entries()).unwrap();
        let sum: i128 = l.entries().iter().map(|e| e.amount.raw()).sum();
        let eur = t.get("EUR").cloned().unwrap_or_default();
        prop_assert_eq!(eur.fact_certified.raw() + eur.fact_uncertified.raw() + eur.estimated.raw(), sum);
        let est: i128 = l.entries().iter().filter(|e| e.label == Label::Inferred).map(|e| e.amount.raw()).sum();
        prop_assert_eq!(eur.estimated.raw(), est, "estimates never reach a fact bucket");
    }
}

fn insight(kind: InsightKind, severity: Severity, label: Label) -> Insight {
    Insight {
        schema: INSIGHT_SCHEMA,
        id: format!("ins_{}", "b".repeat(32)),
        kind,
        category: "financial_exposure",
        severity,
        label,
        title: "Financial exposure: Customer (synthetic)".into(),
        summary: "synthetic".into(),
        subject: SubjectRef { object_id: Uuid::from_u128(5), object_type: "customer".into(), name: "Customer (synthetic)".into() },
        amounts: BTreeMap::new(),
        score: None,
        evidence: vec![],
        related_objects: vec![],
        formula_id: "F-EXP-CVAR",
        formula_version: 1,
        markings: ["finance".to_string()].into_iter().collect(),
        as_of: NaiveDate::from_ymd_opt(2027, 1, 15).unwrap(),
        suggested_action: None,
        synthetic: true,
    }
}

#[test]
fn feed_rules_are_deterministic() {
    let cases = [
        (InsightKind::Risk, Severity::High, Label::Inferred, true, "risk_high"),
        (InsightKind::Risk, Severity::Medium, Label::Derived, true, "risk_medium_fact_based"),
        (InsightKind::Risk, Severity::Medium, Label::Inferred, false, "risk_medium_inferred"),
        (InsightKind::Risk, Severity::Low, Label::Fact, false, "risk_low"),
        (InsightKind::Opportunity, Severity::High, Label::Derived, false, "opportunity"),
    ];
    for (k, s, l, signal, rule) in cases {
        let it = feed::from_insight(&insight(k, s, l));
        assert_eq!((it.signal, it.rule), (signal, rule));
        assert!(it.markings.contains("finance"));
    }
    // Outcome breaches are Signal; a verified outcome is not a feed item.
    let s = spec();
    let o = obs(Series::Kpi, "5000000", t0(), Label::Derived, &["finance"]);
    let p = evaluate(&s, &[&o], &[], NaiveDate::from_ymd_opt(2027, 1, 20).unwrap());
    let it = feed::from_outcome(&s.name, 1, &s.title, &p, NaiveDate::from_ymd_opt(2027, 1, 20).unwrap()).unwrap();
    assert_eq!((it.signal, it.rule), (true, "outcome_at_risk"));
    assert!(it.id.starts_with("out_") && it.markings.contains("finance"));
    let o = obs(Series::Kpi, "0", t0(), Label::Derived, &["finance"]);
    let p = evaluate(&s, &[&o], &[], NaiveDate::from_ymd_opt(2027, 1, 20).unwrap());
    assert!(feed::from_outcome(&s.name, 1, &s.title, &p, NaiveDate::from_ymd_opt(2027, 1, 20).unwrap()).is_none());
    // State: done sticks; an expired reminder re-opens.
    let mut items = vec![feed::from_insight(&insight(InsightKind::Risk, Severity::High, Label::Derived))];
    let id = items[0].id.clone();
    let mut st = BTreeMap::new();
    st.insert(id.clone(), (FeedStatus::Reminded, Some(t0() - Duration::hours(1))));
    feed::apply_state(&mut items, &st, t0());
    assert_eq!(items[0].status, FeedStatus::Open);
    st.insert(id, (FeedStatus::Done, None));
    feed::apply_state(&mut items, &st, t0());
    assert_eq!(items[0].status, FeedStatus::Done);
}

#[test]
fn action_taken_event_interface() {
    let ev = action(t0(), ActionStatus::Completed, 1).event;
    assert!(ev.validate(t0()).is_ok());
    let mut future = ev.clone();
    future.occurred_at = t0() + Duration::hours(1);
    assert!(future.validate(t0()).is_err());
    let mut bad = ev.clone();
    bad.insight_id = Some("ins_XYZ".into());
    assert!(bad.validate(t0()).is_err());
    let env = EventEnvelope {
        event_id: ev.event_id,
        tenant_id: TenantId::from_uuid(Uuid::from_u128(9)),
        event_type: ACTION_TAKEN_EVENT_TYPE.into(),
        aggregate_type: "action".into(),
        aggregate_id: ev.event_id,
        idempotency_key: ev.idempotency_key.clone(),
        correlation_id: None,
        occurred_at: ev.occurred_at,
        attempt: 1,
        payload: serde_json::to_value(&ev).unwrap(),
        payload_schema: None,
    };
    assert_eq!(ActionTakenEvent::from_envelope(&env).unwrap(), ev);
    let mut wrong = env.clone();
    wrong.idempotency_key = "other".into();
    assert!(ActionTakenEvent::from_envelope(&wrong).is_err());
    let mut extra = env;
    extra.payload["sql"] = json!("x");
    assert!(ActionTakenEvent::from_envelope(&extra).is_err(), "unknown payload keys are refused");
}

#[test]
fn reader_visibility_rule() {
    let o = obs(Series::Kpi, "1", t0(), Label::Fact, &["finance"]);
    assert!(o.visible_to(&fiona()));
    assert!(!o.visible_to(&alice()));
    let mut r = o.clone();
    r.markings.clear();
    r.clearance = Classification::Restricted;
    assert!(!r.visible_to(&fiona()));
    assert_eq!(money::currency_exponent("EUR"), Some(2));
}

fn contract_with(patch: serde_json::Value) -> Result<OutcomeContractSpec, Vec<axiom_outcomes::Issue>> {
    let mut v = json!({
        "format": "axiom.outcome_contract/v1", "name": "overdue_recovery_fee", "title": "Overdue recovery success fee (synthetic)",
        "outcome": "reduce_overdue_eur", "outcome_version": 1, "currency": "EUR",
        "success_fee": {"rate": "0.02", "kpi_unit_value": "0.01"}, "cap": "5000",
        "basis": "measured_improvement", "billing_period": {"start": "2027-01-01", "end": "2027-03-31"}
    });
    for (k, x) in patch.as_object().unwrap() {
        v[k] = x.clone();
    }
    OutcomeContractSpec::parse_json(v.to_string().as_bytes())
}

#[test]
fn contract_fee_base_fee_cap_and_minor_units() {
    // base_fee is billed with the success share: 100.00 + 960.00.
    let c = contract_with(json!({"base_fee": "100"})).unwrap();
    let f = c.fee_for(d("4800000")).unwrap();
    assert_eq!((f.base_fee, f.success_share, f.fee, f.cap_applied), (d("100"), d("960"), d("1060"), false));
    // No improvement: the base fee alone.
    assert_eq!(c.fee_for(d("-5")).unwrap().fee, d("100"));
    assert_eq!(c.fee_for(Decimal::ZERO).unwrap().fee, d("100"));
    // Cap applied at full precision before rounding: never above the cap, always whole cents.
    let c = contract_with(json!({"base_fee": "100", "cap": "1000.50"})).unwrap();
    let f = c.fee_for(d("4800000")).unwrap();
    assert_eq!((f.fee, f.cap_applied), (d("1000.50"), true));
    // Sub-cent share is truncated, never rounded up: 12345 * 0.01 * 0.02 = 2.469 -> 2.46.
    let c = contract_with(json!({})).unwrap();
    assert_eq!(c.fee_for(d("12345")).unwrap().fee.to_string(), "2.460000");
    // cap / base_fee must be whole minor units; cap not below base_fee.
    assert!(contract_with(json!({"cap": "5000.123456"})).is_err());
    assert!(contract_with(json!({"base_fee": "0.001"})).is_err());
    assert!(contract_with(json!({"base_fee": "10", "cap": "5"})).is_err());
    assert!(contract_with(json!({"currency": "JPY", "cap": "10.5"})).is_err(), "JPY has no minor unit");
    assert!(contract_with(json!({"base_fee": 1.5})).is_err(), "floats refused");
}

#[test]
fn contract_currency_must_match_kpi_unit() {
    let s = spec();
    assert_eq!(unit_currency("EUR_minor"), UnitCurrency::Currency { code: "EUR".into(), minor: true });
    assert_eq!(unit_currency("days"), UnitCurrency::None);
    assert_eq!(unit_currency("XYZ"), UnitCurrency::Unsupported);
    assert!(contract().check_outcome(&s, 1).is_ok());
    // USD contract on a EUR KPI: kpi_unit_value would silently be an FX rate -> refused.
    let usd = contract_with(json!({"currency": "USD"})).unwrap();
    assert!(usd.check_outcome(&s, 1).is_err());
    // Same currency but a non-conversion unit value -> refused.
    let wrong = contract_with(json!({"success_fee": {"rate": "0.02", "kpi_unit_value": "0.011"}})).unwrap();
    assert!(wrong.check_outcome(&s, 1).is_err());
    // Through the ledger: refused as a term mismatch.
    let b = obs(Series::Kpi, "4800000", t0() - Duration::hours(1), Label::Derived, &["finance"]);
    let a = obs(Series::Kpi, "0", t0() + Duration::hours(1), Label::Derived, &["finance"]);
    let act = action(t0(), ActionStatus::Completed, 1);
    let r = attribute(&s, &[&b, &a], &[&act], &[]);
    assert!(matches!(ledger::contracted(&s, 1, &usd, 1, &r), Err(ledger::LedgerError::Terms(_))));
    // A non-monetary KPI: kpi_unit_value is the agreed price per unit.
    let mut days = spec();
    days.unit = "days".into();
    assert!(usd.check_outcome(&days, 1).is_ok());
}

#[test]
fn contracted_fee_refuses_inexact_values_and_unattested_actions() {
    let s = spec();
    let b = obs(Series::Kpi, "4800000", t0() - Duration::hours(1), Label::Derived, &["finance"]);
    let mut a = obs(Series::Kpi, "0.5", t0() + Duration::hours(1), Label::Derived, &["finance"]);
    a.exact = false;
    let act = action(t0(), ActionStatus::Completed, 1);
    let r = attribute(&s, &[&b, &a], &[&act], &[]);
    assert_eq!(r.measured_exact, Some(false));
    assert!(matches!(ledger::contracted(&s, 1, &contract(), 1, &r), Err(ledger::LedgerError::Inexact)));
    // An action that does not carry the outcome's markings is not attested: no intervention.
    let mut unmarked = action(t0() - Duration::days(20), ActionStatus::Completed, 2);
    unmarked.event.markings.clear();
    let a = obs(Series::Kpi, "0", t0() + Duration::hours(1), Label::Derived, &["finance"]);
    let r = attribute(&s, &[&b, &a], &[&unmarked], &[]);
    assert_eq!(r.method, Method::NoIntervention);
    let r = attribute(&s, &[&b, &a], &[&unmarked, &act], &[]);
    assert_eq!(r.intervention_at, Some(t0()), "an unattested earlier action cannot move t0");
    let p = evaluate(&s, &[&b, &a], &[&unmarked, &act], NaiveDate::from_ymd_opt(2027, 1, 20).unwrap());
    assert_eq!(p.actions_completed, 1);
}

#[test]
fn progress_markings_include_actions() {
    let s = spec();
    let o = obs(Series::Kpi, "4000000", t0(), Label::Derived, &["finance"]);
    let mut act = action(t0(), ActionStatus::Completed, 1);
    act.event.markings.insert("ops".into());
    act.clearance = Classification::Restricted;
    let p = evaluate(&s, &[&o], &[&act], NaiveDate::from_ymd_opt(2027, 1, 20).unwrap());
    assert!(p.markings.contains("ops"));
    assert_eq!(p.clearance, Classification::Restricted);
}

#[test]
fn action_back_dating_is_bounded() {
    let ev = action(t0(), ActionStatus::Completed, 1).event;
    assert!(ev.validate(t0() + Duration::days(6)).is_ok());
    assert!(ev.validate(t0() + Duration::days(8)).is_err(), "more than 7 days old");
}
