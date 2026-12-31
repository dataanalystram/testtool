//! M6 outcomes on REAL PostgreSQL 18 (tenant-bound transactions with a bound principal, RLS):
//! definitions pinned to a metric version, hidden == missing, KPI measurement through the M4
//! metric evaluation, recommendations that need a visible insight, idempotent action ingestion,
//! the golden before/after attribution and the 960.00 EUR contracted ledger entry, separation
//! of duties and MFA for contract approval and ledger certification (application AND database),
//! ledger immutability and exact reversals, the Home feed with per-user state, and tenant
//! isolation. Synthetic data only.

// Integration-test helpers outside #[test] fns: panicking on setup failure is the intent.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration as StdDuration;

use axiom_authorization::{Classification, Subject, SubjectKind, default_policy};
use axiom_evidence::Evidence;
use axiom_intelligence::Label;
use axiom_intelligence::model::NoModel;
use axiom_intelligence_store_pg::{metrics, service};
use axiom_ontology::SecurityContext;
use axiom_ontology_store_pg::store;
use axiom_ontology_store_pg::usecase::seed;
use axiom_outcomes::actions::{ACTION_TAKEN_SCHEMA, ActionSource, ActionStatus, ActionTakenEvent};
use axiom_outcomes::attribution::{Confidence, Method};
use axiom_outcomes::feed::FeedStatus;
use axiom_outcomes::ledger::EntryKind;
use axiom_outcomes::progress::OutcomeStatus;
use axiom_outcomes_store_pg::recommendations::NewRecommendation;
use axiom_outcomes_store_pg::{Error, actions, analysis, contracts, definitions, feed, ledger, observations, recommendations};
use axiom_tenancy::{ActorType, BoundPrincipal, TenantContext, TenantId, TenantTx};
use axiom_testkit::TestDb;
use chrono::{Duration, NaiveDate, Utc};
use serde_json::{Value, json};
use uuid::Uuid;

const SUITE: &str = "outcomes-m6-pg";
const CONTROLS: &[&str] = &["DIRECTIVE-M6", "SOC2-CC6.1", "SOC2-CC8.1", "ISO27001-A.5.3", "ISO27001-A.8.3", "CWE-203", "CWE-639"];

fn record(id: &str, expected: &str, ok: bool, actual: String) {
    Evidence::new(SUITE, id).controls(CONTROLS).expected(expected).outcome(ok, actual.clone());
    assert!(ok, "{id}: expected {expected}; actual {actual}");
}

fn ctx(t: Uuid, actor: &str) -> TenantContext {
    TenantContext::new(TenantId::from_uuid(t), actor, ActorType::Human, "corr-outcomes-m6")
}

fn sec(t: Uuid, id: &str, markings: &[&str], mfa: bool) -> SecurityContext {
    let s = Subject {
        tenant_id: t,
        id: id.into(),
        kind: SubjectKind::Human,
        roles: ["analyst".to_string()].into_iter().collect(),
        attributes: BTreeMap::new(),
        clearance: Classification::Confidential,
        mfa,
        agent_id: None,
        on_behalf_of: None,
    };
    SecurityContext::new(s, Arc::new(default_policy(t)), markings.iter().map(|m| m.to_string()).collect())
}

async fn tx_as(db: &TestDb, t: Uuid, who: &str, mfa: bool) -> TenantTx {
    db.tdb.begin_as(&ctx(t, who), &BoundPrincipal::new(who, ActorType::Human, mfa)).await.unwrap()
}

fn code<T>(r: &Result<T, sqlx::Error>) -> Option<String> {
    r.as_ref().err().and_then(|e| e.as_database_error()).and_then(|d| d.code()).map(|c| c.to_string())
}

const METRIC: &str = "format: axiom.metric/v1
name: overdue_by_segment
display_name: Overdue invoices by customer segment (synthetic)
source: invoice
filter: paid = false AND days_overdue > 0
dimensions:
  - name: currency
    expr: currency
  - name: segment
    expr: contract.customer.segment
measures:
  - name: overdue_amount
    expr: SUM(amount)
  - name: invoices
    expr: COUNT()
";

fn day(offset: i64) -> String {
    (Utc::now().date_naive() + Duration::days(offset)).to_string()
}

fn outcome(name: &str, markings: &[&str], start: i64, by: i64) -> Value {
    json!({
        "format": "axiom.outcome/v1",
        "name": name,
        "title": "Reduce overdue EUR invoices (synthetic)",
        "category": "financial_risk",
        "kpi": {"metric": "overdue_by_segment", "metric_version": 1, "measure": "overdue_amount",
                "dimensions": {"currency": "EUR", "segment": "enterprise"}, "empty_as_zero": true},
        "direction": "decrease",
        "unit": "EUR_minor",
        "baseline": {"value": "4800000", "as_of": day(start)},
        "target": {"value": "0", "by": day(by)},
        "measurement": {"start": day(start), "end": day(90)},
        "owner": "finance-ops (synthetic)",
        "risk_class": "medium",
        "value_assumption": {"per_unit": "0.001", "currency": "EUR", "rationale": "1% of the recovered amount (assumption)"},
        "attribution": {"window_days": 30},
        "markings": markings
    })
}

fn contract(name: &str) -> Value {
    json!({
        "format": "axiom.outcome_contract/v1", "name": name, "title": "Overdue recovery success fee (synthetic)",
        "outcome": "reduce_overdue_eur", "outcome_version": 1, "currency": "EUR",
        "success_fee": {"rate": "0.02", "kpi_unit_value": "0.01"}, "cap": "5000",
        "basis": "measured_improvement", "billing_period": {"start": day(-1), "end": day(90)}
    })
}

fn event(key: &str, outcome: &str, rec: Option<Uuid>, insight: Option<String>) -> ActionTakenEvent {
    ActionTakenEvent {
        schema: ACTION_TAKEN_SCHEMA.into(),
        event_id: Uuid::new_v4(),
        idempotency_key: key.into(),
        action_type: "open_exposure_review".into(),
        source: ActionSource::Agent,
        executed_by: "collections-agent (synthetic)".into(),
        status: ActionStatus::Completed,
        occurred_at: Utc::now(),
        outcome: Some(outcome.into()),
        recommendation_id: rec,
        insight_id: insight,
        targets: vec![],
        evidence: vec![],
        markings: ["finance".to_string()].into_iter().collect(),
        approval_ref: None,
    }
}

async fn seeded(db: &TestDb, slug: &str) -> Uuid {
    let t = db.provision_tenant(slug).await;
    let mut tx = db.begin(&ctx(t, "seeder")).await.unwrap();
    seed(tx.conn(), "seeder").await.unwrap();
    let (ov, def) = store::published(tx.conn()).await.unwrap().unwrap();
    metrics::save(tx.conn(), &def, ov, METRIC, "olga").await.unwrap();
    tx.commit().await.unwrap();
    t
}

fn today() -> NaiveDate {
    Utc::now().date_naive()
}

#[tokio::test]
async fn outcomes_end_to_end_on_postgres() {
    let db = TestDb::create().await;
    let t = seeded(&db, "outcomes-m6-a").await;
    let tb = seeded(&db, "outcomes-m6-b").await;
    let olga = sec(t, "olga", &["finance"], false);
    let fiona = sec(t, "fiona", &["finance"], false);
    let alice = sec(t, "alice", &[], false);
    let carol = sec(t, "carol", &["finance"], true);
    let carol_nomfa = sec(t, "carol", &["finance"], false);
    let beth = sec(tb, "beth", &["finance"], false);

    // OP-001 definitions: pinned metric version checked, markings held by the author, hidden ==
    // missing, authorship and immutability enforced by the database.
    let mut tx = tx_as(&db, t, "olga", false).await;
    let v1 = definitions::save(tx.conn(), &olga, outcome("reduce_overdue_eur", &["finance"], -1, 90).to_string().as_bytes()).await.unwrap();
    let mut bad_pin = outcome("pin_check", &[], -1, 90);
    bad_pin["kpi"]["metric_version"] = json!(9);
    let bad_pin = definitions::save(tx.conn(), &olga, bad_pin.to_string().as_bytes()).await;
    let mut bad_dim = outcome("dim_check", &[], -1, 90);
    bad_dim["kpi"]["dimensions"] = json!({"currency": "EUR"});
    let bad_dim = definitions::save(tx.conn(), &olga, bad_dim.to_string().as_bytes()).await;
    let late = definitions::save(tx.conn(), &olga, outcome("late_outcome", &[], -10, -1).to_string().as_bytes()).await.unwrap();
    tx.commit().await.unwrap();
    let mut tx = tx_as(&db, t, "alice", false).await;
    let write_up = definitions::save(tx.conn(), &alice, outcome("write_up", &["finance"], -1, 90).to_string().as_bytes()).await;
    let alice_get = definitions::get(tx.conn(), &alice, "reduce_overdue_eur", None).await.unwrap();
    let alice_missing = definitions::get(tx.conn(), &alice, "no_such_outcome", None).await.unwrap();
    let alice_list: Vec<String> = definitions::list(tx.conn(), &alice).await.unwrap().into_iter().map(|o| o.name).collect();
    tx.rollback().await.unwrap();
    let mut tx = tx_as(&db, t, "olga", false).await;
    let forged = sqlx::query(
        "INSERT INTO axiom.outcome_definitions (name, version, spec, spec_sha256, metric_name, metric_version, created_by)
         VALUES ('forged', 1, '{}'::jsonb, repeat('a', 64), 'overdue_by_segment', 1, 'someone_else')",
    )
    .execute(tx.conn())
    .await;
    tx.rollback().await.unwrap();
    let mut tx = tx_as(&db, t, "olga", false).await;
    let edit =
        sqlx::query("UPDATE axiom.outcome_definitions SET spec = '{}'::jsonb WHERE name = 'reduce_overdue_eur'").execute(tx.conn()).await;
    tx.rollback().await.unwrap();
    let ok = v1.version == 1
        && matches!(&bad_pin, Err(Error::Invalid(i)) if i.iter().any(|x| x.path == "kpi.metric_version"))
        && matches!(&bad_dim, Err(Error::Invalid(i)) if i.iter().any(|x| x.path == "kpi.dimensions.segment"))
        && matches!(&write_up, Err(Error::Invalid(i)) if i.iter().any(|x| x.path == "markings"))
        && alice_get.is_none()
        && alice_missing.is_none()
        && alice_list == ["late_outcome"]
        && late.version == 1
        && code(&forged).as_deref() == Some("42501")
        && code(&edit).as_deref() == Some("42501");
    record(
        "OP-001-definitions-pinned-hidden-immutable",
        "v1 saved; unknown metric version and missing dimension rejected; alice cannot apply finance; alice sees only the unmarked outcome (hidden == missing); forged author and UPDATE refused 42501",
        ok,
        format!(
            "bad_pin={bad_pin:?} bad_dim={bad_dim:?} write_up={write_up:?} alice_get={} list={alice_list:?} forged={:?} edit={:?}",
            alice_get.is_some(),
            code(&forged),
            code(&edit)
        ),
    );

    // OP-002 measurement, recommendation, action, golden attribution.
    let mut tx = tx_as(&db, t, "olga", false).await;
    let m1 = observations::measure(tx.conn(), &olga, "reduce_overdue_eur", None).await.unwrap();
    tx.commit().await.unwrap();
    let mut tx = tx_as(&db, t, "alice", false).await;
    let alice_measure = observations::measure(tx.conn(), &alice, "reduce_overdue_eur", None).await;
    tx.rollback().await.unwrap();
    let mut tx = tx_as(&db, t, "olga", false).await;
    let insight = service::feed(tx.conn(), &olga, today(), &NoModel)
        .await
        .unwrap()
        .into_iter()
        .find(|i| i.category == "financial_exposure" && i.subject.name.starts_with("Customer November"))
        .unwrap();
    let req = NewRecommendation {
        insight_id: insight.id.clone(),
        action_type: "open_exposure_review".into(),
        rationale: "Review the overdue exposure (synthetic)".into(),
    };
    let rec = recommendations::create(tx.conn(), &olga, "reduce_overdue_eur", &req, today()).await.unwrap();
    let fake = NewRecommendation { insight_id: format!("ins_{}", "0".repeat(32)), ..req.clone() };
    let fake_rec = recommendations::create(tx.conn(), &olga, "reduce_overdue_eur", &fake, today()).await;
    tx.commit().await.unwrap();
    let mut tx = tx_as(&db, t, "alice", false).await;
    let alice_rec = recommendations::create(tx.conn(), &alice, "reduce_overdue_eur", &req, today()).await;
    tx.rollback().await.unwrap();
    tokio::time::sleep(StdDuration::from_millis(1100)).await;
    let ev = event("collections-run-1", "reduce_overdue_eur", Some(rec.id), Some(insight.id.clone()));
    let mut tx = tx_as(&db, t, "olga", false).await;
    let first = actions::ingest(tx.conn(), &olga, &ev, Utc::now()).await.unwrap();
    tx.commit().await.unwrap();
    let mut tx = tx_as(&db, t, "olga", false).await;
    let replay = actions::ingest(tx.conn(), &olga, &ev, Utc::now()).await.unwrap();
    let mut other = ev.clone();
    other.event_id = Uuid::new_v4();
    let reuse = actions::ingest(tx.conn(), &olga, &other, Utc::now()).await;
    tx.rollback().await.unwrap();
    tokio::time::sleep(StdDuration::from_millis(1100)).await;
    let mut tx = db.begin(&ctx(t, "seeder")).await.unwrap();
    let paid = sqlx::query(
        "UPDATE axiom.entities SET properties = properties || '{\"paid\": true, \"days_overdue\": 0}'::jsonb
         WHERE properties->>'name' = 'INV-n-1 (synthetic)'",
    )
    .execute(tx.conn())
    .await
    .unwrap()
    .rows_affected();
    tx.commit().await.unwrap();
    let mut tx = tx_as(&db, t, "olga", false).await;
    let m2 = observations::measure(tx.conn(), &olga, "reduce_overdue_eur", None).await.unwrap();
    tx.commit().await.unwrap();
    let mut tx = tx_as(&db, t, "fiona", false).await;
    let rep = analysis::report(tx.conn(), &fiona, "reduce_overdue_eur", None, today()).await.unwrap().unwrap();
    tx.rollback().await.unwrap();
    let mut tx = tx_as(&db, t, "alice", false).await;
    let alice_rep = analysis::report(tx.conn(), &alice, "reduce_overdue_eur", None, today()).await.unwrap();
    tx.rollback().await.unwrap();
    let v = |m: &observations::Measured| m.series[0].observation.as_ref().map(|o| (o.value.to_string(), o.markings.contains("finance")));
    let a = &rep.attribution;
    let ok = v(&m1) == Some(("4800000.000000".into(), true))
        && v(&m2) == Some(("0.000000".into(), true))
        && matches!(alice_measure, Err(Error::NotFound))
        && matches!(fake_rec, Err(Error::NotFound))
        && matches!(alice_rec, Err(Error::NotFound))
        && rec.markings.contains("finance")
        && first.created
        && !replay.created
        && replay.action.id == first.action.id
        && matches!(reuse, Err(Error::Conflict(_)))
        && paid == 1
        && a.method == Method::BeforeAfter
        && a.measured_change.map(|d| d.to_string()) == Some("-4800000.000000".into())
        && a.measured_improvement.map(|d| d.to_string()) == Some("4800000.000000".into())
        && a.measured_label == Some(Label::Derived)
        && a.attributed_label == Some(Label::Inferred)
        && a.confidence == Confidence::Medium
        && a.shares.len() == 1
        && a.shares[0].recommendation_id == Some(rec.id)
        && a.shares[0].insight_id.as_deref() == Some(insight.id.as_str())
        && rep.progress.status == OutcomeStatus::Verified
        && rep.progress.actions_completed == 1
        && alice_rep.is_none();
    record(
        "OP-002-measure-recommend-act-attribute",
        "KPI 4,800,000 then 0 (finance-marked); alice: measure / recommend on the hidden outcome 404; unknown insight 404; action created then replayed (same id), key reuse 409; before/after: change -4,800,000, improvement 4,800,000 DERIVED, attributed INFERRED, medium confidence, chain action -> recommendation -> insight; status verified; alice report missing",
        ok,
        format!(
            "m1={:?} m2={:?} alice_measure={alice_measure:?} fake={fake_rec:?} alice_rec={alice_rec:?} replay={} reuse={reuse:?} paid={paid} attribution={} status={:?} reasons={:?}",
            v(&m1),
            v(&m2),
            replay.created,
            serde_json::to_string(a).unwrap(),
            rep.progress.status,
            rep.progress.reasons
        ),
    );

    // OP-003 hidden observations never move what a reader sees.
    let before = serde_json::to_string(&(&rep.progress, &rep.attribution)).unwrap();
    let mut tx = tx_as(&db, t, "olga", false).await;
    sqlx::query(
        "INSERT INTO axiom.outcome_observations (outcome_name, outcome_version, series, value, label, complete, metric_name, metric_version,
             metric_sha256, markings, clearance, measured_by)
         VALUES ('reduce_overdue_eur', 1, 'kpi', 999, 'FACT', true, 'overdue_by_segment', 1, repeat('b', 64), ARRAY['board', 'finance'], 'confidential', 'olga')",
    )
    .execute(tx.conn())
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let mut tx = tx_as(&db, t, "fiona", false).await;
    let rep2 = analysis::report(tx.conn(), &fiona, "reduce_overdue_eur", None, today()).await.unwrap().unwrap();
    let board = sec(t, "fiona", &["finance", "board"], false);
    let rep_board = analysis::report(tx.conn(), &board, "reduce_overdue_eur", None, today()).await.unwrap().unwrap();
    tx.rollback().await.unwrap();
    let after = serde_json::to_string(&(&rep2.progress, &rep2.attribution)).unwrap();
    let ok = before == after && rep_board.progress.latest.as_ref().map(|l| l.value.to_string()) == Some("999.000000".into());
    record(
        "OP-003-hidden-observation-no-side-channel",
        "an observation marked board changes nothing for fiona (byte-identical progress + attribution) and is the latest for a board holder",
        ok,
        format!("identical={} board_latest={:?}", before == after, rep_board.progress.latest.map(|l| l.value.to_string())),
    );

    // OP-004 contracts: MFA approval by a non-author, once; database refuses bypasses.
    let mut tx = tx_as(&db, t, "olga", false).await;
    let c1 = contracts::save(tx.conn(), &olga, contract("overdue_recovery_fee").to_string().as_bytes()).await.unwrap();
    let c2 = contracts::save(tx.conn(), &olga, contract("overdue_recovery_fee").to_string().as_bytes()).await.unwrap();
    tx.commit().await.unwrap();
    let mut tx = tx_as(&db, t, "olga", true).await;
    let olga_mfa = sec(t, "olga", &["finance"], true);
    let self_approve = contracts::approve(tx.conn(), &olga_mfa, "overdue_recovery_fee", 1).await;
    tx.rollback().await.unwrap();
    let mut tx = tx_as(&db, t, "carol", false).await;
    let no_mfa = contracts::approve(tx.conn(), &carol_nomfa, "overdue_recovery_fee", 1).await;
    tx.rollback().await.unwrap();
    let mut tx = tx_as(&db, t, "alice", true).await;
    let alice_mfa = sec(t, "alice", &[], true);
    let hidden_approve = contracts::approve(tx.conn(), &alice_mfa, "overdue_recovery_fee", 1).await;
    tx.rollback().await.unwrap();
    let mut tx = tx_as(&db, t, "carol", true).await;
    let approved = contracts::approve(tx.conn(), &carol, "overdue_recovery_fee", 1).await.unwrap();
    let again = contracts::approve(tx.conn(), &carol, "overdue_recovery_fee", 1).await;
    tx.commit().await.unwrap();
    let mut db_res = Vec::new();
    for (who, mfa, sql) in [
        (
            "olga",
            true,
            "UPDATE axiom.outcome_contracts SET approved = true, approved_by = 'olga', approved_at = now(), approved_mfa = true WHERE name = 'overdue_recovery_fee' AND version = 2",
        ),
        (
            "carol",
            false,
            "UPDATE axiom.outcome_contracts SET approved = true, approved_by = 'carol', approved_at = now(), approved_mfa = true WHERE name = 'overdue_recovery_fee' AND version = 2",
        ),
        ("carol", true, "UPDATE axiom.outcome_contracts SET spec = '{}'::jsonb WHERE name = 'overdue_recovery_fee' AND version = 1"),
        ("carol", true, "DELETE FROM axiom.outcome_contracts WHERE name = 'overdue_recovery_fee'"),
    ] {
        let mut tx = tx_as(&db, t, who, mfa).await;
        let r = sqlx::query(sql).execute(tx.conn()).await;
        db_res.push(code(&r));
        tx.rollback().await.unwrap();
    }
    let ok = c1.version == 1
        && c2.version == 2
        && matches!(self_approve, Err(Error::Forbidden(_)))
        && matches!(no_mfa, Err(Error::Forbidden(_)))
        && matches!(hidden_approve, Err(Error::NotFound))
        && approved.approved
        && approved.approved_by.as_deref() == Some("carol")
        && matches!(again, Err(Error::Conflict(_)))
        && db_res.iter().all(|c| c.as_deref() == Some("42501"));
    record(
        "OP-004-contract-approval-sod-mfa",
        "author refused (403), approver without MFA refused (403), reader without finance gets 404, carol with MFA approves once (second 409); database refuses author approval, approval without MFA, spec edit and delete (42501)",
        ok,
        format!("self={self_approve:?} no_mfa={no_mfa:?} hidden={hidden_approve:?} again={again:?} db={db_res:?}"),
    );

    // OP-005 ledger: contracted 960.00 EUR (DERIVED) and estimated 4,800.00 EUR (INFERRED);
    // certification SoD + MFA; immutability; exact reversal once; totals in separate buckets.
    let mut tx = tx_as(&db, t, "olga", false).await;
    let unapproved = ledger::record_contracted(tx.conn(), &olga, "overdue_recovery_fee", 2, None).await;
    tx.rollback().await.unwrap();
    let mut tx = tx_as(&db, t, "olga", false).await;
    let fee = ledger::record_contracted(tx.conn(), &olga, "overdue_recovery_fee", 1, Some("fee-run-1")).await.unwrap();
    let est = ledger::record_estimated(tx.conn(), &olga, "reduce_overdue_eur", None, today(), Some("est-run-1")).await.unwrap();
    tx.commit().await.unwrap();
    // Idempotency: a retry with the same key returns the same entry; a second record of the
    // same billing period / estimate (no key, another key, another author) is 409; the same key
    // on a different request is 409; the database refuses a direct duplicate insert (23505).
    let mut tx = tx_as(&db, t, "olga", false).await;
    let fee_replay = ledger::record_contracted(tx.conn(), &olga, "overdue_recovery_fee", 1, Some("fee-run-1")).await.unwrap();
    let fee_dup = ledger::record_contracted(tx.conn(), &olga, "overdue_recovery_fee", 1, None).await;
    let fee_dup_key = ledger::record_contracted(tx.conn(), &olga, "overdue_recovery_fee", 1, Some("fee-run-2")).await;
    let est_dup = ledger::record_estimated(tx.conn(), &olga, "reduce_overdue_eur", None, today(), None).await;
    let key_other = ledger::record_estimated(tx.conn(), &olga, "reduce_overdue_eur", None, today(), Some("fee-run-1")).await;
    tx.rollback().await.unwrap();
    let mut tx = tx_as(&db, t, "fiona", false).await;
    let fiona_dup = ledger::record_contracted(tx.conn(), &fiona, "overdue_recovery_fee", 1, Some("fee-run-1")).await;
    tx.rollback().await.unwrap();
    let mut tx = tx_as(&db, t, "olga", false).await;
    let raw_dup = sqlx::query(
        "INSERT INTO axiom.value_ledger (kind, outcome_name, outcome_version, contract_name, contract_version, currency, amount, label, basis, clearance, created_by)
         VALUES ('contracted', 'reduce_overdue_eur', 1, 'overdue_recovery_fee', 1, 'EUR', 1, 'DERIVED', '{}'::jsonb, 'confidential', 'olga')",
    )
    .execute(tx.conn())
    .await;
    tx.rollback().await.unwrap();
    let ok = fee_replay.entry.id == fee.entry.id
        && fee.created
        && !fee_replay.created
        && matches!(fee_dup, Err(Error::Conflict(_)))
        && matches!(fee_dup_key, Err(Error::Conflict(_)))
        && matches!(est_dup, Err(Error::Conflict(_)))
        && matches!(key_other, Err(Error::Conflict(_)))
        && matches!(fiona_dup, Err(Error::Conflict(_)))
        && code(&raw_dup).as_deref() == Some("23505");
    record(
        "OP-008-ledger-idempotency",
        "same key replays the same entry (created=false); a second contracted record of the billing period (no key / new key / other author) 409; second estimate 409; same key on a different request 409; direct duplicate INSERT refused by the slot guard 23505",
        ok,
        format!(
            "replay_same={} fee_dup={fee_dup:?} fee_dup_key={fee_dup_key:?} est_dup={est_dup:?} key_other={key_other:?} fiona={fiona_dup:?} raw={:?}",
            fee_replay.entry.id == fee.entry.id,
            code(&raw_dup)
        ),
    );
    let (fee, est) = (fee.entry, est.entry);
    let mut tx = tx_as(&db, t, "olga", false).await;
    let forged_fee = sqlx::query(
        "INSERT INTO axiom.value_ledger (kind, outcome_name, outcome_version, contract_name, contract_version, currency, amount, label, basis, clearance, created_by)
         VALUES ('contracted', 'reduce_overdue_eur', 1, 'overdue_recovery_fee', 2, 'EUR', 1, 'DERIVED', '{}'::jsonb, 'confidential', 'olga')",
    )
    .execute(tx.conn())
    .await;
    tx.rollback().await.unwrap();
    let mut tx = tx_as(&db, t, "olga", true).await;
    let self_cert = ledger::certify(tx.conn(), &olga_mfa, fee.id).await;
    tx.rollback().await.unwrap();
    let mut tx = tx_as(&db, t, "carol", false).await;
    let nomfa_cert = ledger::certify(tx.conn(), &carol_nomfa, fee.id).await;
    tx.rollback().await.unwrap();
    let mut tx = tx_as(&db, t, "carol", true).await;
    let cert = ledger::certify(tx.conn(), &carol, fee.id).await.unwrap();
    let cert_again = ledger::certify(tx.conn(), &carol, fee.id).await;
    tx.commit().await.unwrap();
    let mut imm = Vec::new();
    for sql in [
        format!("UPDATE axiom.value_ledger SET amount = 1 WHERE id = '{}'", fee.id),
        format!("UPDATE axiom.value_ledger SET certified_by = 'carol2' WHERE id = '{}'", fee.id),
        format!("DELETE FROM axiom.value_ledger WHERE id = '{}'", est.id),
    ] {
        let mut tx = tx_as(&db, t, "carol", true).await;
        let r = sqlx::query(sqlx::AssertSqlSafe(sql)).execute(tx.conn()).await;
        imm.push(code(&r));
        tx.rollback().await.unwrap();
    }
    // Reversal: never by the author; a certified entry needs MFA (application AND database).
    let mut tx = tx_as(&db, t, "olga", true).await;
    let rev_author = ledger::reverse(tx.conn(), &olga_mfa, fee.id, "author tries (synthetic)").await;
    tx.rollback().await.unwrap();
    let mut tx = tx_as(&db, t, "fiona", false).await;
    let rev_nomfa = ledger::reverse(tx.conn(), &fiona, fee.id, "no MFA (synthetic)").await;
    tx.rollback().await.unwrap();
    let mut tx = tx_as(&db, t, "olga", true).await;
    let rev_author_db = sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO axiom.value_ledger (kind, outcome_name, outcome_version, contract_name, contract_version, currency, amount, label, basis, markings, clearance, reverses, created_by)
         SELECT 'reversal', outcome_name, outcome_version, contract_name, contract_version, currency, -amount, label, '{{}}'::jsonb, markings, clearance, id, 'olga'
         FROM axiom.value_ledger WHERE id = '{}'",
        fee.id
    )))
    .execute(tx.conn())
    .await;
    tx.rollback().await.unwrap();
    let mut tx = tx_as(&db, t, "carol", true).await;
    let rev = ledger::reverse(tx.conn(), &carol, fee.id, "billing correction (synthetic)").await.unwrap();
    let rev_again = ledger::reverse(tx.conn(), &carol, fee.id, "again").await;
    tx.commit().await.unwrap();
    let sod_ok = matches!(rev_author, Err(Error::Forbidden(_)))
        && matches!(rev_nomfa, Err(Error::Forbidden(_)))
        && code(&rev_author_db).as_deref() == Some("42501");
    record(
        "OP-009-reversal-separation-of-duties",
        "the author cannot reverse (403, and 42501 in the database); a certified entry cannot be reversed without MFA (403); carol (not the author, MFA) reverses",
        sod_ok,
        format!("author={rev_author:?} nomfa={rev_nomfa:?} db={:?}", code(&rev_author_db)),
    );
    let mut tx = tx_as(&db, t, "fiona", false).await;
    let totals = ledger::totals(tx.conn(), &fiona, None).await.unwrap();
    tx.rollback().await.unwrap();
    let mut tx = tx_as(&db, t, "alice", false).await;
    let alice_totals = ledger::totals(tx.conn(), &alice, None).await.unwrap();
    let alice_entry = ledger::get(tx.conn(), &alice, fee.id).await.unwrap();
    tx.rollback().await.unwrap();
    let eur = totals.get("EUR").cloned().unwrap_or_default();
    let ok = matches!(unapproved, Err(Error::Conflict(_)))
        && (fee.kind, fee.amount.to_string(), fee.label, fee.currency.as_str())
            == (EntryKind::Contracted, "960.000000".into(), Label::Derived, "EUR")
        && fee.markings.contains("finance")
        && (est.kind, est.amount.to_string(), est.label) == (EntryKind::Estimated, "4800.000000".into(), Label::Inferred)
        && code(&forged_fee).as_deref() == Some("42501")
        && matches!(self_cert, Err(Error::Forbidden(_)))
        && matches!(nomfa_cert, Err(Error::Forbidden(_)))
        && cert.certified
        && cert.certified_by.as_deref() == Some("carol")
        && matches!(cert_again, Err(Error::Conflict(_)))
        && imm.iter().all(|c| c.as_deref() == Some("42501"))
        && (rev.kind, rev.amount.to_string(), rev.reverses) == (EntryKind::Reversal, "-960.000000".into(), Some(fee.id))
        && matches!(rev_again, Err(Error::Conflict(_)))
        && eur.fact_certified.to_string() == "960.000000"
        && eur.fact_uncertified.to_string() == "-960.000000"
        && eur.estimated.to_string() == "4800.000000"
        && eur.entries == 3
        && alice_totals.is_empty()
        && alice_entry.is_none();
    record(
        "OP-005-ledger-golden-sod-immutable-reversal",
        "unapproved contract 409; contracted 960.000000 EUR DERIVED (finance-marked) and estimated 4800.000000 EUR INFERRED; forged contracted row on an unapproved contract 42501; self / no-MFA certification 403, carol certifies once; UPDATE / DELETE 42501; exact reversal -960.000000 once; fiona totals EUR certified 960, uncertified -960, estimated 4800 over 3 entries; alice sees no entry",
        ok,
        format!(
            "unapproved={unapproved:?} fee=({:?},{},{:?}) est=({:?},{},{:?}) forged={:?} self={self_cert:?} nomfa={nomfa_cert:?} again={cert_again:?} imm={imm:?} rev={} rev_again={rev_again:?} totals={totals:?} alice={alice_totals:?}",
            fee.kind,
            fee.amount,
            fee.label,
            est.kind,
            est.amount,
            est.label,
            code(&forged_fee),
            rev.amount
        ),
    );

    // OP-006 Home feed: insights + a breached outcome, per-user state isolated by principal.
    let mut tx = tx_as(&db, t, "alice", false).await;
    let items = feed::items(tx.conn(), &alice, today(), Utc::now()).await.unwrap();
    let breach = items.iter().find(|i| i.rule == "outcome_breached").cloned();
    let first_insight = items.iter().find(|i| i.id.starts_with("ins_")).cloned().unwrap();
    let done = feed::set_state(tx.conn(), &alice, &first_insight.id, FeedStatus::Done, None, today()).await.unwrap();
    let remind_past =
        feed::set_state(tx.conn(), &alice, &first_insight.id, FeedStatus::Reminded, Some(Utc::now() - Duration::hours(1)), today()).await;
    tx.commit().await.unwrap();
    let mut tx = tx_as(&db, t, "fiona", false).await;
    let fiona_items = feed::items(tx.conn(), &fiona, today(), Utc::now()).await.unwrap();
    // An item only fiona can see (insight ids are stable per subject, so pick one absent from alice's feed).
    let finance_only = fiona_items.iter().find(|i| i.markings.contains("finance") && !items.iter().any(|a| a.id == i.id)).cloned().unwrap();
    let fiona_state = fiona_items.iter().find(|i| i.id == first_insight.id).map(|i| i.status);
    let seen: i64 = sqlx::query_scalar("SELECT count(*) FROM axiom.feed_item_states").fetch_one(tx.conn()).await.unwrap();
    tx.rollback().await.unwrap();
    let mut tx = tx_as(&db, t, "alice", false).await;
    let after_items = feed::items(tx.conn(), &alice, today(), Utc::now()).await.unwrap();
    let alice_hidden = feed::set_state(tx.conn(), &alice, &finance_only.id, FeedStatus::Done, None, today()).await;
    tx.rollback().await.unwrap();
    let mut tx = tx_as(&db, t, "alice", false).await;
    let spoof = sqlx::query("INSERT INTO axiom.feed_item_states (principal_id, item_id, status) VALUES ('fiona', $1, 'done')")
        .bind(&finance_only.id)
        .execute(tx.conn())
        .await;
    tx.rollback().await.unwrap();
    let ok = breach.as_ref().is_some_and(|b| b.signal && b.id.starts_with("out_"))
        && done.status == FeedStatus::Done
        && matches!(remind_past, Err(Error::Invalid(_)))
        && after_items.iter().find(|i| i.id == first_insight.id).map(|i| i.status) == Some(FeedStatus::Done)
        && fiona_state == Some(FeedStatus::Open)
        && seen == 0
        && matches!(alice_hidden, Err(Error::NotFound))
        && code(&spoof).as_deref() == Some("42501");
    record(
        "OP-006-feed-breach-state-isolated",
        "alice's feed carries the breached outcome as a Signal item; done persists for alice only (fiona still open, fiona sees 0 state rows of alice); past reminder 422; a finance-only item is 404 for alice; writing another principal's state refused 42501",
        ok,
        format!(
            "breach={:?} remind_past={remind_past:?} fiona_state={fiona_state:?} seen={seen} alice_hidden={alice_hidden:?} spoof={:?}",
            breach.map(|b| (b.id, b.rule, b.signal)),
            code(&spoof)
        ),
    );

    // OP-007 tenant isolation: tenant B sees nothing of tenant A.
    let mut tx = tx_as(&db, tb, "beth", false).await;
    let b_list = definitions::list(tx.conn(), &beth).await.unwrap();
    let b_get = definitions::get(tx.conn(), &beth, "reduce_overdue_eur", None).await.unwrap();
    let b_contract = contracts::get(tx.conn(), &beth, "overdue_recovery_fee", None).await.unwrap();
    let b_entry = ledger::get(tx.conn(), &beth, fee.id).await.unwrap();
    let b_rows: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM axiom.outcome_definitions) + (SELECT count(*) FROM axiom.outcome_observations)
              + (SELECT count(*) FROM axiom.outcome_actions) + (SELECT count(*) FROM axiom.value_ledger)",
    )
    .fetch_one(tx.conn())
    .await
    .unwrap();
    let b_cert = ledger::certify(tx.conn(), &sec(tb, "beth", &["finance"], true), fee.id).await;
    tx.rollback().await.unwrap();
    let ok = b_list.is_empty()
        && b_get.is_none()
        && b_contract.is_none()
        && b_entry.is_none()
        && b_rows == 0
        && matches!(b_cert, Err(Error::NotFound));
    record(
        "OP-007-tenant-isolation",
        "tenant B: no outcome, contract or entry of tenant A; 0 rows across block-H tables; certifying A's entry is 404",
        ok,
        format!(
            "list={} get={} contract={} entry={} rows={b_rows} cert={b_cert:?}",
            b_list.len(),
            b_get.is_some(),
            b_contract.is_some(),
            b_entry.is_some()
        ),
    );

    // OP-010 back-dating, outcome visibility and markings on action ingestion; billing period
    // and base fee on the contracted basis.
    let mut tx = tx_as(&db, t, "olga", false).await;
    let mut old = event("backdated-8d", "reduce_overdue_eur", None, None);
    old.occurred_at = Utc::now() - Duration::days(8);
    let too_old = actions::ingest(tx.conn(), &olga, &old, Utc::now()).await;
    let mut pre = event("before-window", "reduce_overdue_eur", None, None);
    pre.occurred_at = Utc::now() - Duration::days(3);
    let pre_window = actions::ingest(tx.conn(), &olga, &pre, Utc::now()).await;
    let mut unmarked = event("unmarked", "reduce_overdue_eur", None, None);
    unmarked.markings.clear();
    let unmarked = actions::ingest(tx.conn(), &olga, &unmarked, Utc::now()).await;
    let unknown = actions::ingest(tx.conn(), &olga, &event("unknown-outcome", "no_such_outcome", None, None), Utc::now()).await;
    tx.rollback().await.unwrap();
    let mut tx = tx_as(&db, t, "alice", false).await;
    let mut hid = event("hidden-outcome", "reduce_overdue_eur", None, None);
    hid.markings.clear();
    let hidden = actions::ingest(tx.conn(), &alice, &hid, Utc::now()).await;
    tx.rollback().await.unwrap();
    // The database bounds back-dating against a server-set recorded_at (a forged recorded_at is
    // overwritten, so the 8-day-old row violates the CHECK).
    let mut tx = tx_as(&db, t, "olga", false).await;
    let raw_old = sqlx::query(
        "INSERT INTO axiom.outcome_actions (event_id, idempotency_key, event, action_type, source, status, occurred_at, outcome_name,
             markings, clearance, reported_by, recorded_at)
         VALUES ($1, 'raw-old', $2, 'open_exposure_review', 'agent', 'completed', $3, 'reduce_overdue_eur', ARRAY['finance'], 'internal', 'olga', $3)",
    )
    .bind(old.event_id)
    .bind(serde_json::to_value(&old).unwrap())
    .bind(old.occurred_at)
    .execute(tx.conn())
    .await;
    tx.rollback().await.unwrap();
    // An attested action 3 days back (inside the 7-day bound, admitted directly) moves the
    // outcome's intervention instant, but lies outside the contract's billing period, so the
    // contracted basis ignores it.
    let mut tx = tx_as(&db, t, "olga", false).await;
    sqlx::query(
        "INSERT INTO axiom.outcome_actions (event_id, idempotency_key, event, action_type, source, status, occurred_at, outcome_name,
             markings, clearance, reported_by)
         VALUES ($1, 'raw-3d', $2, 'open_exposure_review', 'agent', 'completed', $3, 'reduce_overdue_eur', ARRAY['finance'], 'internal', 'olga')",
    )
    .bind(pre.event_id)
    .bind(serde_json::to_value(&pre).unwrap())
    .bind(pre.occurred_at)
    .execute(tx.conn())
    .await
    .unwrap();
    let mut base = contract("overdue_recovery_base");
    base["base_fee"] = json!("100");
    let base_c = contracts::save(tx.conn(), &olga, base.to_string().as_bytes()).await.unwrap();
    let mut future = contract("overdue_recovery_next");
    future["billing_period"] = json!({"start": day(1), "end": day(90)});
    contracts::save(tx.conn(), &olga, future.to_string().as_bytes()).await.unwrap();
    let mut usd = contract("overdue_recovery_usd");
    usd["currency"] = json!("USD");
    let usd = contracts::save(tx.conn(), &olga, usd.to_string().as_bytes()).await;
    let mut float_cap = contract("overdue_recovery_cap");
    float_cap["cap"] = json!("5000.123");
    let sub_cent = contracts::save(tx.conn(), &olga, float_cap.to_string().as_bytes()).await;
    tx.commit().await.unwrap();
    let mut tx = tx_as(&db, t, "carol", true).await;
    contracts::approve(tx.conn(), &carol, "overdue_recovery_base", 1).await.unwrap();
    contracts::approve(tx.conn(), &carol, "overdue_recovery_next", 1).await.unwrap();
    tx.commit().await.unwrap();
    let mut tx = tx_as(&db, t, "olga", false).await;
    let general = analysis::report(tx.conn(), &olga, "reduce_overdue_eur", None, today()).await.unwrap().unwrap();
    let base_fee = ledger::record_contracted(tx.conn(), &olga, "overdue_recovery_base", 1, None).await;
    let next = ledger::record_contracted(tx.conn(), &olga, "overdue_recovery_next", 1, None).await;
    tx.commit().await.unwrap();
    let base_amount = base_fee.as_ref().map(|r| r.entry.amount.to_string()).unwrap_or_default();
    let base_basis_t0 = base_fee.as_ref().ok().and_then(|r| r.entry.basis["attribution"]["intervention_at"].as_str().map(str::to_string));
    let ok = matches!(&too_old, Err(Error::Invalid(i)) if i.iter().any(|x| x.path == "occurred_at"))
        && matches!(&pre_window, Err(Error::Invalid(i)) if i.iter().any(|x| x.path == "occurred_at"))
        && matches!(&unmarked, Err(Error::Invalid(i)) if i.iter().any(|x| x.path == "markings"))
        && matches!(&unknown, Err(Error::Invalid(i)) if i.iter().any(|x| x.path == "outcome"))
        && matches!(&hidden, Err(Error::Invalid(i)) if i.iter().any(|x| x.path == "outcome"))
        && code(&raw_old).as_deref() == Some("23514")
        && general.attribution.intervention_at.map(|t| t.date_naive()) == Some(pre.occurred_at.date_naive())
        && base_c.spec.base_fee.to_string() == "100.000000"
        && base_amount == "1060.000000"
        && base_basis_t0.as_deref().is_some_and(|s| !s.starts_with(&pre.occurred_at.date_naive().to_string()))
        && matches!(next, Err(Error::Unprocessable(_)))
        && matches!(&usd, Err(Error::Invalid(i)) if i.iter().any(|x| x.path == "currency"))
        && matches!(&sub_cent, Err(Error::Invalid(i)) if i.iter().any(|x| x.path == "cap"));
    record(
        "OP-010-backdating-period-base-fee",
        "ingest refuses occurred_at 8 days back, before the measurement window, without the outcome's markings, an unknown outcome and (for alice) a hidden outcome (422); a raw 8-day-old row violates the CHECK against the server-set recorded_at (23514); a 3-day-old attested action moves the general intervention instant but not the billing-period basis: base 100.00 + 960.00 = 1060.000000 EUR; a contract whose billing period has no data records nothing (422); USD contract on a EUR KPI and a sub-cent cap refused (422)",
        ok,
        format!(
            "too_old={too_old:?} pre={pre_window:?} unmarked={unmarked:?} unknown={unknown:?} hidden={hidden:?} raw_old={:?} general_t0={:?} base={base_amount} base_t0={base_basis_t0:?} next={next:?} usd={usd:?} cap={sub_cent:?}",
            code(&raw_old),
            general.attribution.intervention_at
        ),
    );
}
