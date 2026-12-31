//! M4 intelligence on REAL PostgreSQL 18 (tenant-bound transactions, RLS): golden numbers on the
//! M1 synthetic multi-system dataset for readers of different clearance, aggregate side-channel
//! resistance (hidden rows never move any result), evidence filtering, and per-tenant metric
//! definitions (immutable versions, separation-of-duties certification enforced by the
//! application AND the database, tenant isolation). Synthetic data only.

// Integration-test helpers outside #[test] fns: panicking on setup failure is the intent.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axiom_authorization::{Classification, Subject, SubjectKind, default_policy};
use axiom_evidence::Evidence;
use axiom_intelligence::calc::Band;
use axiom_intelligence::model::NoModel;
use axiom_intelligence_store_pg::{Error, metrics, service};
use axiom_ontology::{Assertion, OntologyError, SecurityContext};
use axiom_ontology_store_pg::store::{self, LinkInput, ObjectInput};
use axiom_ontology_store_pg::usecase::seed;
use axiom_tenancy::{ActorType, TenantContext, TenantId};
use axiom_testkit::TestDb;
use chrono::Utc;
use serde_json::{Map, Value, json};
use uuid::Uuid;

const SUITE: &str = "intelligence-m4-pg";
const CONTROLS: &[&str] = &["DIRECTIVE-M4", "DIRECTIVE-M1-USECASE", "SOC2-CC6.1", "SOC2-CC8.1", "ISO27001-A.8.3", "CWE-203"];

fn record(id: &str, expected: &str, ok: bool, actual: String) {
    Evidence::new(SUITE, id).controls(CONTROLS).expected(expected).outcome(ok, actual.clone());
    assert!(ok, "{id}: expected {expected}; actual {actual}");
}

fn ctx(t: Uuid, actor: &str) -> TenantContext {
    TenantContext::new(TenantId::from_uuid(t), actor, ActorType::Human, "corr-intel-m4")
}

fn sec(t: Uuid, clearance: Classification, markings: &[&str]) -> SecurityContext {
    let s = Subject {
        tenant_id: t,
        id: "reader".into(),
        kind: SubjectKind::Human,
        roles: ["analyst".to_string()].into_iter().collect(),
        attributes: BTreeMap::new(),
        clearance,
        mfa: true,
        agent_id: None,
        on_behalf_of: None,
    };
    SecurityContext::new(s, Arc::new(default_policy(t)), markings.iter().map(|m| m.to_string()).collect())
}

fn money(v: &BTreeMap<String, i64>) -> String {
    serde_json::to_string(v).unwrap()
}

async fn seeded(db: &TestDb, slug: &str) -> Uuid {
    let t = db.provision_tenant(slug).await;
    let mut tx = db.begin(&ctx(t, "seeder")).await.unwrap();
    seed(tx.conn(), "seeder").await.unwrap();
    tx.commit().await.unwrap();
    t
}

#[tokio::test]
async fn golden_numbers_two_clearances_and_side_channels() {
    let db = TestDb::create().await;
    let t = seeded(&db, "intel-m4-a").await;
    let today = Utc::now().date_naive();
    let fiona = sec(t, Classification::Confidential, &["finance"]);
    let alice = sec(t, Classification::Confidential, &[]);
    let viewer = sec(t, Classification::Internal, &[]);

    // IP-001 golden numbers for the finance reader.
    let mut tx = db.begin(&ctx(t, "fiona")).await.unwrap();
    let c = service::compute(tx.conn(), &fiona, today, &NoModel).await.unwrap();
    tx.rollback().await.unwrap();
    let a = &c.analysis;
    let names: Vec<&str> = a.exposure.iter().map(|e| e.customer.as_str()).collect();
    let by_name = |n: &str| a.exposure.iter().find(|e| e.customer.starts_with(n)).unwrap();
    let conc: BTreeMap<&str, (i64, u32, u32)> =
        a.concentration.by_currency.iter().map(|x| (x.currency.as_str(), (x.total_arr_minor, x.top_share_bp, x.hhi_bp))).collect();
    let renewal: Vec<(String, u32, Band)> = a.renewal.iter().map(|r| (r.customer.clone(), r.score, r.band)).collect();
    let ok = names == ["Customer Foxtrot (synthetic)", "Customer November (synthetic)", "Customer Tango (synthetic)"]
        && money(&by_name("Customer November").overdue.value) == r#"{"EUR":4800000}"#
        && money(&by_name("Customer November").contract_value_at_risk.value) == r#"{"EUR":48000000}"#
        && money(&by_name("Customer Tango").overdue.value) == r#"{"GBP":1250000}"#
        && money(&by_name("Customer Foxtrot").contract_value_at_risk.value) == r#"{"GBP":9500000}"#
        && by_name("Customer November").contributing_projects.len() == 2
        && conc.get("EUR") == Some(&(51_200_000, 9_375, 8_828))
        && conc.get("GBP") == Some(&(21_500_000, 5_581, 5_067))
        && renewal.first().map(|r| (r.1, r.2)) == Some((100, Band::High))
        && renewal.get(1).map(|r| (r.0.as_str(), r.1)) == Some(("Customer Foxtrot (synthetic)", 50))
        && a.margin.len() == 1
        && a.margin[0].margin_at_risk_minor == 7_200_000
        && a.expansion.len() == 2
        && a.synthetic_data
        && by_name("Customer November").overdue.markings.contains("finance");
    record(
        "IP-001-golden-numbers-finance-reader",
        "exposed = Foxtrot, November, Tango; November overdue EUR 4,800,000 and at-risk EUR 48,000,000; Tango overdue GBP 1,250,000; Foxtrot at-risk GBP 9,500,000; 2 contributing projects; EUR conc 9375/8828 bp, GBP 5581/5067 bp; renewal November 100 high, Foxtrot 50; margin EUR 7,200,000; 2 expansion signals; overdue marked finance",
        ok,
        format!(
            "names={names:?} conc={conc:?} renewal={renewal:?} margin={:?}",
            a.margin.iter().map(|m| m.margin_at_risk_minor).collect::<Vec<_>>()
        ),
    );

    // IP-002 the reader without the finance marking: no invoice, no overdue amount, no invoice
    // id or evidence anywhere in the response; Tango (exposed only through invoices) disappears.
    let mut tx = db.begin(&ctx(t, "alice")).await.unwrap();
    let ca = service::compute(tx.conn(), &alice, today, &NoModel).await.unwrap();
    let ans = service::answers(tx.conn(), &alice, today, &NoModel).await.unwrap();
    let invoice_ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT e.id FROM axiom.entities e JOIN axiom.object_types t ON t.tenant_id = e.tenant_id AND t.id = e.object_type_id WHERE t.api_name = 'invoice'",
    )
    .fetch_all(tx.conn())
    .await
    .unwrap();
    let invoice_evidence: Vec<Uuid> =
        sqlx::query_scalar("SELECT s.evidence_id FROM axiom.entity_sources s WHERE s.entity_id = ANY($1) AND s.evidence_id IS NOT NULL")
            .bind(invoice_ids.clone())
            .fetch_all(tx.conn())
            .await
            .unwrap();
    tx.rollback().await.unwrap();
    let body = serde_json::to_string(&(&ca.analysis, &ans)).unwrap();
    let leaked: Vec<Uuid> = invoice_ids.iter().chain(invoice_evidence.iter()).copied().filter(|i| body.contains(&i.to_string())).collect();
    let names: Vec<&str> = ca.analysis.exposure.iter().map(|e| e.customer.as_str()).collect();
    let ok = names == ["Customer Foxtrot (synthetic)", "Customer November (synthetic)"]
        && ca.analysis.exposure.iter().all(|e| e.overdue.value.is_empty())
        && leaked.is_empty()
        && invoice_ids.len() == 5
        && ans.q5_visibility.not_visible_types == ["invoice"]
        && ans.markings.iter().all(|m| m != "finance");
    record(
        "IP-002-no-finance-marking-no-leak",
        "alice: exposed = Foxtrot, November; no overdue amount; none of the 5 invoice ids or their evidence ids appear; q5 names `invoice` as not visible",
        ok,
        format!("names={names:?} leaked={leaked:?} q5={:?}", ans.q5_visibility.not_visible_types),
    );

    // IP-003 internal clearance: confidential amounts are withheld -> no at-risk amount, no
    // concentration, the gap reported (never guessed).
    let mut tx = db.begin(&ctx(t, "viewer")).await.unwrap();
    let cv = service::compute(tx.conn(), &viewer, today, &NoModel).await.unwrap();
    tx.rollback().await.unwrap();
    let ok = cv.analysis.exposure.iter().all(|e| e.contract_value_at_risk.value.is_empty() && !e.incomplete_inputs.is_empty())
        && cv.analysis.concentration.by_currency.is_empty()
        && cv.analysis.concentration.incomplete_inputs == 5
        && cv.analysis.margin.is_empty();
    record(
        "IP-003-internal-clearance-withheld-not-guessed",
        "internal clearance: no at-risk amounts, no concentration (5 incomplete inputs), no margin results",
        ok,
        format!("exposure={} conc={:?}", cv.analysis.exposure.len(), cv.analysis.concentration.incomplete_inputs),
    );

    // IP-004 side channels: add HIDDEN rows (marking `secret` nobody here holds) that would move
    // every number if they were read: a huge overdue invoice on November's contract, a huge
    // customer, a delayed project on Charlie's contract. Every reader's results are unchanged
    // byte for byte.
    let before: Vec<String> = {
        let mut out = Vec::new();
        for s in [&fiona, &alice, &viewer] {
            let mut tx = db.begin(&ctx(t, "r")).await.unwrap();
            let c = service::compute(tx.conn(), s, today, &NoModel).await.unwrap();
            let f = service::feed(tx.conn(), s, today, &NoModel).await.unwrap();
            tx.rollback().await.unwrap();
            out.push(serde_json::to_string(&(c.analysis, f)).unwrap());
        }
        out
    };
    let mut tx = db.begin(&ctx(t, "seeder")).await.unwrap();
    let (version, def) = store::published(tx.conn()).await.unwrap().unwrap();
    let contract_n: Uuid = sqlx::query_scalar(
        "SELECT e.id FROM axiom.entities e JOIN axiom.object_types t ON t.tenant_id = e.tenant_id AND t.id = e.object_type_id
         WHERE t.api_name = 'contract' AND e.properties->>'name' LIKE 'C-n-%'",
    )
    .fetch_one(tx.conn())
    .await
    .unwrap();
    let contract_c: Uuid = sqlx::query_scalar(
        "SELECT e.id FROM axiom.entities e JOIN axiom.object_types t ON t.tenant_id = e.tenant_id AND t.id = e.object_type_id
         WHERE t.api_name = 'contract' AND e.properties->>'name' LIKE 'C-c-%'",
    )
    .fetch_one(tx.conn())
    .await
    .unwrap();
    let obj = |t: &str, sid: &str, props: Value| ObjectInput {
        object_type: t.into(),
        source_system: "billing".into(),
        source_object: "hidden".into(),
        source_id: sid.into(),
        properties: props.as_object().cloned().unwrap_or_else(Map::new),
        classification: None,
        extra_markings: vec!["secret".into()],
        owner: None,
        valid_from: None,
        valid_to: None,
        evidence_id: None,
        synthetic: true,
    };
    let day = |o: i64| (today + chrono::Duration::days(o)).format("%Y-%m-%d").to_string();
    let inv = store::upsert_object(
        tx.conn(),
        &def,
        version,
        &obj("invoice", "HIDDEN-INV", json!({"name": "hidden (synthetic)", "amount": 999_000_000, "currency": "EUR", "due_date": day(-90), "paid": false, "days_overdue": 90})),
    )
    .await
    .unwrap();
    let link = |t: &str, s: Uuid, d: Uuid| LinkInput {
        link_type: t.into(),
        source: s,
        target: d,
        assertion: Assertion::Fact,
        confidence: None,
        evidence_ids: vec![],
        rule: None,
        synthetic: true,
    };
    store::link(tx.conn(), &def, &link("invoice_for", inv, contract_n)).await.unwrap();
    store::upsert_object(
        tx.conn(),
        &def,
        version,
        &obj("customer", "HIDDEN-CUST", json!({"name": "hidden customer (synthetic)", "segment": "enterprise", "arr": 900_000_000, "currency": "EUR", "health_score": 1})),
    )
    .await
    .unwrap();
    let prj = store::upsert_object(
        tx.conn(),
        &def,
        version,
        &obj("project", "HIDDEN-PRJ", json!({"name": "hidden project (synthetic)", "status": "delayed", "contractual_milestone": true})),
    )
    .await
    .unwrap();
    store::link(tx.conn(), &def, &link("delivers", prj, contract_c)).await.unwrap();
    tx.commit().await.unwrap();
    let mut after = Vec::new();
    for s in [&fiona, &alice, &viewer] {
        let mut tx = db.begin(&ctx(t, "r")).await.unwrap();
        let c = service::compute(tx.conn(), s, today, &NoModel).await.unwrap();
        let f = service::feed(tx.conn(), s, today, &NoModel).await.unwrap();
        tx.rollback().await.unwrap();
        after.push(serde_json::to_string(&(c.analysis, f)).unwrap());
    }
    // A reader who DOES hold `secret` sees the change (the rows are real, not inert).
    let both = sec(t, Classification::Confidential, &["finance", "secret"]);
    let mut tx = db.begin(&ctx(t, "r")).await.unwrap();
    let cb = service::compute(tx.conn(), &both, today, &NoModel).await.unwrap();
    tx.rollback().await.unwrap();
    let n_both = cb.analysis.exposure.iter().find(|e| e.customer.starts_with("Customer November")).map(|e| e.overdue.value.clone());
    let ok = before == after && n_both.as_ref().and_then(|m| m.get("EUR")).copied() == Some(4_800_000 + 999_000_000);
    record(
        "IP-004-aggregates-no-side-channel",
        "after adding hidden (secret) invoice, customer and delayed project, the finance, no-finance and internal readers' analyses and insight feeds are byte-identical; a reader holding `secret` sees EUR 1,003,800,000 overdue",
        ok,
        format!("unchanged={} with_secret={n_both:?}", before == after),
    );

    // IP-005 evidence: the finance reader's answers cite visible evidence only, including the
    // overdue invoice's; every cited id resolves through the M1 evidence decision.
    let mut tx = db.begin(&ctx(t, "fiona")).await.unwrap();
    let ans = service::answers(tx.conn(), &fiona, today, &NoModel).await.unwrap();
    let cited: Vec<Uuid> = ans.q4_evidence.iter().map(|e| e.evidence_id).collect();
    let resolved = store::secure_evidence(tx.conn(), &fiona, &cited).await.unwrap();
    tx.rollback().await.unwrap();
    let ok = !cited.is_empty()
        && resolved.len() == cited.iter().collect::<BTreeSet<_>>().len()
        && ans.q4_evidence.iter().any(|e| e.object_type == "invoice");
    record(
        "IP-005-evidence-cited-is-visible",
        "q4 evidence is non-empty, includes an invoice's evidence for the finance reader, and every cited evidence id is readable by that reader",
        ok,
        format!("cited={} resolved={}", cited.len(), resolved.len()),
    );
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

fn code(e: &sqlx::Error) -> Option<String> {
    e.as_database_error().and_then(|d| d.code()).map(|c| c.to_string())
}

#[tokio::test]
async fn metric_definitions_versioned_certified_isolated() {
    let db = TestDb::create().await;
    let a = seeded(&db, "intel-m4-metrics-a").await;
    let b = seeded(&db, "intel-m4-metrics-b").await;
    let fiona = sec(a, Classification::Confidential, &["finance"]);

    // IM-001 save validates against the published ontology; each save is a new version.
    let mut tx = db.begin(&ctx(a, "olga")).await.unwrap();
    let (ov, def) = store::published(tx.conn()).await.unwrap().unwrap();
    let v1 = metrics::save(tx.conn(), &def, ov, METRIC, "olga").await.unwrap();
    let v2 = metrics::save(tx.conn(), &def, ov, &METRIC.replace("(synthetic)", "v2 (synthetic)"), "olga").await.unwrap();
    let bad = metrics::save(tx.conn(), &def, ov, &format!("{METRIC}joins:\n  - x\n"), "olga").await;
    let sql = metrics::save(
        tx.conn(),
        &def,
        ov,
        &METRIC.replace("paid = false AND days_overdue > 0", "1 = 1; DROP TABLE axiom.entities"),
        "olga",
    )
    .await;
    let list = metrics::list(tx.conn()).await.unwrap();
    tx.commit().await.unwrap();
    let ok = v1.version == 1
        && v2.version == 2
        && !v1.certified
        && v1.spec_sha256 != v2.spec_sha256
        && matches!(bad, Err(Error::Intel(_)))
        && matches!(sql, Err(Error::Intel(_)))
        && list.len() == 1
        && list[0].latest_version == 2
        && list[0].latest_certified_version.is_none();
    record(
        "IM-001-save-validates-and-versions",
        "v1 then v2 saved (different hashes); a `joins` document and a SQL filter are rejected before any write; list shows latest 2, none certified",
        ok,
        format!("v1={} v2={} bad={bad:?} sql_err={} list={list:?}", v1.version, v2.version, sql.is_err()),
    );

    // IM-002 evaluation for the finance reader (golden) and for a reader without finance.
    let mut tx = db.begin(&ctx(a, "fiona")).await.unwrap();
    let r = service::evaluate_metric(tx.conn(), &fiona, "overdue_by_segment", Some(1)).await.unwrap().unwrap();
    let r_alice =
        service::evaluate_metric(tx.conn(), &sec(a, Classification::Confidential, &[]), "overdue_by_segment", None).await.unwrap().unwrap();
    let missing = service::evaluate_metric(tx.conn(), &fiona, "no_such_metric", None).await.unwrap();
    tx.rollback().await.unwrap();
    let rows: Vec<(Value, Value, Value, Value)> = r
        .rows
        .iter()
        .map(|x| {
            (
                x.dimensions["currency"].clone(),
                x.dimensions["segment"].clone(),
                x.measures["overdue_amount"].clone(),
                x.measures["invoices"].clone(),
            )
        })
        .collect();
    let ok =
        rows == vec![
            (json!("EUR"), json!("enterprise"), json!(4_800_000), json!(1)),
            (json!("GBP"), json!("mid_market"), json!(1_250_000), json!(1)),
        ] && r.version == 1
            && r.markings.contains("finance")
            && r_alice.rows.is_empty()
            && r_alice.inputs_considered == 0
            && r_alice.version == 2
            && missing.is_none();
    record(
        "IM-002-evaluate-golden-and-secure",
        "finance reader: (EUR, enterprise) 4,800,000 x1 and (GBP, mid_market) 1,250,000 x1, marked finance; reader without finance: no rows, 0 inputs; unknown metric -> None",
        ok,
        format!("rows={rows:?} alice_rows={} missing={}", r_alice.rows.len(), missing.is_none()),
    );

    // IM-003 certification: the author is refused (application), another approver succeeds, a
    // second certification conflicts; the database refuses SoD violations and edits on its own.
    let mut tx = db.begin(&ctx(a, "olga")).await.unwrap();
    let own = metrics::certify(tx.conn(), "overdue_by_segment", 1, "olga").await;
    tx.rollback().await.unwrap();
    let mut tx = db.begin(&ctx(a, "bob")).await.unwrap();
    let certified = metrics::certify(tx.conn(), "overdue_by_segment", 1, "bob").await.unwrap();
    let again = metrics::certify(tx.conn(), "overdue_by_segment", 1, "bob").await;
    let nope = metrics::certify(tx.conn(), "overdue_by_segment", 99, "bob").await;
    tx.commit().await.unwrap();
    let mut tx = db.begin(&ctx(a, "olga")).await.unwrap();
    let db_sod = sqlx::query(
        "UPDATE axiom.metric_definitions SET certified = true, certified_by = created_by, certified_at = now() WHERE version = 2",
    )
    .execute(tx.conn())
    .await;
    tx.rollback().await.unwrap();
    let mut tx = db.begin(&ctx(a, "olga")).await.unwrap();
    let db_edit = sqlx::query("UPDATE axiom.metric_definitions SET source_yaml = 'x' WHERE version = 1").execute(tx.conn()).await;
    tx.rollback().await.unwrap();
    let mut tx = db.begin(&ctx(a, "olga")).await.unwrap();
    let db_uncert =
        sqlx::query("UPDATE axiom.metric_definitions SET certified = false, certified_by = NULL, certified_at = NULL WHERE version = 1")
            .execute(tx.conn())
            .await;
    tx.rollback().await.unwrap();
    let mut tx = db.begin(&ctx(a, "olga")).await.unwrap();
    let db_delete = sqlx::query("DELETE FROM axiom.metric_definitions WHERE version = 2").execute(tx.conn()).await;
    tx.rollback().await.unwrap();
    let ok = matches!(own, Err(Error::Ontology(OntologyError::Forbidden(_))))
        && certified.certified
        && certified.certified_by.as_deref() == Some("bob")
        && matches!(again, Err(Error::Ontology(OntologyError::Conflict(_))))
        && matches!(nope, Err(Error::Ontology(OntologyError::NotFound)))
        && db_sod.as_ref().err().and_then(code).as_deref() == Some("23514")
        && db_edit.as_ref().err().and_then(code).as_deref() == Some("42501")
        && db_uncert.as_ref().err().and_then(code).as_deref() == Some("42501")
        && db_delete.is_err();
    record(
        "IM-003-certification-sod-and-immutability",
        "author certify -> Forbidden; other certifier -> certified by bob; again -> Conflict; unknown version -> NotFound; DB: self-certify 23514, edit 42501, un-certify 42501, delete refused",
        ok,
        format!(
            "own={own:?} again={} nope={} db_sod={:?} db_edit={:?} db_uncert={:?} db_delete_err={}",
            again.is_err(),
            nope.is_err(),
            db_sod.as_ref().err().and_then(code),
            db_edit.as_ref().err().and_then(code),
            db_uncert.as_ref().err().and_then(code),
            db_delete.is_err()
        ),
    );

    // IM-004 tenant isolation: tenant B sees no metric of tenant A and cannot certify it.
    let mut tx = db.begin(&ctx(b, "bob")).await.unwrap();
    let list_b = metrics::list(tx.conn()).await.unwrap();
    let get_b = metrics::get(tx.conn(), "overdue_by_segment", None).await.unwrap();
    let cert_b = metrics::certify(tx.conn(), "overdue_by_segment", 2, "bob").await;
    let eval_b =
        service::evaluate_metric(tx.conn(), &sec(b, Classification::Confidential, &["finance"]), "overdue_by_segment", None).await.unwrap();
    tx.rollback().await.unwrap();
    let ok = list_b.is_empty() && get_b.is_none() && matches!(cert_b, Err(Error::Ontology(OntologyError::NotFound))) && eval_b.is_none();
    record(
        "IM-004-tenant-isolation",
        "tenant B: list empty, get None, certify NotFound, evaluate None for tenant A's metric",
        ok,
        format!("list={} get={} cert={cert_b:?} eval={}", list_b.len(), get_b.is_none(), eval_b.is_none()),
    );
}
