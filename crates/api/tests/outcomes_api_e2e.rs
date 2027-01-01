//! HTTP-level tests of the M6 outcome routes and the Home feed against REAL PostgreSQL 18 and
//! REAL Keycloak (same harness as `intelligence_api_e2e.rs`, separate realm). Users: `olga`
//! (ontology admin; in THIS test realm also given the synthetic `finance` marking so she can
//! author a finance-marked outcome), `fiona` (analyst + finance), `alice` (analyst), `bob`
//! (administrator, password only: no MFA), `beth` (analyst, other tenant). Golden scenario:
//! KPI 4,800,000 -> action -> 0, before/after attribution, contracted success fee 960.00 EUR.
//!
//! The Keycloak test realm cannot issue an MFA-bearing token through the direct grant (see
//! docs/M0_1_ACCEPTANCE.md), so the POSITIVE contract approval runs through the store with an
//! MFA-bound principal (the same code path the route calls, plus the database trigger); over
//! HTTP this test proves the refusals (no MFA, no approve grant) and their audit records.

// Integration-test helpers outside #[test] fns: panicking on setup failure is the intent.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration as StdDuration;
use std::time::{SystemTime, UNIX_EPOCH};

use axiom_api::{AppState, RateLimits, serve};
use axiom_authorization::{Classification, Enforcer, Subject, SubjectKind, default_policy};
use axiom_config::Profile;
use axiom_evidence::Evidence;
use axiom_identity::{InMemoryRevocations, RemoteJwks, TokenValidator, ValidatorConfig};
use axiom_ontology::SecurityContext;
use axiom_outcomes_store_pg::contracts;
use axiom_tenancy::{ActorType, BoundPrincipal, TenantContext, TenantId};
use axiom_testkit::TestDb;
use chrono::{Duration, Utc};
use hmac::{Hmac, Mac};
use reqwest::{Client, Method, StatusCode, Url};
use serde_json::{Value, json};
use sha2::Sha256;
use uuid::Uuid;

const SUITE: &str = "outcomes-api-e2e";
const CONTROLS: &[&str] = &[
    "DIRECTIVE-M6-OUTCOMES-API",
    "SOC2-CC6.1",
    "SOC2-CC6.3",
    "SOC2-CC7.2",
    "ISO27001-A.5.3",
    "ISO27001-A.8.15",
    "OWASP-A01",
    "CWE-639",
    "CWE-203",
];
const REALM: &str = "axiom-outapitest";
const T_ALPHA: &str = "0193f5a0-0000-7000-8000-0000000a11a0";
const T_BETA: &str = "0193f5a0-0000-7000-8000-0000000be7a0";
const HARNESS: (&str, &str) = ("axiom-test-harness", "axiom-harness-local-only");

fn record(id: &str, expected: &str, ok: bool, actual: String) {
    Evidence::new(SUITE, id).controls(CONTROLS).expected(expected).outcome(ok, actual.clone());
    assert!(ok, "{id}: expected {expected}; actual {actual}");
}

fn form(pairs: &[(&str, &str)]) -> String {
    Url::parse_with_params("http://x/", pairs).unwrap().query().unwrap_or_default().to_string()
}

async fn token(http: &Client, base: &str, realm: &str, pairs: &[(&str, &str)]) -> String {
    let r = http
        .post(format!("{base}/realms/{realm}/protocol/openid-connect/token"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form(pairs))
        .send()
        .await
        .unwrap();
    let status = r.status();
    let v: Value = r.json().await.unwrap_or(Value::Null);
    assert!(status.is_success(), "token request failed: {status} {v}");
    v["access_token"].as_str().unwrap().to_string()
}

async fn user_token(http: &Client, base: &str, user: &str, pw: &str) -> String {
    let p = [("grant_type", "password"), ("client_id", HARNESS.0), ("client_secret", HARNESS.1), ("username", user), ("password", pw)];
    token(http, base, REALM, &p).await
}

/// RFC 6238 TOTP (HMAC-SHA256, 30 s, 6 digits) for the synthetic CI secret of `bob`.
fn totp(secret: &[u8]) -> String {
    let t = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() / 30;
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(secret).unwrap();
    m.update(&t.to_be_bytes());
    let h = m.finalize().into_bytes();
    let o = (h[h.len() - 1] & 0x0f) as usize;
    let bin = ((u32::from(h[o]) & 0x7f) << 24) | (u32::from(h[o + 1]) << 16) | (u32::from(h[o + 2]) << 8) | u32::from(h[o + 3]);
    format!("{:06}", bin % 1_000_000)
}

/// bob has a TOTP credential, so Keycloak refuses a password-only login; the token still carries
/// no MFA claim Axiom accepts (no `amr` mapping in the test realm), so Axiom sees mfa = false.
async fn bob_token(http: &Client, base: &str) -> String {
    let code = totp(b"axiomcitotpsecret0123456789abcdef");
    let p = [
        ("grant_type", "password"),
        ("client_id", HARNESS.0),
        ("client_secret", HARNESS.1),
        ("username", "bob"),
        ("password", "Bob-local-only-pass-1"),
        ("totp", code.as_str()),
    ];
    token(http, base, REALM, &p).await
}

async fn setup_realm(http: &Client, base: &str) {
    let admin_user = std::env::var("AXIOM_TEST_KEYCLOAK_ADMIN_USER").unwrap();
    let admin_pw = std::env::var("AXIOM_TEST_KEYCLOAK_ADMIN_PASSWORD").unwrap();
    let admin = token(
        http,
        base,
        "master",
        &[("grant_type", "password"), ("client_id", "admin-cli"), ("username", &admin_user), ("password", &admin_pw)],
    )
    .await;
    let _ = http.delete(format!("{base}/admin/realms/{REALM}")).bearer_auth(&admin).send().await;
    let mut realm: Value = serde_json::from_str(include_str!("../../identity/tests/fixtures/idtest-realm.json")).unwrap();
    realm["realm"] = json!(REALM);
    realm["displayName"] = json!("Axiom outcomes API e2e test realm (CI ONLY, synthetic users)");
    if let Some(o) = realm.as_object_mut() {
        o.remove("identityProviders");
        o.remove("identityProviderMappers");
    }
    // olga authors the finance-marked outcome in this test: give her the synthetic marking through
    // the OD-10 group path (the only marking source in non-test builds), not the legacy role.
    if let Some(users) = realm["users"].as_array_mut() {
        for u in users.iter_mut().filter(|u| u["username"] == "olga") {
            if let Some(groups) = u["groups"].as_array_mut() {
                groups.push(json!("/axiom-markings/finance"));
            }
        }
    }
    let r = http
        .post(format!("{base}/admin/realms"))
        .bearer_auth(&admin)
        .header("content-type", "application/json")
        .body(realm.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED, "create realm: {}", r.text().await.unwrap_or_default());
}

async fn start(db: &TestDb, kc: &str) -> String {
    let jwks = RemoteJwks::new(&format!("{kc}/realms/{REALM}/protocol/openid-connect/certs")).unwrap();
    let validator = TokenValidator::new(
        ValidatorConfig::new(&format!("{kc}/realms/{REALM}"), "axiom-api"),
        Arc::new(jwks),
        Arc::new(InMemoryRevocations::default()),
    );
    let state = AppState::new(validator, Enforcer::new(), db.tdb.clone(), RateLimits { capacity: 10_000.0, refill_per_sec: 1_000.0 })
        .with_profile(Profile::LocalCore);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve(listener, state).await;
    });
    format!("http://{addr}")
}

#[derive(Debug)]
struct Resp {
    status: StatusCode,
    content_type: String,
    body: Value,
    text: String,
}

async fn call(http: &Client, method: Method, url: String, bearer: &str, headers: &[(&str, &str)], body: Option<(&str, String)>) -> Resp {
    let mut r = http.request(method, url).bearer_auth(bearer);
    for (k, v) in headers {
        r = r.header(*k, *v);
    }
    if let Some((ct, b)) = body {
        r = r.header("content-type", ct).body(b);
    }
    let resp = r.send().await.unwrap();
    let status = resp.status();
    let content_type = resp.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
    let text = resp.text().await.unwrap_or_default();
    let body = serde_json::from_str(&text).unwrap_or(Value::Null);
    Resp { status, content_type, body, text }
}

async fn get(http: &Client, url: String, bearer: &str) -> Resp {
    call(http, Method::GET, url, bearer, &[], None).await
}

async fn post(http: &Client, url: String, bearer: &str, corr: &str, body: Value) -> Resp {
    call(http, Method::POST, url, bearer, &[("x-request-id", corr)], Some(("application/json", body.to_string()))).await
}

fn code(r: &Resp) -> &str {
    r.body["code"].as_str().unwrap_or("")
}

fn sans_corr(r: &Resp) -> (u16, Value) {
    let mut b = r.body.clone();
    if let Some(e) = b.as_object_mut() {
        e.remove("correlation_id");
    }
    (r.status.as_u16(), b)
}

fn tctx(t: &str, actor: &str) -> TenantContext {
    TenantContext::new(TenantId::from_uuid(Uuid::parse_str(t).unwrap()), actor, ActorType::Service, "corr-outcomes-e2e")
}

/// (actor, resource_type, action, decision, correlation id).
type Row = (String, String, String, String, String);

async fn audit_rows(db: &TestDb, t: &str) -> Vec<Row> {
    let mut tx = db.begin(&tctx(t, "auditor")).await.unwrap();
    let rows: Vec<Row> =
        sqlx::query_as("SELECT actor_id, resource_type, action, decision, correlation_id FROM axiom.audit_events ORDER BY seq")
            .fetch_all(tx.conn())
            .await
            .unwrap();
    tx.rollback().await.unwrap();
    rows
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

fn outcome(name: &str) -> Value {
    json!({
        "format": "axiom.outcome/v1",
        "name": name,
        "title": "Reduce overdue EUR invoices (synthetic)",
        "category": "financial_risk",
        "kpi": {"metric": "overdue_by_segment", "metric_version": 1, "measure": "overdue_amount",
                "dimensions": {"currency": "EUR", "segment": "enterprise"}, "empty_as_zero": true},
        "direction": "decrease",
        "unit": "EUR_minor",
        "baseline": {"value": "4800000", "as_of": day(-1)},
        "target": {"value": "0", "by": day(90)},
        "measurement": {"start": day(-1), "end": day(90)},
        "owner": "finance-ops (synthetic)",
        "risk_class": "medium",
        "value_assumption": {"per_unit": "0.001", "currency": "EUR", "rationale": "1% of the recovered amount (assumption)"},
        "markings": ["finance"]
    })
}

#[tokio::test]
async fn outcome_routes_http_security() {
    let Ok(kc) = std::env::var("AXIOM_TEST_KEYCLOAK_URL") else {
        Evidence::new(SUITE, "IO-000-keycloak").controls(CONTROLS).dependency_missing("AXIOM_TEST_KEYCLOAK_URL not set");
        return;
    };
    if std::env::var("AXIOM_TEST_KEYCLOAK_ADMIN_PASSWORD").is_err() {
        Evidence::new(SUITE, "IO-000-keycloak-admin").controls(CONTROLS).dependency_missing("AXIOM_TEST_KEYCLOAK_ADMIN_PASSWORD not set");
        return;
    }
    let kc = kc.trim_end_matches('/').to_string();
    let http = Client::new();
    setup_realm(&http, &kc).await;
    let db = TestDb::create().await;
    for (id, slug) in [(T_ALPHA, "alpha"), (T_BETA, "beta")] {
        sqlx::query("SELECT axiom.provision_tenant($1::uuid, $2, $3)")
            .bind(id)
            .bind(slug)
            .bind(format!("Synthetic {slug}"))
            .execute(&db.provisioner)
            .await
            .unwrap();
    }
    let api = start(&db, &kc).await;
    let olga = user_token(&http, &kc, "olga", "Olga-local-only-pass-1").await;
    let alice = user_token(&http, &kc, "alice", "Alice-local-only-pass-1").await;
    let fiona = user_token(&http, &kc, "fiona", "Fiona-local-only-pass-1").await;
    let bob = bob_token(&http, &kc).await;
    let beth = user_token(&http, &kc, "beth", "Beth-local-only-pass-1").await;
    let bob_mfa = get(&http, format!("{api}/v1/me"), &bob).await.body["mfa"].clone();
    let seeded = call(&http, Method::POST, format!("{api}/v1/demo/synthetic-dataset"), &olga, &[], None).await;
    assert_eq!(seeded.status, StatusCode::OK, "seed: {}", seeded.text);
    let metric =
        call(&http, Method::POST, format!("{api}/api/v1/intelligence/metrics"), &olga, &[], Some(("application/yaml", METRIC.into())))
            .await;
    assert_eq!(metric.status, StatusCode::CREATED, "metric: {}", metric.text);
    let o = format!("{api}/api/v1/outcomes");

    // IO-001 definitions: create, authz, reserved names, hidden == missing (and cross-tenant).
    let unauth = http.get(&o).send().await.unwrap().status();
    let created = post(&http, o.clone(), &olga, "corr-io-create-01", outcome("reduce_overdue_eur")).await;
    let alice_create = post(&http, o.clone(), &alice, "corr-io-create-02", outcome("alice_outcome")).await;
    let reserved = post(&http, o.clone(), &olga, "corr-io-create-03", outcome("ledger")).await;
    let hidden = get(&http, format!("{o}/reduce_overdue_eur"), &alice).await;
    let missing = get(&http, format!("{o}/no_such_outcome"), &alice).await;
    let cross = get(&http, format!("{o}/reduce_overdue_eur"), &beth).await;
    let fiona_get = get(&http, format!("{o}/reduce_overdue_eur"), &fiona).await;
    let alice_list = get(&http, o.clone(), &alice).await;
    let ok = unauth == StatusCode::UNAUTHORIZED
        && created.status == StatusCode::CREATED
        && created.body["outcome"]["version"] == json!(1)
        && alice_create.status == StatusCode::FORBIDDEN
        && reserved.status == StatusCode::UNPROCESSABLE_ENTITY
        && hidden.status == StatusCode::NOT_FOUND
        && hidden.content_type == "application/problem+json"
        && sans_corr(&hidden) == sans_corr(&missing)
        && sans_corr(&cross) == sans_corr(&missing)
        && fiona_get.status == StatusCode::OK
        && fiona_get.body["progress"]["status"] == json!("not_measured")
        && alice_list.body["outcomes"] == json!([]);
    record(
        "IO-001-definitions-authz-hidden-equals-missing",
        "401 without token; olga creates v1 (201); alice (no create grant) 403; reserved name 422; alice / beth on the finance outcome get the same problem+json 404 as a missing name; fiona sees it (not_measured); alice's list is empty",
        ok,
        format!(
            "unauth={unauth} created={} {} alice_create={} reserved={} hidden={:?} missing={:?} cross={:?} fiona={} list={}",
            created.status,
            created.text,
            alice_create.status,
            reserved.status,
            sans_corr(&hidden),
            sans_corr(&missing),
            sans_corr(&cross),
            fiona_get.status,
            alice_list.body
        ),
    );

    // IO-002 measure -> recommend -> act -> measure; golden attribution through the API.
    let m1 = post(&http, format!("{o}/reduce_overdue_eur/measure"), &olga, "corr-io-measure-01", json!({})).await;
    let alice_measure = post(&http, format!("{o}/reduce_overdue_eur/measure"), &alice, "corr-io-measure-02", json!({})).await;
    let insights = get(&http, format!("{api}/api/v1/intelligence/insights"), &olga).await;
    let insight_id = insights.body["items"]
        .as_array()
        .and_then(|a| {
            a.iter().find(|i| {
                i["category"] == "financial_exposure" && i["subject"]["name"].as_str().is_some_and(|n| n.starts_with("Customer November"))
            })
        })
        .and_then(|i| i["id"].as_str())
        .unwrap_or_default()
        .to_string();
    let rec = post(
        &http,
        format!("{o}/reduce_overdue_eur/recommendations"),
        &olga,
        "corr-io-rec-01",
        json!({"insight_id": insight_id, "action_type": "open_exposure_review", "rationale": "Review the overdue exposure (synthetic)"}),
    )
    .await;
    let rec_id = rec.body["recommendation"]["id"].as_str().unwrap_or_default().to_string();
    tokio::time::sleep(StdDuration::from_millis(1100)).await;
    let ev = json!({
        "schema": "axiom.action_taken/v1", "event_id": Uuid::new_v4(), "idempotency_key": "collections-run-1",
        "action_type": "open_exposure_review", "source": "agent", "executed_by": "collections-agent (synthetic)",
        "status": "completed", "occurred_at": Utc::now(), "outcome": "reduce_overdue_eur",
        "recommendation_id": rec_id, "insight_id": insight_id, "markings": ["finance"]
    });
    let act = post(&http, format!("{o}/actions"), &olga, "corr-io-act-01", ev.clone()).await;
    let replay = post(&http, format!("{o}/actions"), &olga, "corr-io-act-02", ev.clone()).await;
    let mut other = ev.clone();
    other["event_id"] = json!(Uuid::new_v4());
    let reuse = post(&http, format!("{o}/actions"), &olga, "corr-io-act-03", other).await;
    tokio::time::sleep(StdDuration::from_millis(1100)).await;
    let mut tx = db.begin(&tctx(T_ALPHA, "seeder")).await.unwrap();
    let paid = sqlx::query(
        "UPDATE axiom.entities SET properties = properties || '{\"paid\": true, \"days_overdue\": 0}'::jsonb
         WHERE properties->>'name' = 'INV-n-1 (synthetic)'",
    )
    .execute(tx.conn())
    .await
    .unwrap()
    .rows_affected();
    tx.commit().await.unwrap();
    let m2 = post(&http, format!("{o}/reduce_overdue_eur/measure"), &olga, "corr-io-measure-03", json!({})).await;
    let rep = get(&http, format!("{o}/reduce_overdue_eur"), &fiona).await;
    let value = |r: &Resp| r.body["measurement"]["series"][0]["observation"]["value"].clone();
    let a = &rep.body["attribution"];
    let ok = m1.status == StatusCode::CREATED
        && value(&m1) == json!("4800000.000000")
        && alice_measure.status == StatusCode::FORBIDDEN
        && rec.status == StatusCode::CREATED
        && act.status == StatusCode::CREATED
        && replay.status == StatusCode::OK
        && replay.body["created"] == json!(false)
        && reuse.status == StatusCode::CONFLICT
        && code(&reuse) == "idempotency_key_reused"
        && paid == 1
        && value(&m2) == json!("0.000000")
        && rep.status == StatusCode::OK
        && a["method"] == json!("before_after")
        && a["measured_improvement"] == json!("4800000.000000")
        && a["measured_label"] == json!("DERIVED")
        && a["attributed_label"] == json!("INFERRED")
        && a["shares"][0]["recommendation_id"] == json!(rec_id)
        && rep.body["progress"]["status"] == json!("verified");
    record(
        "IO-002-measure-recommend-act-attribute",
        "KPI 4800000.000000 then 0.000000; alice cannot measure (403); recommendation 201; action 201, replay 200 (created=false), key reuse 409 idempotency_key_reused; fiona's report: before_after, improvement 4800000.000000 DERIVED, attribution INFERRED, share linked to the recommendation, status verified",
        ok,
        format!(
            "m1={} {} alice={} rec={} {} act={} replay={} reuse={} {} paid={paid} m2={} rep={}",
            m1.status,
            value(&m1),
            alice_measure.status,
            rec.status,
            rec.text,
            act.status,
            replay.status,
            reuse.status,
            code(&reuse),
            value(&m2),
            rep.text
        ),
    );

    // IO-003 contract: created by olga; approval refused without MFA (bob) and without the approve
    // grant (olga, also the author); the MFA approval itself through the store (see module doc).
    let contract = json!({
        "format": "axiom.outcome_contract/v1", "name": "overdue_recovery_fee", "title": "Overdue recovery success fee (synthetic)",
        "outcome": "reduce_overdue_eur", "outcome_version": 1, "currency": "EUR",
        "success_fee": {"rate": "0.02", "kpi_unit_value": "0.01"}, "cap": "5000",
        "basis": "measured_improvement", "billing_period": {"start": day(-1), "end": day(90)}
    });
    let c = post(&http, format!("{o}/contracts"), &olga, "corr-io-contract-01", contract).await;
    let approve_url = format!("{o}/contracts/overdue_recovery_fee/versions/1/approve");
    let bob_approve = post(&http, approve_url.clone(), &bob, "corr-io-approve-bob", json!({})).await;
    let olga_approve = post(&http, approve_url.clone(), &olga, "corr-io-approve-olga", json!({})).await;
    let early_fee =
        post(&http, format!("{o}/ledger/contracted"), &olga, "corr-io-fee-00", json!({"contract": "overdue_recovery_fee", "version": 1}))
            .await;
    let t_alpha = Uuid::parse_str(T_ALPHA).unwrap();
    let approver = Subject {
        tenant_id: t_alpha,
        id: "approver-synthetic".into(),
        kind: SubjectKind::Human,
        roles: ["axiom_admin".to_string()].into_iter().collect(),
        attributes: BTreeMap::new(),
        clearance: Classification::Restricted,
        mfa: true,
        agent_id: None,
        on_behalf_of: None,
    };
    let approver_sec = SecurityContext::new(approver, Arc::new(default_policy(t_alpha)), ["finance".to_string()].into_iter().collect());
    let mut tx = db
        .tdb
        .begin_as(&tctx(T_ALPHA, "approver-synthetic"), &BoundPrincipal::new("approver-synthetic", ActorType::Human, true))
        .await
        .unwrap();
    let approved = contracts::approve(tx.conn(), &approver_sec, "overdue_recovery_fee", 1).await;
    tx.commit().await.unwrap();
    let ok = c.status == StatusCode::CREATED
        && bob_mfa == json!(false)
        && bob_approve.status == StatusCode::FORBIDDEN
        && olga_approve.status == StatusCode::FORBIDDEN
        && early_fee.status == StatusCode::CONFLICT
        && approved.as_ref().is_ok_and(|c| c.approved);
    record(
        "IO-003-contract-approval-refusals",
        "contract 201; approval by the administrator without MFA 403 and by the author (no approve grant) 403; contracted fee on the unapproved contract 409; MFA approver (store + trigger) approves",
        ok,
        format!(
            "contract={} {} bob_mfa={bob_mfa} bob={} olga={} early_fee={} approved={:?}",
            c.status,
            c.text,
            bob_approve.status,
            olga_approve.status,
            early_fee.status,
            approved.as_ref().map(|c| c.approved)
        ),
    );

    // IO-004 ledger: the 960.00 EUR contracted entry, totals per reader, certification refused.
    let fee_body = json!({"contract": "overdue_recovery_fee", "version": 1, "idempotency_key": "fee-run-1"});
    let fee = post(&http, format!("{o}/ledger/contracted"), &olga, "corr-io-fee-01", fee_body.clone()).await;
    let fee_replay = post(&http, format!("{o}/ledger/contracted"), &olga, "corr-io-fee-02", fee_body).await;
    let fee_dup =
        post(&http, format!("{o}/ledger/contracted"), &olga, "corr-io-fee-03", json!({"contract": "overdue_recovery_fee", "version": 1}))
            .await;
    let entry_id = fee.body["entry"]["id"].as_str().unwrap_or_default().to_string();
    let totals_f = get(&http, format!("{o}/ledger/totals"), &fiona).await;
    let totals_a = get(&http, format!("{o}/ledger/totals"), &alice).await;
    let entries_a = get(&http, format!("{o}/ledger"), &alice).await;
    let cert = post(&http, format!("{o}/ledger/{entry_id}/certify"), &olga, "corr-io-cert-01", json!({})).await;
    let e = &fee.body["entry"];
    let ok = fee.status == StatusCode::CREATED
        && e["kind"] == json!("contracted")
        && e["amount"] == json!("960.000000")
        && e["currency"] == json!("EUR")
        && e["label"] == json!("DERIVED")
        && e["certified"] == json!(false)
        && totals_f.body["totals"]["EUR"]["fact_uncertified"] == json!("960.000000")
        && totals_a.body["totals"] == json!({})
        && entries_a.body["entries"] == json!([])
        && cert.status == StatusCode::FORBIDDEN
        && fee_replay.status == StatusCode::OK
        && fee_replay.body["created"] == json!(false)
        && fee_replay.body["entry"]["id"] == json!(entry_id)
        && fee_dup.status == StatusCode::CONFLICT;
    record(
        "IO-004-ledger-contracted-960-eur",
        "contracted entry 960.000000 EUR DERIVED (uncertified); the same idempotency key replays it (200, created=false, same id); a second record of the billing period 409; fiona's totals EUR fact_uncertified 960.000000 (once); alice sees no entry and empty totals; certification by the author without the approve grant 403",
        ok,
        format!(
            "fee={} {} replay={} {} dup={} totals_f={} totals_a={} entries_a={} cert={}",
            fee.status,
            fee.text,
            fee_replay.status,
            fee_replay.text,
            fee_dup.status,
            totals_f.text,
            totals_a.text,
            entries_a.text,
            cert.status
        ),
    );

    // IO-005 Home feed: items per reader, done / remind, hidden item 404.
    let feed_f = get(&http, format!("{api}/api/v1/feed"), &fiona).await;
    let feed_a = get(&http, format!("{api}/api/v1/feed"), &alice).await;
    let ids = |r: &Resp| -> Vec<String> {
        r.body["items"].as_array().map(|a| a.iter().filter_map(|i| i["id"].as_str().map(str::to_string)).collect()).unwrap_or_default()
    };
    let (fi, ai) = (ids(&feed_f), ids(&feed_a));
    let fiona_only = fi.iter().find(|i| !ai.contains(i)).cloned().unwrap_or_default();
    let alice_done = post(&http, format!("{api}/api/v1/feed/{fiona_only}/done"), &alice, "corr-io-feed-01", json!({})).await;
    let fiona_done = post(&http, format!("{api}/api/v1/feed/{fiona_only}/done"), &fiona, "corr-io-feed-02", json!({})).await;
    let past = post(
        &http,
        format!("{api}/api/v1/feed/{fiona_only}/remind"),
        &fiona,
        "corr-io-feed-03",
        json!({"remind_at": Utc::now() - Duration::hours(1)}),
    )
    .await;
    let garbage = post(&http, format!("{api}/api/v1/feed/not-an-item/done"), &fiona, "corr-io-feed-04", json!({})).await;
    let feed_f2 = get(&http, format!("{api}/api/v1/feed"), &fiona).await;
    let status_of =
        feed_f2.body["items"].as_array().and_then(|a| a.iter().find(|i| i["id"] == json!(fiona_only))).map(|i| i["status"].clone());
    let ok = feed_f.status == StatusCode::OK
        && feed_f.body["rules_version"] == json!("axiom.feed_rules/v1")
        && !fiona_only.is_empty()
        && alice_done.status == StatusCode::NOT_FOUND
        && fiona_done.status == StatusCode::OK
        && fiona_done.body["item"]["status"] == json!("done")
        && past.status == StatusCode::UNPROCESSABLE_ENTITY
        && garbage.status == StatusCode::NOT_FOUND
        && status_of == Some(json!("done"));
    record(
        "IO-005-feed-state",
        "fiona's feed (axiom.feed_rules/v1) has an item alice cannot see: alice marking it done 404, fiona 200 (done, persisted); past reminder 422; malformed id 404",
        ok,
        format!(
            "fiona={} alice={} item={fiona_only} alice_done={} fiona_done={} past={} garbage={} status={status_of:?}",
            fi.len(),
            ai.len(),
            alice_done.status,
            fiona_done.status,
            past.status,
            garbage.status
        ),
    );

    // IO-007 Home feed tags and notes (M14): visible-item only, shared tags / private + tenant notes,
    // marking-aware reads, own-tag removal, tenant notes need create rights, audit.
    let j = |m: Method, url: String, who: &str, corr: &str, body: Option<Value>| {
        let http = http.clone();
        let who = who.to_string();
        let corr = corr.to_string();
        async move {
            let b = body.map(|v| ("application/json", v.to_string()));
            call(&http, m, url, &who, &[("x-request-id", corr.as_str())], b).await
        }
    };
    let item = fiona_only.clone();
    let tag_url = format!("{api}/api/v1/feed/{item}/tags/q1-review");
    let t1 = j(Method::PUT, tag_url.clone(), &fiona, "corr-io-tag-01", None).await;
    let t1_again = j(Method::PUT, tag_url.clone(), &fiona, "corr-io-tag-02", None).await;
    let t_alice = j(Method::PUT, tag_url.clone(), &alice, "corr-io-tag-03", None).await;
    let t_beth = j(Method::PUT, tag_url.clone(), &beth, "corr-io-tag-04", None).await;
    let t_bad = j(Method::PUT, format!("{api}/api/v1/feed/{item}/tags/Bad%20Tag"), &fiona, "corr-io-tag-05", None).await;
    let link = feed_f.body["items"]
        .as_array()
        .and_then(|a| a.iter().find(|i| i["id"] == json!(item)))
        .and_then(|i| i["links"].as_array().and_then(|l| l.first().cloned()));
    let mention = link.as_ref().map(|l| json!([{"kind": l["kind"], "id": l["id"]}])).unwrap_or(json!([]));
    let label = link.as_ref().and_then(|l| l["label"].as_str().map(str::to_string)).unwrap_or_default();
    let notes_url = format!("{api}/api/v1/feed/{item}/notes");
    let n_private = j(
        Method::POST,
        notes_url.clone(),
        &fiona,
        "corr-io-note-01",
        Some(json!({"body": "fiona private synthetic note", "visibility": "private"})),
    )
    .await;
    let n_fiona_tenant =
        j(Method::POST, notes_url.clone(), &fiona, "corr-io-note-02", Some(json!({"body": "fiona shared note", "visibility": "tenant"})))
            .await;
    let n_olga = j(
        Method::POST,
        notes_url.clone(),
        &olga,
        "corr-io-note-03",
        Some(json!({"body": format!("olga shared synthetic note @{label}"), "visibility": "tenant", "mentions": mention})),
    )
    .await;
    let n_bad_mention = j(
        Method::POST,
        notes_url.clone(),
        &fiona,
        "corr-io-note-04",
        Some(json!({"body": "x", "mentions": [{"kind": "entity", "id": "not-a-visible-link"}]})),
    )
    .await;
    let n_blank = j(Method::POST, notes_url.clone(), &fiona, "corr-io-note-05", Some(json!({"body": "   "}))).await;
    let n_alice = j(Method::POST, notes_url.clone(), &alice, "corr-io-note-06", Some(json!({"body": "alice"}))).await;
    let ann = format!("{api}/api/v1/feed/annotations");
    let a_f = get(&http, ann.clone(), &fiona).await;
    let a_o = get(&http, ann.clone(), &olga).await;
    let a_a = get(&http, ann.clone(), &alice).await;
    let a_b = get(&http, ann.clone(), &beth).await;
    let tags_on = |r: &Resp| -> Vec<(String, bool)> {
        r.body["tags"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter(|t| t["tag"]["item"]["id"] == json!(item))
                    .map(|t| (t["tag"]["tag"].as_str().unwrap_or("").to_string(), t["by_me"].as_bool().unwrap_or(false)))
                    .collect()
            })
            .unwrap_or_default()
    };
    let bodies = |r: &Resp| -> Vec<String> {
        r.body["notes"]
            .as_array()
            .map(|a| a.iter().filter_map(|n| n["note"]["body"].as_str().map(str::to_string)).collect())
            .unwrap_or_default()
    };
    let olga_del = j(Method::DELETE, tag_url.clone(), &olga, "corr-io-tag-06", None).await;
    let fiona_del = j(Method::DELETE, tag_url.clone(), &fiona, "corr-io-tag-07", None).await;
    let a_f2 = get(&http, ann.clone(), &fiona).await;
    let olga_body = format!("olga shared synthetic note @{label}");
    let ok = !item.is_empty()
        && t1.status == StatusCode::OK
        && t1.body["tag"]["tag"] == json!("q1-review")
        && t1_again.status == StatusCode::OK
        && t_alice.status == StatusCode::NOT_FOUND
        && t_beth.status == StatusCode::NOT_FOUND
        && t_bad.status == StatusCode::UNPROCESSABLE_ENTITY
        && n_private.status == StatusCode::CREATED
        && n_fiona_tenant.status == StatusCode::FORBIDDEN
        && n_olga.status == StatusCode::CREATED
        && n_bad_mention.status == StatusCode::UNPROCESSABLE_ENTITY
        && n_blank.status == StatusCode::UNPROCESSABLE_ENTITY
        && n_alice.status == StatusCode::NOT_FOUND
        && a_f.status == StatusCode::OK
        && tags_on(&a_f) == vec![("q1-review".to_string(), true)]
        && tags_on(&a_o) == vec![("q1-review".to_string(), false)]
        && bodies(&a_f).contains(&"fiona private synthetic note".to_string())
        && bodies(&a_f).contains(&olga_body)
        && bodies(&a_o).contains(&olga_body)
        && !bodies(&a_o).contains(&"fiona private synthetic note".to_string())
        && a_a.status == StatusCode::OK
        && !a_a.text.contains("q1-review")
        && !a_a.text.contains("synthetic note")
        && !a_a.text.contains(&item)
        && a_b.status == StatusCode::OK
        && a_b.body["tags"] == json!([])
        && a_b.body["notes"] == json!([])
        && olga_del.status == StatusCode::NOT_FOUND
        && fiona_del.status == StatusCode::NO_CONTENT
        && tags_on(&a_f2).is_empty();
    record(
        "IO-007-feed-tags-notes",
        "fiona tags her finance item (200, idempotent); alice and beth 404; bad tag 422; private note 201; analyst tenant note 403; olga tenant note with a visible mention 201; invisible mention 422; blank 422; alice note 404; annotations: fiona sees her tag + both notes, olga the tag (not hers) + her note but not fiona's private note, alice and beth nothing about the item; olga cannot remove fiona's tag (404); fiona removes it (204)",
        ok,
        format!(
            "item={item} t1={} again={} alice={} beth={} bad={} priv={} fiona_tenant={} olga={} {} badm={} blank={} alice_note={} a_f={} a_o={} a_a={} a_b={} olga_del={} fiona_del={} after={:?}",
            t1.status,
            t1_again.status,
            t_alice.status,
            t_beth.status,
            t_bad.status,
            n_private.status,
            n_fiona_tenant.status,
            n_olga.status,
            n_olga.text,
            n_bad_mention.status,
            n_blank.status,
            n_alice.status,
            a_f.text,
            a_o.text,
            a_a.text,
            a_b.text,
            olga_del.status,
            fiona_del.status,
            tags_on(&a_f2)
        ),
    );

    // IO-006 tenant header mismatch and the audit trail.
    let mismatch =
        call(&http, Method::GET, o.clone(), &fiona, &[("x-axiom-tenant", T_BETA), ("x-request-id", "corr-io-tenant-01")], None).await;
    let rows = audit_rows(&db, T_ALPHA).await;
    let has = |rtype: &str, action: &str, decision: &str, corr: &str| {
        rows.iter().any(|r| r.1 == rtype && r.2 == action && r.3 == decision && r.4 == corr)
    };
    let ok = mismatch.status == StatusCode::FORBIDDEN
        && code(&mismatch) == "tenant_mismatch"
        && has("outcome", "create", "allow", "corr-io-create-01")
        && has("outcome", "create", "deny", "corr-io-create-02")
        && has("outcome", "measure", "allow", "corr-io-measure-01")
        && has("outcome_action", "ingest", "allow", "corr-io-act-01")
        && has("outcome_action", "ingest_replay", "allow", "corr-io-act-02")
        && has("outcome_contract", "approve", "deny", "corr-io-approve-bob")
        && has("outcome_contract", "approve", "deny", "corr-io-approve-olga")
        && has("value_ledger", "record_contracted", "allow", "corr-io-fee-01")
        && has("value_ledger", "certify", "deny", "corr-io-cert-01")
        && has("feed", "done", "allow", "corr-io-feed-02")
        && has("feed_tag", "add", "allow", "corr-io-tag-01")
        && has("feed_tag", "remove", "allow", "corr-io-tag-07")
        && has("feed_note", "create", "allow", "corr-io-note-01")
        && has("feed_note", "create", "deny", "corr-io-note-02")
        && has("outcomes", "list", "deny", "corr-io-tenant-01");
    record(
        "IO-006-tenant-header-and-audit",
        "tenant header naming another tenant 403 tenant_mismatch; allow audit for create / measure / ingest / replay / contracted entry / feed done; deny audit for alice's create, both approval refusals, the certification refusal and the tenant mismatch",
        ok,
        format!("mismatch={} {} audit_rows={}", mismatch.status, code(&mismatch), rows.len()),
    );
}
