//! HTTP-level tests of the M4 intelligence routes against REAL PostgreSQL 18 and REAL Keycloak
//! (same harness as `ontology_api_e2e.rs`, separate realm): two users of different clearance
//! (`alice`: analyst; `fiona`: analyst + `finance` marking) on the synthetic dataset, golden
//! numbers through the API, no hidden id in any response, hidden == missing, central
//! authorization with deny audit on every refused route, allow audit on every computation,
//! tenant-header mismatch, metric definitions (create / reject SQL and joins / evaluate /
//! certification refused without the approve grant). Synthetic users and data only.

// Integration-test helpers outside #[test] fns: panicking on setup failure is the intent.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use axiom_api::{AppState, RateLimits, serve};
use axiom_authorization::Enforcer;
use axiom_config::Profile;
use axiom_evidence::Evidence;
use axiom_identity::{InMemoryRevocations, RemoteJwks, TokenValidator, ValidatorConfig};
use axiom_tenancy::{ActorType, TenantContext, TenantId};
use axiom_testkit::TestDb;
use reqwest::{Client, Method, StatusCode, Url};
use serde_json::{Value, json};
use uuid::Uuid;

const SUITE: &str = "intelligence-api-e2e";
const CONTROLS: &[&str] = &[
    "DIRECTIVE-M4-INTELLIGENCE-API",
    "SOC2-CC6.1",
    "SOC2-CC6.3",
    "SOC2-CC7.2",
    "ISO27001-A.8.3",
    "ISO27001-A.8.15",
    "OWASP-A01",
    "CWE-639",
    "CWE-203",
];
const REALM: &str = "axiom-intelapitest";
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
    realm["displayName"] = json!("Axiom intelligence API e2e test realm (CI ONLY, synthetic users)");
    if let Some(o) = realm.as_object_mut() {
        o.remove("identityProviders");
        o.remove("identityProviderMappers");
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
    body: Value,
    text: String,
}

async fn call(http: &Client, method: Method, url: String, bearer: &str, headers: &[(&str, &str)], body: Option<String>) -> Resp {
    let mut r = http.request(method, url).bearer_auth(bearer);
    for (k, v) in headers {
        r = r.header(*k, *v);
    }
    if let Some(b) = body {
        r = r.header("content-type", "application/yaml").body(b);
    }
    let resp = r.send().await.unwrap();
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    let body = serde_json::from_str(&text).unwrap_or(Value::Null);
    Resp { status, body, text }
}

async fn get(http: &Client, url: String, bearer: &str) -> Resp {
    call(http, Method::GET, url, bearer, &[], None).await
}

fn code(r: &Resp) -> &str {
    // RFC 9457 problem+json: `code` is a top-level extension member.
    r.body["code"].as_str().unwrap_or("")
}

/// The response without its correlation id (the only part allowed to differ).
fn sans_corr(r: &Resp) -> (u16, Value) {
    let mut b = r.body.clone();
    if let Some(e) = b.as_object_mut() {
        e.remove("correlation_id");
    }
    (r.status.as_u16(), b)
}

fn ctx(t: &str) -> TenantContext {
    TenantContext::new(TenantId::from_uuid(Uuid::parse_str(t).unwrap()), "auditor", ActorType::Service, "corr-audit-read")
}

/// (actor, resource_type, action, decision, policy, correlation id).
type Row = (String, String, String, String, Option<String>, String);

async fn audit_rows(db: &TestDb, t: &str) -> Vec<Row> {
    let mut tx = db.begin(&ctx(t)).await.unwrap();
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT actor_id, resource_type, action, decision, decision_policy, correlation_id FROM axiom.audit_events ORDER BY seq",
    )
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

fn exposure_of<'a>(answers: &'a Value, prefix: &str) -> Option<&'a Value> {
    answers["q1_customers_with_financial_exposure"]
        .as_array()?
        .iter()
        .find(|c| c["customer"].as_str().is_some_and(|n| n.starts_with(prefix)))
}

#[tokio::test]
async fn intelligence_routes_http_security() {
    let Ok(kc) = std::env::var("AXIOM_TEST_KEYCLOAK_URL") else {
        Evidence::new(SUITE, "IA-000-keycloak").controls(CONTROLS).dependency_missing("AXIOM_TEST_KEYCLOAK_URL not set");
        return;
    };
    if std::env::var("AXIOM_TEST_KEYCLOAK_ADMIN_PASSWORD").is_err() {
        Evidence::new(SUITE, "IA-000-keycloak-admin").controls(CONTROLS).dependency_missing("AXIOM_TEST_KEYCLOAK_ADMIN_PASSWORD not set");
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
    let olga = user_token(&http, &kc, "olga", "Olga-local-only-pass-1").await; // ontology admin, alpha
    let alice = user_token(&http, &kc, "alice", "Alice-local-only-pass-1").await; // analyst, alpha
    let fiona = user_token(&http, &kc, "fiona", "Fiona-local-only-pass-1").await; // analyst + finance marking, alpha
    let beth = user_token(&http, &kc, "beth", "Beth-local-only-pass-1").await; // analyst, beta
    let sub = |r: Resp| r.body["subject"].as_str().unwrap_or_default().to_string();
    let alice_sub = sub(get(&http, format!("{api}/v1/me"), &alice).await);
    let olga_sub = sub(get(&http, format!("{api}/v1/me"), &olga).await);

    // Unauthenticated requests never reach the routes.
    let unauth = http.get(format!("{api}/api/v1/intelligence/questions")).send().await.unwrap().status();
    let seeded = call(&http, Method::POST, format!("{api}/v1/demo/synthetic-dataset"), &olga, &[], None).await;
    assert_eq!(seeded.status, StatusCode::OK, "seed: {}", seeded.text);

    // IA-001 the five questions for two clearances, golden numbers, no hidden id, allow audit.
    let qf =
        call(&http, Method::GET, format!("{api}/api/v1/intelligence/questions"), &fiona, &[("x-request-id", "corr-ia-q-fiona-01")], None)
            .await;
    let qa =
        call(&http, Method::GET, format!("{api}/api/v1/intelligence/questions"), &alice, &[("x-request-id", "corr-ia-q-alice-01")], None)
            .await;
    let invoices = get(&http, format!("{api}/v1/objects?type=invoice"), &fiona).await;
    let invoice_ids: Vec<String> = invoices.body["items"]
        .as_array()
        .map(|a| a.iter().filter_map(|i| i["id"].as_str().map(str::to_string)).collect())
        .unwrap_or_default();
    let leaked: Vec<&String> = invoice_ids.iter().filter(|i| qa.text.contains(i.as_str())).collect();
    let rows = audit_rows(&db, T_ALPHA).await;
    let audited = |corr: &str| rows.iter().any(|r| r.1 == "intelligence" && r.2 == "answer_questions" && r.3 == "allow" && r.5 == corr);
    let nf = exposure_of(&qf.body, "Customer November");
    let ok = unauth == StatusCode::UNAUTHORIZED
        && qf.status == StatusCode::OK
        && qa.status == StatusCode::OK
        && qf.body["q1_customers_with_financial_exposure"].as_array().map(Vec::len) == Some(3)
        && qa.body["q1_customers_with_financial_exposure"].as_array().map(Vec::len) == Some(2)
        && nf.map(|c| c["overdue_minor"].clone()) == Some(json!({"EUR": 4_800_000}))
        && nf.map(|c| c["contract_value_at_risk_minor"].clone()) == Some(json!({"EUR": 48_000_000}))
        && nf.map(|c| c["overdue_label"].clone()) == Some(json!("DERIVED"))
        && nf.map(|c| c["contract_value_at_risk_label"].clone()) == Some(json!("INFERRED"))
        && exposure_of(&qa.body, "Customer November").map(|c| c["overdue_minor"].clone()) == Some(json!({}))
        && qa.body["q5_visibility"]["not_visible_types"] == json!(["invoice"])
        && invoice_ids.len() == 5
        && leaked.is_empty()
        && audited("corr-ia-q-fiona-01")
        && audited("corr-ia-q-alice-01");
    record(
        "IA-001-five-questions-two-clearances",
        "401 without a token; fiona: 3 exposed customers, November overdue {EUR: 4800000} DERIVED and at-risk {EUR: 48000000} INFERRED; alice: 2 exposed, November overdue {}, q5 names invoice as not visible, none of the 5 invoice ids in her response; both computations audited (allow, own correlation id)",
        ok,
        format!("unauth={unauth} fiona={} alice={} nf={nf:?} leaked={leaked:?} q5={}", qf.status, qa.status, qa.body["q5_visibility"]),
    );

    // IA-002 hidden == missing on /v1/intelligence/customers/{id}: a visible customer is 200; an
    // invoice id (hidden from alice, and not a customer), another tenant's customer and a random
    // id give the identical 404.
    let customer = exposure_of(&qa.body, "Customer November").and_then(|c| c["customer_id"].as_str()).unwrap_or_default().to_string();
    let random = Uuid::now_v7().to_string();
    let visible = get(&http, format!("{api}/api/v1/intelligence/customers/{customer}"), &alice).await;
    let hidden =
        get(&http, format!("{api}/api/v1/intelligence/customers/{}", invoice_ids.first().cloned().unwrap_or_default()), &alice).await;
    let missing = get(&http, format!("{api}/api/v1/intelligence/customers/{random}"), &alice).await;
    let cross = get(&http, format!("{api}/api/v1/intelligence/customers/{customer}"), &beth).await;
    let cross_missing = get(&http, format!("{api}/api/v1/intelligence/customers/{random}"), &beth).await;
    let ok = visible.status == StatusCode::OK
        && visible.body["exposure"]["customer_id"] == json!(customer)
        && hidden.status == StatusCode::NOT_FOUND
        && sans_corr(&hidden) == sans_corr(&missing)
        && sans_corr(&cross) == sans_corr(&cross_missing)
        && cross.status == StatusCode::NOT_FOUND;
    record(
        "IA-002-hidden-equals-missing",
        "visible customer 200; hidden invoice id, random id and another tenant's customer give identical 404 bodies (except correlation id)",
        ok,
        format!(
            "visible={} hidden={:?} missing={:?} cross={:?}",
            visible.status,
            sans_corr(&hidden),
            sans_corr(&missing),
            sans_corr(&cross)
        ),
    );

    // IA-003 insights and analysis: the finance reader's feed has more items than alice's, and
    // none of alice's items carry the finance marking or an invoice id.
    let fi = get(&http, format!("{api}/api/v1/intelligence/insights"), &fiona).await;
    let ai = get(&http, format!("{api}/api/v1/intelligence/insights"), &alice).await;
    let an = get(&http, format!("{api}/api/v1/intelligence/analysis"), &fiona).await;
    let fl = get(&http, format!("{api}/api/v1/intelligence/formulas"), &alice).await;
    let n = |r: &Resp| r.body["items"].as_array().map_or(0, Vec::len);
    let alice_marked = ai.body["items"]
        .as_array()
        .is_some_and(|a| a.iter().any(|i| i["markings"].as_array().is_some_and(|m| m.contains(&json!("finance")))));
    let margin = an.body["analysis"]["margin"][0]["margin_at_risk_minor"].clone();
    let ok = fi.status == StatusCode::OK
        && ai.status == StatusCode::OK
        && n(&fi) == 10
        && n(&ai) < n(&fi)
        && !alice_marked
        && invoice_ids.iter().all(|i| !ai.text.contains(i.as_str()))
        && fi.body["schema"] == json!("axiom.insight/v1")
        && margin == json!(7_200_000)
        && fl.body["formulas"].as_array().map_or(0, Vec::len) == 6;
    record(
        "IA-003-insights-and-analysis",
        "fiona: 10 axiom.insight/v1 items; alice: fewer, none marked finance, no invoice id; analysis margin at risk 7,200,000; 6 registered formulas",
        ok,
        format!("fiona={} alice={} alice_marked={alice_marked} margin={margin} formulas={}", n(&fi), n(&ai), fl.status),
    );

    // IA-004 metric definitions: the ontology admin creates (201, audited); SQL and joins are
    // rejected (422); an analyst may read and evaluate but not create (403 + deny audit);
    // evaluation is secure (golden for fiona, empty for alice); unknown metric 404.
    let created = call(
        &http,
        Method::POST,
        format!("{api}/api/v1/intelligence/metrics"),
        &olga,
        &[("x-request-id", "corr-ia-metric-ok-1")],
        Some(METRIC.into()),
    )
    .await;
    let joins =
        call(&http, Method::POST, format!("{api}/api/v1/intelligence/metrics"), &olga, &[], Some(format!("{METRIC}joins:\n  - x\n"))).await;
    let sql = call(
        &http,
        Method::POST,
        format!("{api}/api/v1/intelligence/metrics"),
        &olga,
        &[],
        Some(METRIC.replace("paid = false AND days_overdue > 0", "amount > 0 UNION SELECT 1")),
    )
    .await;
    let denied = call(
        &http,
        Method::POST,
        format!("{api}/api/v1/intelligence/metrics"),
        &alice,
        &[("x-request-id", "corr-ia-metric-deny")],
        Some(METRIC.into()),
    )
    .await;
    let ef = get(&http, format!("{api}/api/v1/intelligence/metrics/overdue_by_segment/evaluate"), &fiona).await;
    let ea = get(&http, format!("{api}/api/v1/intelligence/metrics/overdue_by_segment/evaluate"), &alice).await;
    let read = get(&http, format!("{api}/api/v1/intelligence/metrics/overdue_by_segment"), &alice).await;
    let unknown = get(&http, format!("{api}/api/v1/intelligence/metrics/no_such_metric/evaluate"), &alice).await;
    let rows = audit_rows(&db, T_ALPHA).await;
    let ok = created.status == StatusCode::CREATED
        && created.body["metric"]["version"] == json!(1)
        && created.body["metric"]["certified"] == json!(false)
        && rows
            .iter()
            .any(|r| r.0 == olga_sub && r.1 == "metric_definition" && r.2 == "create" && r.3 == "allow" && r.5 == "corr-ia-metric-ok-1")
        && joins.status == StatusCode::UNPROCESSABLE_ENTITY
        && code(&joins) == "validation_failed"
        && sql.status == StatusCode::UNPROCESSABLE_ENTITY
        && denied.status == StatusCode::FORBIDDEN
        && rows
            .iter()
            .any(|r| r.0 == alice_sub && r.1 == "metric_definition" && r.2 == "create" && r.3 == "deny" && r.5 == "corr-ia-metric-deny")
        && ef.status == StatusCode::OK
        && ef.body["rows"]
            == json!([
                {"dimensions": {"currency": "EUR", "segment": "enterprise"}, "measures": {"invoices": 1, "overdue_amount": 4_800_000}},
                {"dimensions": {"currency": "GBP", "segment": "mid_market"}, "measures": {"invoices": 1, "overdue_amount": 1_250_000}}
            ])
        && ea.status == StatusCode::OK
        && ea.body["rows"] == json!([])
        && read.status == StatusCode::OK
        && unknown.status == StatusCode::NOT_FOUND;
    record(
        "IA-004-metric-definitions",
        "olga creates v1 (201, allow audit); joins and SQL -> 422; alice create -> 403 + deny audit; fiona evaluate = golden rows; alice evaluate = no rows; alice may read; unknown -> 404",
        ok,
        format!(
            "created={} {} joins={} sql={} denied={} ef={} {} ea={} read={} unknown={}",
            created.status,
            created.body["metric"]["version"],
            joins.status,
            sql.status,
            denied.status,
            ef.status,
            ef.body["rows"],
            ea.body["rows"],
            read.status,
            unknown.status
        ),
    );

    // IA-005 certification needs the approve grant (not held by the ontology admin or analyst):
    // 403 + deny audit; the separation-of-duties rule itself is covered on PostgreSQL (IM-003).
    let cert = call(
        &http,
        Method::POST,
        format!("{api}/api/v1/intelligence/metrics/overdue_by_segment/versions/1/certify"),
        &olga,
        &[("x-request-id", "corr-ia-certify-deny")],
        None,
    )
    .await;
    let rows = audit_rows(&db, T_ALPHA).await;
    let ok = cert.status == StatusCode::FORBIDDEN
        && rows
            .iter()
            .any(|r| r.0 == olga_sub && r.1 == "metric_definition" && r.2 == "certify" && r.3 == "deny" && r.5 == "corr-ia-certify-deny");
    record(
        "IA-005-certify-requires-approve",
        "ontology admin certify -> 403 + deny audit (resource metric_definition, action certify)",
        ok,
        format!("certify={} {}", cert.status, cert.text),
    );

    // IA-006 tenant header naming another tenant: 403 tenant_mismatch + deny audit, on every
    // intelligence route family.
    let customer_path = format!("/v1/intelligence/customers/{customer}");
    let mut statuses = Vec::new();
    for (i, path) in
        ["/v1/intelligence/questions", "/v1/intelligence/insights", customer_path.as_str(), "/v1/intelligence/metrics"].iter().enumerate()
    {
        let corr = format!("corr-ia-tenant-mm-{i}");
        let r =
            call(&http, Method::GET, format!("{api}{path}"), &alice, &[("x-axiom-tenant", T_BETA), ("x-request-id", corr.as_str())], None)
                .await;
        statuses.push((r.status, code(&r).to_string(), corr));
    }
    let rows = audit_rows(&db, T_ALPHA).await;
    let ok = statuses.iter().all(|(s, c, corr)| {
        *s == StatusCode::FORBIDDEN
            && c == "tenant_mismatch"
            && rows.iter().any(|r| r.0 == alice_sub && r.3 == "deny" && r.4.as_deref() == Some("tenant_mismatch") && &r.5 == corr)
    });
    record(
        "IA-006-tenant-header-mismatch",
        "x-axiom-tenant naming another tenant -> 403 tenant_mismatch + deny audit on questions, insights, customers/{id}, metrics",
        ok,
        format!("{statuses:?}"),
    );
}
