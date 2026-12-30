//! End-to-end security path of the minimal API against REAL PostgreSQL 18 and REAL Keycloak 26.8.4:
//! authentication, tenant context from the token, central authorization with bound permits,
//! tenant-bound transactions (RLS), field redaction, structured errors, correlation ids, rate
//! limits and audit events. Attack cases: unauthenticated, unauthorised, cross-tenant and
//! privilege escalation. Synthetic users and data only.

// Integration-test helpers outside #[test] fns: panicking on setup failure is the intent.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axiom_api::{AppState, RateLimits, serve};
use axiom_audit::verify_chain;
use axiom_authorization::Enforcer;
use axiom_evidence::Evidence;
use axiom_identity::{InMemoryRevocations, RemoteJwks, TokenValidator, ValidatorConfig};
use axiom_tenancy::{ActorType, TenantContext, TenantId};
use axiom_testkit::TestDb;
use hmac::{Hmac, Mac};
use reqwest::{Client, StatusCode, Url};
use serde_json::{Value, json};
use sha2::Sha256;
use uuid::Uuid;

const SUITE: &str = "api-e2e";
const CONTROLS: &[&str] = &[
    "DIRECTIVE-M0.1-API",
    "SOC2-CC6.1",
    "SOC2-CC6.3",
    "SOC2-CC7.2",
    "ISO27001-A.8.3",
    "ISO27001-A.8.5",
    "ISO27001-A.8.15",
    "OWASP-A01",
    "OWASP-A07",
    "CWE-639",
];
const REALM: &str = "axiom-apitest";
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

fn totp(secret: &[u8]) -> String {
    let t = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() / 30;
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(secret).unwrap();
    m.update(&t.to_be_bytes());
    let h = m.finalize().into_bytes();
    let o = (h[h.len() - 1] & 0x0f) as usize;
    let bin = ((u32::from(h[o]) & 0x7f) << 24) | (u32::from(h[o + 1]) << 16) | (u32::from(h[o + 2]) << 8) | u32::from(h[o + 3]);
    format!("{:06}", bin % 1_000_000)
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

async fn user_token(http: &Client, base: &str, user: &str, pw: &str, otp: Option<String>) -> String {
    let mut p =
        vec![("grant_type", "password"), ("client_id", HARNESS.0), ("client_secret", HARNESS.1), ("username", user), ("password", pw)];
    let otp = otp.unwrap_or_default();
    if !otp.is_empty() {
        p.push(("totp", otp.as_str()));
    }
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
    realm["displayName"] = json!("Axiom API e2e test realm (CI ONLY, synthetic users)");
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

fn ctx(t: &str, actor: &str) -> TenantContext {
    TenantContext::new(TenantId::from_uuid(Uuid::parse_str(t).unwrap()), actor, ActorType::Service, "corr-seed")
}

async fn seed(db: &TestDb, tenant: &str, props: Value, class: &str) -> Uuid {
    let mut tx = db.begin(&ctx(tenant, "seed")).await.unwrap();
    let ty: Uuid = sqlx::query_scalar(
        "INSERT INTO axiom.object_types (api_name, display_name) VALUES ('account', 'Account')
         ON CONFLICT (tenant_id, api_name, version) DO UPDATE SET display_name = EXCLUDED.display_name RETURNING id",
    )
    .fetch_one(tx.conn())
    .await
    .unwrap();
    let id: Uuid =
        sqlx::query_scalar("INSERT INTO axiom.entities (object_type_id, classification, properties) VALUES ($1, $2, $3) RETURNING id")
            .bind(ty)
            .bind(class)
            .bind(props)
            .fetch_one(tx.conn())
            .await
            .unwrap();
    tx.commit().await.unwrap();
    id
}

async fn start(db: &TestDb, kc: &str, limits: RateLimits) -> String {
    let jwks = RemoteJwks::new(&format!("{kc}/realms/{REALM}/protocol/openid-connect/certs")).unwrap();
    let validator = TokenValidator::new(
        ValidatorConfig::new(&format!("{kc}/realms/{REALM}"), "axiom-api"),
        Arc::new(jwks),
        Arc::new(InMemoryRevocations::default()),
    );
    let state = AppState::new(validator, Enforcer::new(), db.tdb.clone(), limits);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve(listener, state).await;
    });
    format!("http://{addr}")
}

struct Resp {
    status: StatusCode,
    rid: String,
    body: Value,
}

async fn call(
    http: &Client,
    method: reqwest::Method,
    url: String,
    bearer: Option<&str>,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> Resp {
    let mut r = http.request(method, url);
    if let Some(b) = bearer {
        r = r.bearer_auth(b);
    }
    for (k, v) in headers {
        r = r.header(*k, *v);
    }
    if let Some(b) = body {
        r = r.header("content-type", "application/json").body(b.to_string());
    }
    let resp = r.send().await.unwrap();
    let status = resp.status();
    let rid = resp.headers().get("x-request-id").and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
    let body = resp.json().await.unwrap_or(Value::Null);
    Resp { status, rid, body }
}

fn code(r: &Resp) -> &str {
    r.body["error"]["code"].as_str().unwrap_or("")
}

#[tokio::test]
async fn api_security_path_end_to_end() {
    let Ok(kc) = std::env::var("AXIOM_TEST_KEYCLOAK_URL") else {
        Evidence::new(SUITE, "E2E-000-keycloak").controls(CONTROLS).dependency_missing("AXIOM_TEST_KEYCLOAK_URL not set");
        return;
    };
    if std::env::var("AXIOM_TEST_KEYCLOAK_ADMIN_PASSWORD").is_err() {
        Evidence::new(SUITE, "E2E-000-keycloak-admin").controls(CONTROLS).dependency_missing("AXIOM_TEST_KEYCLOAK_ADMIN_PASSWORD not set");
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
    let a1 = seed(&db, T_ALPHA, json!({"name": "Acme (synthetic)", "arr": 120000, "ssn": "000-00-0000"}), "confidential").await;
    let b1 = seed(&db, T_BETA, json!({"name": "Beta Corp (synthetic)", "arr": 5}), "internal").await;
    let api = start(&db, &kc, RateLimits::default()).await;

    let alice = user_token(&http, &kc, "alice", "Alice-local-only-pass-1", None).await;
    let beth = user_token(&http, &kc, "beth", "Beth-local-only-pass-1", None).await;
    let olga = user_token(&http, &kc, "olga", "Olga-local-only-pass-1", None).await;
    let bob = user_token(&http, &kc, "bob", "Bob-local-only-pass-1", Some(totp(b"axiomcitotpsecret0123456789abcdef"))).await;
    let get = reqwest::Method::GET;
    let post = reqwest::Method::POST;
    let put = reqwest::Method::PUT;

    // E2E-001 unauthenticated: missing token, garbage token, token from another issuer.
    let missing = call(&http, get.clone(), format!("{api}/v1/entities/{a1}"), None, &[], None).await;
    let garbage = call(&http, get.clone(), format!("{api}/v1/entities/{a1}"), Some("not.a.jwt"), &[], None).await;
    let other_iss = token(
        &http,
        &kc,
        "axiom",
        &[("grant_type", "client_credentials"), ("client_id", "axiom-ci"), ("client_secret", "axiom-ci-local-only")],
    )
    .await;
    let foreign = call(&http, get.clone(), format!("{api}/v1/entities/{a1}"), Some(&other_iss), &[], None).await;
    let health = call(&http, get.clone(), format!("{api}/healthz"), None, &[], None).await;
    let ok = [&missing, &garbage, &foreign].iter().all(|r| {
        r.status == StatusCode::UNAUTHORIZED && code(r) == "unauthenticated" && r.body["error"]["correlation_id"] == r.rid.as_str()
    }) && health.status == StatusCode::OK;
    record(
        "E2E-001-unauthenticated",
        "401 + structured error (code unauthenticated, correlation id = x-request-id) for missing, garbage and foreign-issuer tokens; /healthz open",
        ok,
        format!(
            "missing={} garbage={} foreign={} health={} body={}",
            missing.status, garbage.status, foreign.status, health.status, missing.body
        ),
    );

    // E2E-002 authorised read in the caller's tenant, with field-level redaction and audit.
    let me = call(&http, get.clone(), format!("{api}/v1/me"), Some(&alice), &[], None).await;
    let alice_sub = me.body["subject"].as_str().unwrap_or_default().to_string();
    let read =
        call(&http, get.clone(), format!("{api}/v1/entities/{a1}"), Some(&alice), &[("x-request-id", "corr-e2e-read-0001")], None).await;
    let props = &read.body["properties"];
    let ok = read.status == StatusCode::OK
        && read.rid == "corr-e2e-read-0001"
        && props["name"] == "Acme (synthetic)"
        && props.get("ssn").is_none()
        && read.body["redacted_fields"] == json!(["ssn"])
        && me.body["tenant_id"] == T_ALPHA;
    record(
        "E2E-002-authorised-read-redacted",
        "200 for alice (analyst, tenant alpha); ssn redacted by the analyst field rule; correlation id echoed",
        ok,
        format!("status={} rid={} body={}", read.status, read.rid, read.body),
    );

    // E2E-003 unauthorised: analyst may not create; the denial is audited although nothing commits.
    let denied = call(
        &http,
        post.clone(),
        format!("{api}/v1/entities"),
        Some(&alice),
        &[],
        Some(json!({"object_type": "account", "properties": {"name": "x"}})),
    )
    .await;
    let ok = denied.status == StatusCode::FORBIDDEN && code(&denied) == "forbidden";
    record("E2E-003-unauthorised-write", "403 forbidden for analyst create", ok, format!("{} {}", denied.status, denied.body));

    // E2E-004 cross-tenant: beta's user cannot see alpha's entity (404, no existence oracle), cannot
    // claim alpha in a header (403), and alpha cannot see beta's entity.
    let beth_a1 = call(&http, get.clone(), format!("{api}/v1/entities/{a1}"), Some(&beth), &[], None).await;
    let beth_hdr = call(&http, get.clone(), format!("{api}/v1/entities/{a1}"), Some(&beth), &[("x-axiom-tenant", T_ALPHA)], None).await;
    let alice_b1 = call(&http, get.clone(), format!("{api}/v1/entities/{b1}"), Some(&alice), &[], None).await;
    let random = call(&http, get.clone(), format!("{api}/v1/entities/{}", Uuid::now_v7()), Some(&beth), &[], None).await;
    let beth_b1 = call(&http, get.clone(), format!("{api}/v1/entities/{b1}"), Some(&beth), &[], None).await;
    let ok = beth_a1.status == StatusCode::NOT_FOUND
        && random.status == StatusCode::NOT_FOUND
        && beth_a1.body["error"]["message"] == random.body["error"]["message"]
        && beth_hdr.status == StatusCode::FORBIDDEN
        && code(&beth_hdr) == "tenant_mismatch"
        && alice_b1.status == StatusCode::NOT_FOUND
        && beth_b1.status == StatusCode::OK;
    record(
        "E2E-004-cross-tenant",
        "other tenant's entity == missing entity (404, identical body); tenant header mismatch 403; own tenant 200",
        ok,
        format!(
            "beth->a1={} hdr={} alice->b1={} random={} beth->b1={}",
            beth_a1.status, beth_hdr.status, alice_b1.status, random.status, beth_b1.status
        ),
    );

    // E2E-005 privilege escalation: analyst -> policy admin; forged role header; tampered token;
    // admin without MFA -> policy admin.
    let esc = call(&http, put.clone(), format!("{api}/v1/policy"), Some(&alice), &[], None).await;
    let esc_hdr = call(
        &http,
        put.clone(),
        format!("{api}/v1/policy"),
        Some(&alice),
        &[("x-axiom-roles", "axiom_admin"), ("x-roles", "axiom-admin")],
        None,
    )
    .await;
    let parts: Vec<&str> = alice.split('.').collect();
    let mut sig = parts[2].to_string();
    let last = sig.pop().unwrap();
    sig.push(if last == 'A' { 'B' } else { 'A' });
    let tampered = format!("{}.{}.{}", parts[0], parts[1], sig);
    let esc_tok = call(&http, put.clone(), format!("{api}/v1/policy"), Some(&tampered), &[], None).await;
    let bob_me = call(&http, get.clone(), format!("{api}/v1/me"), Some(&bob), &[], None).await;
    let esc_admin_nomfa = call(&http, put.clone(), format!("{api}/v1/policy"), Some(&bob), &[], None).await;
    let ok = esc.status == StatusCode::FORBIDDEN
        && esc_hdr.status == StatusCode::FORBIDDEN
        && esc_tok.status == StatusCode::UNAUTHORIZED
        && bob_me.body["roles"].as_array().is_some_and(|r| r.iter().any(|x| x == "axiom-admin"))
        && esc_admin_nomfa.status == StatusCode::FORBIDDEN;
    record(
        "E2E-005-privilege-escalation",
        "analyst 403, forged role headers ignored (403), tampered token 401, admin without MFA 403 on policy installation",
        ok,
        format!(
            "analyst={} hdr={} tampered={} admin_nomfa={} bob_mfa={}",
            esc.status, esc_hdr.status, esc_tok.status, esc_admin_nomfa.status, bob_me.body["mfa"]
        ),
    );

    // E2E-006 positive write by an ontology admin, read back.
    let created = call(
        &http,
        post.clone(),
        format!("{api}/v1/entities"),
        Some(&olga),
        &[],
        Some(json!({"object_type": "account", "properties": {"name": "Gamma (synthetic)"}})),
    )
    .await;
    let new_id = created.body["id"].as_str().unwrap_or_default().to_string();
    let back = call(&http, get.clone(), format!("{api}/v1/entities/{new_id}"), Some(&olga), &[], None).await;
    let bad_body = call(&http, post.clone(), format!("{api}/v1/entities"), Some(&olga), &[], Some(json!({"properties": 3}))).await;
    let ok = created.status == StatusCode::CREATED
        && back.status == StatusCode::OK
        && back.body["properties"]["name"] == "Gamma (synthetic)"
        && bad_body.status == StatusCode::BAD_REQUEST
        && code(&bad_body) == "invalid_body";
    record(
        "E2E-006-authorised-write",
        "201 create by ontology admin, 200 read back, 400 structured error for an invalid body",
        ok,
        format!("create={} back={} bad={}", created.status, back.status, bad_body.status),
    );

    // E2E-007 audit: allowed and denied operations are in tenant alpha's chain; the chain verifies.
    let mut tx = db.begin(&ctx(T_ALPHA, "auditor")).await.unwrap();
    let rows: Vec<(String, String, String, String, String)> =
        sqlx::query_as("SELECT actor_id, action, decision, outcome, correlation_id FROM axiom.audit_events ORDER BY seq")
            .fetch_all(tx.conn())
            .await
            .unwrap();
    let chain = verify_chain(&mut tx).await.unwrap();
    tx.rollback().await.unwrap();
    let has = |actor: &str, action: &str, decision: &str| rows.iter().any(|r| r.0 == actor && r.1 == action && r.2 == decision);
    let read_corr = rows.iter().any(|r| r.4 == "corr-e2e-read-0001" && r.1 == "read");
    let ok = has(&alice_sub, "read", "allow")
        && has(&alice_sub, "create", "deny")
        && has(&alice_sub, "administer", "deny")
        && read_corr
        && chain.ok;
    record(
        "E2E-007-audit-events",
        "alpha chain holds alice read/allow (with the request's correlation id), create/deny, administer/deny; chain verifies",
        ok,
        format!("rows={} chain={chain:?} read_corr={read_corr}", rows.len()),
    );

    // E2E-008 rate limits (separate instance with a tiny bucket): the 6th request is refused.
    let small = start(&db, &kc, RateLimits { capacity: 5.0, refill_per_sec: 0.01 }).await;
    let mut statuses = Vec::new();
    for _ in 0..7 {
        statuses.push(call(&http, get.clone(), format!("{small}/v1/me"), Some(&alice), &[], None).await);
    }
    let codes: Vec<u16> = statuses.iter().map(|r| r.status.as_u16()).collect();
    let ok = codes[..5].iter().all(|c| *c == 200) && codes[5..].iter().all(|c| *c == 429) && code(&statuses[6]) == "rate_limited";
    record("E2E-008-rate-limit", "5 x 200 then 429 rate_limited", ok, format!("{codes:?}"));

    // E2E-009 ontology + use case through the API: seeding needs an ontology admin; the five
    // questions are answered per user (finance marking reveals invoices); search/counts never leak.
    let fiona = user_token(&http, &kc, "fiona", "Fiona-local-only-pass-1", None).await;
    let seed_denied = call(&http, post.clone(), format!("{api}/v1/demo/synthetic-dataset"), Some(&alice), &[], None).await;
    let seeded = call(&http, post.clone(), format!("{api}/v1/demo/synthetic-dataset"), Some(&olga), &[], None).await;
    let onto = call(&http, get.clone(), format!("{api}/v1/ontology"), Some(&alice), &[], None).await;
    let exp_a = call(&http, get.clone(), format!("{api}/v1/usecases/customer-exposure"), Some(&alice), &[], None).await;
    let exp_f = call(&http, get.clone(), format!("{api}/v1/usecases/customer-exposure"), Some(&fiona), &[], None).await;
    let exp_b = call(&http, get.clone(), format!("{api}/v1/usecases/customer-exposure"), Some(&beth), &[], None).await;
    let inv_a = call(&http, get.clone(), format!("{api}/v1/objects?q=INV-"), Some(&alice), &[], None).await;
    let inv_f = call(&http, get.clone(), format!("{api}/v1/objects?q=INV-"), Some(&fiona), &[], None).await;
    let cnt_a = call(&http, get.clone(), format!("{api}/v1/objects/counts"), Some(&alice), &[], None).await;
    let names = |r: &Resp| {
        r.body["exposed_customers"]
            .as_array()
            .map(|a| a.iter().filter_map(|c| c["customer"].as_str().map(str::to_string)).collect::<Vec<_>>())
            .unwrap_or_default()
    };
    let nw_f = exp_f.body["exposed_customers"]
        .as_array()
        .and_then(|a| a.iter().find(|c| c["customer"].as_str().is_some_and(|n| n.starts_with("Northwind"))))
        .cloned()
        .unwrap_or(Value::Null);
    let ok = seed_denied.status == StatusCode::FORBIDDEN
        && seeded.status == StatusCode::OK
        && seeded.body["synthetic"] == true
        && onto.status == StatusCode::OK
        && onto.body["definition"]["object_types"].as_array().is_some_and(|a| a.len() == 10)
        && names(&exp_a) == vec!["Fabrikam Retail (synthetic)", "Northwind Logistics (synthetic)"]
        && exp_a.body["not_visible_types"] == json!(["invoice"])
        && names(&exp_f) == vec!["Fabrikam Retail (synthetic)", "Northwind Logistics (synthetic)", "Tailspin Air (synthetic)"]
        && nw_f["overdue_by_currency"]["EUR"] == 4_800_000
        && exp_b.body["exposed_customers"] == json!([])
        && inv_a.body["total_visible"] == 0
        && inv_f.body["total_visible"] == 5
        && cnt_a.body["counts_visible"].get("invoice").is_none()
        && exp_f.body["synthetic_data"] == true;
    record(
        "E2E-009-ontology-usecase-per-user",
        "seed 403 for analyst, 200 for ontology admin; alice (no finance marking) sees Fabrikam+Northwind without invoices; fiona (finance) also Tailspin and Northwind EUR 4,800,000 overdue; beta tenant sees nothing; search/counts hide invoices from alice",
        ok,
        format!(
            "seed_denied={} seeded={} onto={} exp_a={:?} exp_f={:?} exp_b={} inv_a={} inv_f={} cnt_a={}",
            seed_denied.status,
            seeded.status,
            onto.status,
            names(&exp_a),
            names(&exp_f),
            exp_b.body["exposed_customers"],
            inv_a.body["total_visible"],
            inv_f.body["total_visible"],
            cnt_a.body
        ),
    );
}
