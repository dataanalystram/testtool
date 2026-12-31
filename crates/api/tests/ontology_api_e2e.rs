//! HTTP-level security tests of the M1 ontology routes against REAL PostgreSQL 18 and REAL
//! Keycloak (same harness as `api_e2e.rs`, separate realm): type-level authorisation (403 +
//! denial audit), hidden object == missing object (identical 404) on every object route,
//! tenant-header mismatch (403 + audit), the demo seed's profile gate, permission, 409 and audit,
//! strict draft import, draft audit and concurrent draft saves. Synthetic users and data only.

// Integration-test helpers outside #[test] fns: panicking on setup failure is the intent.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use axiom_api::{AppState, RateLimits, serve};
use axiom_authorization::Enforcer;
use axiom_config::Profile;
use axiom_evidence::Evidence;
use axiom_identity::{InMemoryRevocations, RemoteJwks, TokenValidator, ValidatorConfig};
use axiom_ontology::{DataType, PropertyDef};
use axiom_tenancy::{ActorType, TenantContext, TenantId};
use axiom_testkit::TestDb;
use reqwest::{Client, Method, StatusCode, Url};
use serde_json::{Value, json};
use uuid::Uuid;

const SUITE: &str = "ontology-api-e2e";
const CONTROLS: &[&str] =
    &["DIRECTIVE-M1-ONTOLOGY-API", "SOC2-CC6.1", "SOC2-CC6.3", "SOC2-CC7.2", "ISO27001-A.8.3", "ISO27001-A.8.15", "OWASP-A01", "CWE-639"];
const REALM: &str = "axiom-ontoapitest";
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
    realm["displayName"] = json!("Axiom ontology API e2e test realm (CI ONLY, synthetic users)");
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

async fn start(db: &TestDb, kc: &str, profile: Option<Profile>) -> String {
    let jwks = RemoteJwks::new(&format!("{kc}/realms/{REALM}/protocol/openid-connect/certs")).unwrap();
    let validator = TokenValidator::new(
        ValidatorConfig::new(&format!("{kc}/realms/{REALM}"), "axiom-api"),
        Arc::new(jwks),
        Arc::new(InMemoryRevocations::default()),
    );
    let mut state = AppState::new(validator, Enforcer::new(), db.tdb.clone(), RateLimits { capacity: 10_000.0, refill_per_sec: 1_000.0 });
    if let Some(p) = profile {
        state = state.with_profile(p);
    }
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
}

async fn call(http: &Client, method: Method, url: String, bearer: &str, headers: &[(&str, &str)], body: Option<String>) -> Resp {
    let mut r = http.request(method, url).bearer_auth(bearer);
    for (k, v) in headers {
        r = r.header(*k, *v);
    }
    if let Some(b) = body {
        r = r.header("content-type", "application/json").body(b);
    }
    let resp = r.send().await.unwrap();
    let status = resp.status();
    let body = resp.json().await.unwrap_or(Value::Null);
    Resp { status, body }
}

fn code(r: &Resp) -> &str {
    // RFC 9457 problem+json (M0.2): `code` is a top-level extension member.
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

/// (actor, resource_type, action, decision, policy, correlation id) of every audit event in `t`.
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

fn first_id(r: &Resp) -> String {
    r.body["items"][0]["id"].as_str().unwrap_or_default().to_string()
}

#[tokio::test]
async fn ontology_routes_http_security() {
    let Ok(kc) = std::env::var("AXIOM_TEST_KEYCLOAK_URL") else {
        Evidence::new(SUITE, "OA-000-keycloak").controls(CONTROLS).dependency_missing("AXIOM_TEST_KEYCLOAK_URL not set");
        return;
    };
    if std::env::var("AXIOM_TEST_KEYCLOAK_ADMIN_PASSWORD").is_err() {
        Evidence::new(SUITE, "OA-000-keycloak-admin").controls(CONTROLS).dependency_missing("AXIOM_TEST_KEYCLOAK_ADMIN_PASSWORD not set");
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
    let local = start(&db, &kc, Some(Profile::LocalCore)).await;
    let prod = start(&db, &kc, Some(Profile::ProductionGcp)).await;
    let byoc = start(&db, &kc, Some(Profile::ByocAws)).await;
    let staging = start(&db, &kc, Some(Profile::StagingGcp)).await;
    let unset = start(&db, &kc, None).await;

    let olga = user_token(&http, &kc, "olga", "Olga-local-only-pass-1").await; // ontology admin, alpha
    let alice = user_token(&http, &kc, "alice", "Alice-local-only-pass-1").await; // analyst, alpha
    let fiona = user_token(&http, &kc, "fiona", "Fiona-local-only-pass-1").await; // analyst + finance marking, alpha
    let beth = user_token(&http, &kc, "beth", "Beth-local-only-pass-1").await; // analyst, beta
    let me = call(&http, Method::GET, format!("{local}/v1/me"), &alice, &[], None).await;
    let alice_sub = me.body["subject"].as_str().unwrap_or_default().to_string();
    let olga_sub =
        call(&http, Method::GET, format!("{local}/v1/me"), &olga, &[], None).await.body["subject"].as_str().unwrap_or_default().to_string();
    let seed_path = "/v1/demo/synthetic-dataset";

    // OA-001 the demo seed does not exist outside local profiles (nothing written there).
    let mut gated = Vec::new();
    for base in [&prod, &byoc, &staging, &unset] {
        gated.push(call(&http, Method::POST, format!("{base}{seed_path}"), &olga, &[], None).await.status);
    }
    let before = audit_rows(&db, T_ALPHA).await.len();
    let ok = gated.iter().all(|s| *s == StatusCode::NOT_FOUND) && before == 0;
    record(
        "OA-001-seed-refused-outside-local",
        "POST /v1/demo/synthetic-dataset is 404 (route not mounted) under production, BYOC, staging and an unset profile; no audit/write",
        ok,
        format!("statuses={gated:?} audit_rows={before}"),
    );

    // OA-002 the seed needs the publish permission: an analyst is refused (403) and the denial audited.
    let denied = call(&http, Method::POST, format!("{local}{seed_path}"), &alice, &[("x-request-id", "corr-oa-seed-deny-01")], None).await;
    let rows = audit_rows(&db, T_ALPHA).await;
    let ok = denied.status == StatusCode::FORBIDDEN
        && code(&denied) == "forbidden"
        && rows.iter().any(|r| r.0 == alice_sub && r.2 == "seed_synthetic" && r.3 == "deny" && r.5 == "corr-oa-seed-deny-01");
    record(
        "OA-002-seed-needs-publish-permission",
        "analyst POST seed -> 403 forbidden + deny audit row (action seed_synthetic, same correlation id)",
        ok,
        format!("{} {} rows={}", denied.status, denied.body, rows.len()),
    );

    // OA-003 seed by the ontology admin under the local profile: every write audited.
    let seeded = call(&http, Method::POST, format!("{local}{seed_path}"), &olga, &[("x-request-id", "corr-oa-seed-ok-01")], None).await;
    let rows = audit_rows(&db, T_ALPHA).await;
    let mine: Vec<&Row> = rows.iter().filter(|r| r.5 == "corr-oa-seed-ok-01").collect();
    let n = |rt: &str, act: &str| mine.iter().filter(|r| r.1 == rt && r.2 == act && r.3 == "allow" && r.0 == olga_sub).count() as u64;
    let rep = &seeded.body["report"];
    let objects = rep["objects"].as_u64().unwrap_or(0);
    let links = rep["links"].as_u64().unwrap_or(0);
    let ok = seeded.status == StatusCode::OK
        && objects > 30
        && links > 25
        && n("ontology_version", "publish") == 1
        && n("ontology_version", "create_draft") == 1
        && n("entity", "seed_synthetic") == objects
        && n("evidence", "seed_synthetic") == objects
        && n("relationship", "seed_synthetic") == links
        && seeded.body["audited_writes"].as_u64() == Some(mine.len() as u64);
    record(
        "OA-003-seed-audits-every-write",
        "200; one allow audit event per written object, evidence and link plus create_draft and publish of the demo version",
        ok,
        format!("status={} report={rep} audited={} rows_for_request={}", seeded.status, seeded.body["audited_writes"], mine.len()),
    );

    // Ids for the visibility cases: an invoice (marking `finance`, hidden from alice, visible to
    // fiona), its evidence, and a customer visible to alice.
    let inv_search = call(&http, Method::GET, format!("{local}/v1/objects?type=invoice"), &fiona, &[], None).await;
    let invoice = first_id(&inv_search);
    let inv_obj = call(&http, Method::GET, format!("{local}/v1/objects/{invoice}"), &fiona, &[], None).await;
    let inv_ev = inv_obj.body["sources"][0]["evidence"]["id"].as_str().unwrap_or_default().to_string();
    let customer = first_id(&call(&http, Method::GET, format!("{local}/v1/objects?type=customer"), &alice, &[], None).await);
    let random = Uuid::now_v7().to_string();
    let random_ev = Uuid::now_v7().to_string();

    // OA-004 hidden object == missing object on object, graph, path, events and evidence.
    let routes = |id: &str, ev: &str| {
        vec![
            format!("/v1/objects/{id}"),
            format!("/v1/objects/{id}/graph"),
            format!("/v1/objects/{id}/path/{customer}"),
            format!("/v1/objects/{id}/events"),
            format!("/v1/evidence/{ev}"),
        ]
    };
    let mut detail = Vec::new();
    let mut ok = !invoice.is_empty() && !inv_ev.is_empty() && !customer.is_empty();
    for (hidden_path, missing_path) in routes(&invoice, &inv_ev).into_iter().zip(routes(&random, &random_ev)) {
        let as_fiona = call(&http, Method::GET, format!("{local}{hidden_path}"), &fiona, &[], None).await;
        let hidden = call(&http, Method::GET, format!("{local}{hidden_path}"), &alice, &[], None).await;
        let missing = call(&http, Method::GET, format!("{local}{missing_path}"), &alice, &[], None).await;
        // Path: fiona may or may not have a visible path; the object itself must exist for her.
        let exists = hidden_path.contains("/path/") || as_fiona.status == StatusCode::OK;
        let same = hidden.status == StatusCode::NOT_FOUND && sans_corr(&hidden) == sans_corr(&missing);
        ok &= exists && same;
        detail.push(format!("{hidden_path}: fiona={} hidden={:?} missing={:?}", as_fiona.status, sans_corr(&hidden), sans_corr(&missing)));
    }
    // Another tenant's object is also indistinguishable from a missing one.
    let cross = call(&http, Method::GET, format!("{local}/v1/objects/{customer}"), &beth, &[], None).await;
    let cross_missing = call(&http, Method::GET, format!("{local}/v1/objects/{random}"), &beth, &[], None).await;
    ok &= cross.status == StatusCode::NOT_FOUND && sans_corr(&cross) == sans_corr(&cross_missing);
    record(
        "OA-004-hidden-equals-missing",
        "for alice an existing-but-hidden invoice and a random id give identical 404 bodies (except correlation id) on /objects/{id}, /graph, /path, /events and /evidence; another tenant's object == missing",
        ok,
        format!("invoice={invoice} ev={inv_ev} customer={customer} {detail:?} cross={:?}", sans_corr(&cross)),
    );

    // OA-005 refused type-level operations: 403 + deny audit row.
    let v = seeded.body["report"]["ontology_version"].as_i64().unwrap_or(0);
    let pubd = call(
        &http,
        Method::POST,
        format!("{local}/v1/ontology/versions/{v}/publish"),
        &alice,
        &[("x-request-id", "corr-oa-publish-deny")],
        None,
    )
    .await;
    let draft = call(
        &http,
        Method::POST,
        format!("{local}/v1/ontology/drafts"),
        &alice,
        &[("x-request-id", "corr-oa-draft-deny-1")],
        Some("{}".into()),
    )
    .await;
    let rows = audit_rows(&db, T_ALPHA).await;
    let has = |corr: &str, action: &str| rows.iter().any(|r| r.0 == alice_sub && r.2 == action && r.3 == "deny" && r.5 == corr);
    let ok = pubd.status == StatusCode::FORBIDDEN
        && draft.status == StatusCode::FORBIDDEN
        && code(&pubd) == "forbidden"
        && has("corr-oa-publish-deny", "publish")
        && has("corr-oa-draft-deny-1", "create_draft");
    record(
        "OA-005-type-level-denied-403-audited",
        "analyst publish and create_draft -> 403 forbidden, each with a deny audit row carrying the request's correlation id",
        ok,
        format!("publish={} draft={}", pubd.status, draft.status),
    );

    // OA-006 tenant header naming another tenant: 403 tenant_mismatch + audit, before any lookup.
    let mut statuses = Vec::new();
    for (i, path) in
        ["/v1/ontology".to_string(), format!("/v1/objects/{customer}"), format!("/v1/objects/{customer}/graph")].iter().enumerate()
    {
        let corr = format!("corr-oa-tenant-mm-{i}");
        let r = call(
            &http,
            Method::GET,
            format!("{local}{path}"),
            &alice,
            &[("x-axiom-tenant", T_BETA), ("x-request-id", corr.as_str())],
            None,
        )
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
        "OA-006-tenant-header-mismatch",
        "x-axiom-tenant naming another tenant -> 403 tenant_mismatch on /ontology, /objects/{id}, /graph; deny audit row (policy tenant_mismatch) per request",
        ok,
        format!("{statuses:?}"),
    );

    // OA-007 strict draft import, audited draft creation, concurrent drafts never 500.
    let current = call(&http, Method::GET, format!("{local}/v1/ontology"), &olga, &[], None).await;
    let mut def: axiom_ontology::OntologyDefinition = serde_json::from_value(current.body["definition"].clone()).unwrap();
    if let Some(t) = def.object_types.iter_mut().find(|t| t.api_name == "customer") {
        t.properties.push(PropertyDef { api_name: "nps".into(), data_type: DataType::Integer, ..Default::default() });
    }
    let def_json = serde_json::to_value(&def).unwrap();
    let mut unknown = def_json.clone();
    unknown["object_types"][0]["not_a_field"] = json!(true);
    let strict = call(&http, Method::POST, format!("{local}/v1/ontology/drafts"), &olga, &[], Some(unknown.to_string())).await;
    let big = call(
        &http,
        Method::POST,
        format!("{local}/v1/ontology/drafts"),
        &olga,
        &[],
        Some(format!("{{\"x\":\"{}\"}}", "a".repeat(2 * 1024 * 1024))),
    )
    .await;
    let created = call(
        &http,
        Method::POST,
        format!("{local}/v1/ontology/drafts"),
        &olga,
        &[("x-request-id", "corr-oa-draft-ok-01")],
        Some(def_json.to_string()),
    )
    .await;
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..6 {
        let (http, url, tok, body) = (http.clone(), format!("{local}/v1/ontology/drafts"), olga.clone(), def_json.to_string());
        set.spawn(async move { call(&http, Method::POST, url, &tok, &[], Some(body)).await.status });
    }
    let mut concurrent = Vec::new();
    while let Some(s) = set.join_next().await {
        concurrent.push(s.unwrap());
    }
    let rows = audit_rows(&db, T_ALPHA).await;
    let draft_v = created.body["version"].as_i64().unwrap_or(0).to_string();
    let ok = strict.status == StatusCode::UNPROCESSABLE_ENTITY
        && code(&strict) == "validation_failed"
        && big.status == StatusCode::PAYLOAD_TOO_LARGE
        && created.status == StatusCode::CREATED
        && rows.iter().any(|r| r.0 == olga_sub && r.2 == "create_draft" && r.3 == "allow" && r.5 == "corr-oa-draft-ok-01")
        && concurrent.iter().all(|s| *s == StatusCode::CREATED || *s == StatusCode::CONFLICT)
        && concurrent.contains(&StatusCode::CREATED);
    record(
        "OA-007-draft-strict-audited-concurrent",
        "unknown field -> 422 validation_failed; >1 MiB body -> 413; valid draft 201 + allow audit row; 6 concurrent drafts each 201 or 409, never 500",
        ok,
        format!(
            "strict={} {} big={} created={} v={draft_v} concurrent={concurrent:?}",
            strict.status,
            code(&strict),
            big.status,
            created.status
        ),
    );

    // OA-008 the seed never replaces a published ontology that is not the demo one (409, nothing written).
    let v_new = created.body["version"].as_i64().unwrap_or(0);
    let published = call(&http, Method::POST, format!("{local}/v1/ontology/versions/{v_new}/publish"), &olga, &[], None).await;
    let before = audit_rows(&db, T_ALPHA).await.len();
    let again = call(&http, Method::POST, format!("{local}{seed_path}"), &olga, &[], None).await;
    let after_rows = audit_rows(&db, T_ALPHA).await.len();
    let cur = call(&http, Method::GET, format!("{local}/v1/ontology"), &olga, &[], None).await;
    let ok = published.status == StatusCode::OK
        && again.status == StatusCode::CONFLICT
        && code(&again) == "conflict"
        && cur.body["version"].as_i64() == Some(v_new)
        && after_rows == before;
    record(
        "OA-008-seed-409-on-non-demo-ontology",
        "after a non-demo version is published the seed returns 409 conflict, the published version is unchanged and no audit/write happens",
        ok,
        format!(
            "publish={} seed={} {} current={} audit {before}->{after_rows}",
            published.status, again.status, again.body, cur.body["version"]
        ),
    );
}
