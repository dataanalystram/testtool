//! HTTP-level security tests of the M3 catalog routes against REAL PostgreSQL 18 and REAL
//! Keycloak (same harness as `api_e2e.rs`, separate realm): authorisation on every route (403 +
//! denial audit), hidden asset == missing asset (identical 404) on reads, writes, lineage and
//! impact, lineage masking through a hidden intermediate, cross-tenant isolation and tenant
//! header mismatch, field redaction, search over visible assets only, the access request
//! workflow (never self-approved), discovery events (tenant-bound, idempotent) and audit.
//! Synthetic users and metadata only.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use axiom_api::{AppState, RateLimits, serve};
use axiom_authorization::{Enforcer, default_policy};
use axiom_catalog::policy::{catalog_grants, reader_grants};
use axiom_evidence::Evidence;
use axiom_identity::{InMemoryRevocations, RemoteJwks, TokenValidator, ValidatorConfig};
use axiom_tenancy::{ActorType, TenantContext, TenantId};
use axiom_testkit::TestDb;
use reqwest::{Client, Method, StatusCode, Url};
use serde_json::{Value, json};
use uuid::Uuid;

const SUITE: &str = "catalog-api-e2e";
const CONTROLS: &[&str] = &[
    "DIRECTIVE-M3-CATALOG-API",
    "SOC2-CC6.1",
    "SOC2-CC6.3",
    "SOC2-CC7.2",
    "ISO27001-A.5.12",
    "ISO27001-A.8.3",
    "ISO27001-A.8.15",
    "OWASP-A01",
    "CWE-639",
];
const REALM: &str = "axiom-catapitest";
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
    realm["displayName"] = json!("Axiom catalog API e2e test realm (CI ONLY, synthetic users)");
    if let Some(o) = realm.as_object_mut() {
        o.remove("identityProviders");
        o.remove("identityProviderMappers");
    }
    // A metadata reader with the redacted catalog grant only (CA-005): the central default
    // policy lets analysts see every catalog field, so redaction needs a role without it.
    let roles = realm["roles"]["realm"].as_array_mut().expect("fixture realm roles");
    if !roles.iter().any(|r| r["name"] == "axiom-viewer") {
        roles.push(json!({"name": "axiom-viewer"}));
    }
    realm["users"].as_array_mut().expect("fixture users").push(json!({
        "username": "vera", "enabled": true, "email": "vera@axiom.test", "emailVerified": true,
        "firstName": "Vera", "lastName": "Synthetic", "groups": ["/tenant-alpha"], "realmRoles": ["axiom-viewer"],
        "credentials": [{"type": "password", "value": "Vera-local-only-pass-1", "temporary": false}]
    }));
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

/// The tenant policies: the default roles plus the catalog grants (reader = analyst, steward =
/// ontology_admin in this synthetic realm) and the redacted reader grant for viewers.
fn enforcer() -> Enforcer {
    let e = Enforcer::new();
    for t in [T_ALPHA, T_BETA] {
        let mut p = default_policy(Uuid::parse_str(t).unwrap());
        p.roles.extend(catalog_grants("analyst", "ontology_admin"));
        p.roles.extend(reader_grants("viewer"));
        e.bootstrap_policy(p).unwrap();
    }
    e
}

async fn start(db: &TestDb, kc: &str) -> String {
    let jwks = RemoteJwks::new(&format!("{kc}/realms/{REALM}/protocol/openid-connect/certs")).unwrap();
    let validator = TokenValidator::new(
        ValidatorConfig::new(&format!("{kc}/realms/{REALM}"), "axiom-api"),
        Arc::new(jwks),
        Arc::new(InMemoryRevocations::default()),
    );
    let state = AppState::new(validator, enforcer(), db.tdb.clone(), RateLimits { capacity: 10_000.0, refill_per_sec: 1_000.0 });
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

async fn call(http: &Client, method: Method, url: String, bearer: &str, headers: &[(&str, &str)], body: Option<Value>) -> Resp {
    let mut r = http.request(method, url).bearer_auth(bearer);
    for (k, v) in headers {
        r = r.header(*k, *v);
    }
    if let Some(b) = body {
        r = r.header("content-type", "application/json").body(b.to_string());
    }
    let resp = r.send().await.unwrap();
    let status = resp.status();
    let body = resp.json().await.unwrap_or(Value::Null);
    Resp { status, body }
}

/// Error code in either error shape (RFC 9457 problem `code`, or legacy `error.code`).
fn code(r: &Resp) -> &str {
    r.body["code"].as_str().or_else(|| r.body["error"]["code"].as_str()).unwrap_or("")
}

/// Error body without the per-request correlation id (for byte-identical 404 comparison).
fn shape(r: &Resp) -> (StatusCode, Value) {
    let mut b = r.body.clone();
    if let Some(e) = b.get_mut("error").and_then(Value::as_object_mut) {
        e.remove("correlation_id");
    }
    if let Some(o) = b.as_object_mut() {
        o.remove("correlation_id");
        o.remove("instance");
    }
    (r.status, b)
}

fn id_of(r: &Resp) -> String {
    r.body["id"].as_str().unwrap_or_default().to_string()
}

fn asset(t: &str, q: &str, parent: Option<&str>) -> Value {
    json!({"asset_type": t, "qualified_name": q, "name": q, "description": format!("Synthetic {t} {q}"), "parent_id": parent, "domain": "sales"})
}

#[tokio::test]
async fn catalog_api_security_end_to_end() {
    let Ok(kc) = std::env::var("AXIOM_TEST_KEYCLOAK_URL") else {
        Evidence::new(SUITE, "CA-000-keycloak").controls(CONTROLS).dependency_missing("AXIOM_TEST_KEYCLOAK_URL not set");
        return;
    };
    if std::env::var("AXIOM_TEST_KEYCLOAK_ADMIN_PASSWORD").is_err() {
        Evidence::new(SUITE, "CA-000-keycloak-admin").controls(CONTROLS).dependency_missing("AXIOM_TEST_KEYCLOAK_ADMIN_PASSWORD not set");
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
    let alice = user_token(&http, &kc, "alice", "Alice-local-only-pass-1").await; // analyst, alpha
    let olga = user_token(&http, &kc, "olga", "Olga-local-only-pass-1").await; // steward, alpha
    let beth = user_token(&http, &kc, "beth", "Beth-local-only-pass-1").await; // analyst, beta
    let vera = user_token(&http, &kc, "vera", "Vera-local-only-pass-1").await; // redacted reader, alpha
    let (get, post, put) = (Method::GET, Method::POST, Method::PUT);
    let c = |p: &str| format!("{api}/api/v1/catalog{p}");

    // CA-001 authorisation: the reader cannot curate; the steward can.
    let denied = call(&http, post.clone(), c("/assets"), &alice, &[], Some(asset("table", "wh.orders", None))).await;
    let denied_tp = call(
        &http,
        put.clone(),
        c("/tag-policies/cost_center"),
        &alice,
        &[],
        Some(json!({"key": "cost_center", "assign_roles": ["ontology_admin"]})),
    )
    .await;
    let v1 = call(&http, post.clone(), c("/assets"), &olga, &[], Some(asset("table", "wh.orders", None))).await;
    let h = call(&http, post.clone(), c("/assets"), &olga, &[], Some(asset("table", "wh.orders_enriched", None))).await;
    let v2 = call(&http, post.clone(), c("/assets"), &olga, &[], Some(asset("dashboard", "bi.orders_board", None))).await;
    let restricted = call(
        &http,
        post.clone(),
        c("/assets"),
        &olga,
        &[],
        Some(json!({"asset_type": "table", "qualified_name": "vault.keys", "name": "keys", "classification": "restricted"})),
    )
    .await;
    record(
        "CA-001-authorization",
        "analyst create asset/tag policy -> 403 forbidden; steward creates -> 201; steward cannot create above clearance -> 403",
        denied.status == StatusCode::FORBIDDEN
            && code(&denied) == "forbidden"
            && denied_tp.status == StatusCode::FORBIDDEN
            && [&v1, &h, &v2].iter().all(|r| r.status == StatusCode::CREATED)
            && restricted.status == StatusCode::FORBIDDEN,
        format!(
            "denied={} tp={} v1={} h={} v2={} restricted={}",
            denied.status, denied_tp.status, v1.status, h.status, v2.status, restricted.status
        ),
    );
    let (v1, h, v2) = (id_of(&v1), id_of(&h), id_of(&v2));
    let col = call(&http, post.clone(), c("/assets"), &olga, &[], Some(asset("column", "wh.orders.amount", Some(&v1)))).await;
    let e1 = call(&http, post.clone(), c("/lineage"), &olga, &[], Some(json!({"source": v1, "target": h, "level": "table"}))).await;
    let e2 = call(&http, post.clone(), c("/lineage"), &olga, &[], Some(json!({"source": h, "target": v2, "level": "table"}))).await;
    let own = call(
        &http,
        put.clone(),
        c(&format!("/assets/{v1}/owners")),
        &olga,
        &[],
        Some(json!({"principal": "owner-synthetic-1", "role": "technical_owner"})),
    )
    .await;
    // Make the intermediate restricted (no propagation): it disappears for everyone below.
    let lbl =
        call(&http, post.clone(), c(&format!("/assets/{h}/labels")), &olga, &[], Some(json!({"label": "pci", "propagate": false}))).await;
    assert!(
        [&col, &e1, &e2].iter().all(|r| r.status == StatusCode::CREATED) && own.status == StatusCode::OK && lbl.status == StatusCode::OK,
        "setup: col={} e1={} e2={} own={} lbl={} {}",
        col.status,
        e1.status,
        e2.status,
        own.status,
        lbl.status,
        lbl.body
    );

    // CA-002 hidden == missing, identically, on every asset route.
    let missing = Uuid::now_v7();
    let mut same = true;
    let mut seen = Vec::new();
    for (m, path, body) in [
        (get.clone(), "".to_string(), None),
        (get.clone(), "/versions".to_string(), None),
        (get.clone(), "/lineage".to_string(), None),
        (get.clone(), "/impact".to_string(), None),
        (get.clone(), "/quality".to_string(), None),
        (put.clone(), "".to_string(), Some(json!({"description": "x"}))),
        (post.clone(), "/tags".to_string(), Some(json!({"key": "team", "value": "x"}))),
        (post.clone(), "/access-requests".to_string(), Some(json!({"reason": "need it"}))),
    ] {
        let hidden = call(&http, m.clone(), c(&format!("/assets/{h}{path}")), &olga, &[], body.clone()).await;
        let absent = call(&http, m.clone(), c(&format!("/assets/{missing}{path}")), &olga, &[], body.clone()).await;
        same &= hidden.status == StatusCode::NOT_FOUND && shape(&hidden) == shape(&absent);
        seen.push(format!("{path}:{}/{}", hidden.status, absent.status));
    }
    record(
        "CA-002-hidden-equals-missing",
        "a restricted asset answers exactly like a missing id (404, identical body) on read, versions, lineage, impact, quality, update, tag and access-request routes",
        same,
        format!("{seen:?}"),
    );

    // CA-003 lineage and impact never pass through or reveal the hidden intermediate.
    let down = call(&http, get.clone(), c(&format!("/assets/{v1}/lineage?direction=downstream&depth=5")), &alice, &[], None).await;
    let up = call(&http, get.clone(), c(&format!("/assets/{v2}/lineage?direction=upstream&depth=5")), &alice, &[], None).await;
    let imp = call(&http, get.clone(), c(&format!("/assets/{v1}/impact?depth=5")), &alice, &[], None).await;
    let down_ids: Vec<&str> =
        down.body["nodes"].as_array().map(|a| a.iter().filter_map(|n| n["id"].as_str()).collect()).unwrap_or_default();
    let body_text = format!("{}{}{}", down.body, up.body, imp.body);
    record(
        "CA-003-lineage-masking",
        "downstream of v1 = only v1 (hidden h and the v2 behind it are absent), upstream of v2 = only v2, impact counts 0; the hidden id appears nowhere",
        down.status == StatusCode::OK
            && down_ids == vec![v1.as_str()]
            && up.body["nodes"].as_array().is_some_and(|a| a.len() == 1)
            && imp.body["affected"].as_array().is_some_and(Vec::is_empty)
            && imp.body["by_type"].as_object().is_some_and(serde_json::Map::is_empty)
            && !body_text.contains(&h),
        format!("down={down_ids:?} up={} impact={}", up.body["nodes"], imp.body),
    );

    // CA-004 cross-tenant and tenant-header mismatch.
    let other = call(&http, get.clone(), c(&format!("/assets/{v1}")), &beth, &[], None).await;
    let other_missing = call(&http, get.clone(), c(&format!("/assets/{missing}")), &beth, &[], None).await;
    let mismatch = call(&http, get.clone(), c("/assets?q=orders"), &alice, &[("x-axiom-tenant", T_BETA)], None).await;
    let beth_search = call(&http, get.clone(), c("/assets?q=orders"), &beth, &[], None).await;
    record(
        "CA-004-tenant-isolation",
        "another tenant's asset is an identical 404; tenant header naming another tenant -> 403 tenant_mismatch; other tenant's search is empty",
        shape(&other) == shape(&other_missing)
            && other.status == StatusCode::NOT_FOUND
            && mismatch.status == StatusCode::FORBIDDEN
            && code(&mismatch) == "tenant_mismatch"
            && beth_search.body["items"].as_array().is_some_and(Vec::is_empty),
        format!("other={} mismatch={} beth_search={}", other.status, mismatch.status, beth_search.body),
    );

    // CA-005 field redaction and visible-only search.
    let a_view = call(&http, get.clone(), c(&format!("/assets/{v1}")), &vera, &[], None).await;
    let o_view = call(&http, get.clone(), c(&format!("/assets/{v1}")), &olga, &[], None).await;
    let search = call(&http, get.clone(), c("/assets?q=orders&limit=50"), &alice, &[], None).await;
    let names: Vec<&str> =
        search.body["items"].as_array().map(|a| a.iter().filter_map(|i| i["qualified_name"].as_str()).collect()).unwrap_or_default();
    record(
        "CA-005-redaction-and-search",
        "redacted reader sees no owners (listed as redacted), steward does; children listed; search returns visible assets only (no restricted intermediate)",
        a_view.status == StatusCode::OK
            && a_view.body.get("owners").is_none()
            && a_view.body["redacted_fields"].as_array().is_some_and(|r| r.iter().any(|f| f == "owners"))
            && o_view.body["owners"].as_array().is_some_and(|o| o.len() == 1)
            && a_view.body["children"].as_array().is_some_and(|k| k.len() == 1)
            && names.contains(&"wh.orders")
            && !names.contains(&"wh.orders_enriched"),
        format!("vera_owners={:?} olga_owners={} search={names:?}", a_view.body.get("owners"), o_view.body["owners"]),
    );

    // CA-006 access requests: request -> approver -> grant; never self-approved.
    let req = call(
        &http,
        post.clone(),
        c(&format!("/assets/{v1}/access-requests")),
        &alice,
        &[],
        Some(json!({"reason": "Monthly reporting (synthetic)"})),
    )
    .await;
    let req_id = id_of(&req);
    let self_try =
        call(&http, post.clone(), c(&format!("/access-requests/{req_id}/decision")), &alice, &[], Some(json!({"decision": "approve"})))
            .await;
    let olga_req = call(
        &http,
        post.clone(),
        c(&format!("/assets/{v1}/access-requests")),
        &olga,
        &[],
        Some(json!({"reason": "Own access (synthetic)"})),
    )
    .await;
    let olga_self = call(
        &http,
        post.clone(),
        c(&format!("/access-requests/{}/decision", id_of(&olga_req))),
        &olga,
        &[],
        Some(json!({"decision": "approve"})),
    )
    .await;
    let approve = call(
        &http,
        post.clone(),
        c(&format!("/access-requests/{req_id}/decision")),
        &olga,
        &[],
        Some(json!({"decision": "approve", "grant_days": 14})),
    )
    .await;
    let twice =
        call(&http, post.clone(), c(&format!("/access-requests/{req_id}/decision")), &olga, &[], Some(json!({"decision": "deny"}))).await;
    let alice_list = call(&http, get.clone(), c("/access-requests"), &alice, &[], None).await;
    record(
        "CA-006-access-requests",
        "analyst request 201; analyst cannot approve (403); steward cannot approve own request (403); steward approves other's -> grant; second decision 409; requester sees only own requests",
        req.status == StatusCode::CREATED
            && self_try.status == StatusCode::FORBIDDEN
            && olga_req.status == StatusCode::CREATED
            && olga_self.status == StatusCode::FORBIDDEN
            && approve.status == StatusCode::OK
            && approve.body["status"] == "approved"
            && approve.body["grant_id"].is_string()
            && twice.status == StatusCode::CONFLICT
            && alice_list.body["requests"].as_array().is_some_and(|r| r.len() == 1),
        format!(
            "req={} self={} olga_self={} approve={} twice={} list={}",
            req.status, self_try.status, olga_self.status, approve.body, twice.status, alice_list.body
        ),
    );

    // CA-007 discovery events: tenant-bound and idempotent.
    let src = call(&http, post.clone(), c("/sources"), &olga, &[], Some(json!({"name": "crm_primary", "source_system": "crm"}))).await;
    let envelope = |tenant: &str, event: Uuid| {
        json!({
            "event_id": event, "tenant_id": tenant, "event_type": "connector.schema_discovered", "aggregate_type": "connector",
            "aggregate_id": Uuid::now_v7(), "idempotency_key": format!("disc-{event}"), "correlation_id": null,
            "occurred_at": "2026-12-31T00:00:00Z", "attempt": 1,
            "payload": {"source_name": "crm_primary", "snapshot_id": "snap-1", "complete": true, "objects": [
                {"name": "contact", "fields": [{"name": "id", "data_type": "string", "nullable": false},
                                               {"name": "email", "data_type": "string", "classification_hints": ["pii"]}]}]}
        })
    };
    let ev = Uuid::now_v7();
    let first = call(&http, post.clone(), c("/discovery/events"), &olga, &[], Some(envelope(T_ALPHA, ev))).await;
    let again = call(&http, post.clone(), c("/discovery/events"), &olga, &[], Some(envelope(T_ALPHA, ev))).await;
    let foreign = call(&http, post.clone(), c("/discovery/events"), &olga, &[], Some(envelope(T_BETA, Uuid::now_v7()))).await;
    let reader = call(&http, post.clone(), c("/discovery/events"), &alice, &[], Some(envelope(T_ALPHA, Uuid::now_v7()))).await;
    record(
        "CA-007-discovery-events",
        "steward ingests (3 assets created), redelivery duplicate, envelope for another tenant 403, reader 403",
        src.status == StatusCode::CREATED
            && first.status == StatusCode::OK
            && first.body["created"] == 3
            && again.body["duplicate"] == true
            && foreign.status == StatusCode::FORBIDDEN
            && reader.status == StatusCode::FORBIDDEN,
        format!("src={} first={} again={} foreign={} reader={}", src.status, first.body, again.body, foreign.status, reader.status),
    );

    // CA-008 audit: allowed writes and denials are recorded in the tenant's audit chain.
    let ctx = TenantContext::new(TenantId::from_uuid(Uuid::parse_str(T_ALPHA).unwrap()), "auditor", ActorType::Service, "corr-cat-audit");
    let mut tx = db.begin(&ctx).await.unwrap();
    let rows: Vec<(String, String, String)> =
        sqlx::query_as("SELECT resource_type, action, decision FROM axiom.audit_events WHERE resource_type LIKE 'catalog%' OR resource_type = 'access_request' ORDER BY seq")
            .fetch_all(tx.conn())
            .await
            .unwrap();
    tx.commit().await.unwrap();
    let allows = rows.iter().filter(|r| r.2 == "allow").count();
    let denies = rows.iter().filter(|r| r.2 == "deny").count();
    let has = |rt: &str, act: &str, d: &str| rows.iter().any(|r| r.0 == rt && r.1 == act && r.2 == d);
    record(
        "CA-008-audit",
        "creates, lineage, labels, decisions and ingest audited as allow; analyst create, self-approval and foreign envelope audited as deny",
        has("catalog_asset", "create", "allow")
            && has("catalog_lineage", "create", "allow")
            && has("catalog_asset", "classify", "allow")
            && has("access_request", "decide", "allow")
            && has("catalog_discovery", "ingest", "allow")
            && has("catalog_asset", "create", "deny")
            && has("access_request", "decide", "deny")
            && has("catalog_discovery", "ingest", "deny")
            && allows >= 10
            && denies >= 4,
        format!("allows={allows} denies={denies} rows={rows:?}"),
    );
}
