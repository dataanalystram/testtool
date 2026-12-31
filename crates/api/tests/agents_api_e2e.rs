//! HTTP-level tests of the M5 agent routes against REAL PostgreSQL 18 and REAL Keycloak (MFA via
//! TOTP for reviewers): agent registration by an MFA admin only, runs started by humans, drafts
//! with dry-run diffs, requester edits, a SECOND MFA human approving (never the requester, also
//! when the requester has MFA), execution by the durable worker under the agent session,
//! hidden == missing, cross-tenant isolation, kill switch, reject, compensation, problem+json and
//! audit. The model is a deterministic script behind the real gateway. Synthetic data only.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../../agents/tests/support/script.rs"]
mod support;

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axiom_agents::eval::golden_tasks;
use axiom_agents::planner::ModelClient;
use axiom_agents::policy::agent_grants;
use axiom_agents::tools::{ONTOLOGY_GET, ONTOLOGY_SEARCH, PROPOSE_ACTION};
use axiom_agents_store_pg::worker::{Processed, Worker};
use axiom_api::{AppState, RateLimits, serve};
use axiom_authorization::{Enforcer, default_policy};
use axiom_evidence::Evidence;
use axiom_identity::{InMemoryRevocations, RemoteJwks, TokenValidator, ValidatorConfig};
use axiom_ontology::model::{ActionRule, ActionType, DataType, PropertyDef, ValueSource};
use axiom_ontology_store_pg::store as ostore;
use axiom_ontology_store_pg::usecase;
use axiom_tenancy::{ActorType, TenantContext, TenantId};
use axiom_testkit::TestDb;
use hmac::{Hmac, Mac};
use reqwest::{Client, Method, StatusCode, Url};
use serde_json::{Value, json};
use sha2::Sha256;
use uuid::Uuid;

const SUITE: &str = "agents-api-e2e";
const CONTROLS: &[&str] = &[
    "DIRECTIVE-M5-AGENTS",
    "SOC2-CC6.1",
    "SOC2-CC6.3",
    "SOC2-CC7.2",
    "SOC2-CC8.1",
    "ISO27001-A.5.15",
    "ISO27001-A.8.2",
    "ISO42001-A.6.2.6",
    "OWASP-A01",
    "OWASP-LLM06",
];
const REALM: &str = "axiom-agentsapitest";
const T_ALPHA: &str = "0193f5a0-0000-7000-8000-0000000a11a0";
const T_BETA: &str = "0193f5a0-0000-7000-8000-0000000be7a0";
const HARNESS: (&str, &str) = ("axiom-test-harness", "axiom-harness-local-only");
const TOTP_SECRET: &[u8] = b"axiomcitotpsecret0123456789abcdef";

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

async fn user_token(http: &Client, base: &str, user: &str, pw: &str, otp: bool) -> String {
    let code = totp(TOTP_SECRET);
    let mut p =
        vec![("grant_type", "password"), ("client_id", HARNESS.0), ("client_secret", HARNESS.1), ("username", user), ("password", pw)];
    if otp {
        // Keycloak's direct-grant OTP authenticator reads "otp" (older releases: "totp").
        p.push(("otp", code.as_str()));
        p.push(("totp", code.as_str()));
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
    realm["displayName"] = json!("Axiom agents API e2e test realm (CI ONLY, synthetic users)");
    if let Some(o) = realm.as_object_mut() {
        o.remove("identityProviders");
        o.remove("identityProviderMappers");
    }
    // mira: steward AND MFA admin, to prove that even an MFA reviewer cannot approve their own draft.
    let bob = realm["users"].as_array().unwrap().iter().find(|u| u["username"] == "bob").cloned().unwrap();
    let mut mira = bob.clone();
    mira["username"] = json!("mira");
    mira["email"] = json!("mira@axiom.test");
    mira["firstName"] = json!("Mira");
    mira["realmRoles"] = json!(["axiom-admin", "axiom-ontology-admin"]);
    if let Some(creds) = mira["credentials"].as_array_mut() {
        for c in creds.iter_mut() {
            if c["type"] == "password" {
                c["value"] = json!("Mira-local-only-pass-1");
            }
        }
    }
    realm["users"].as_array_mut().unwrap().push(mira);
    let r = http
        .post(format!("{base}/admin/realms"))
        .bearer_auth(&admin)
        .header("content-type", "application/json")
        .body(realm.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED, "create realm: {}", r.text().await.unwrap_or_default());
    bind_mfa_direct_grant(http, base, &admin).await;
}

async fn kc_admin(http: &Client, base: &str, admin: &str, method: Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
    let mut req = http.request(method, format!("{base}/admin/realms/{REALM}{path}")).bearer_auth(admin);
    if let Some(b) = body {
        req = req.header("content-type", "application/json").body(b.to_string());
    }
    let resp = req.send().await.unwrap();
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    (status, serde_json::from_str(&text).unwrap_or(Value::String(text)))
}

/// Same setup as identity's KCM-003b: a client-bound copy of the direct-grant flow carries
/// authentication references (pwd, otp) and an amr mapper, so a password + TOTP token states
/// `amr=[pwd, otp]` and Axiom sees `mfa=true`. Without it a direct grant never carries MFA.
async fn bind_mfa_direct_grant(http: &Client, base: &str, admin: &str) {
    let (_, v) = kc_admin(http, base, admin, Method::GET, &format!("/clients?clientId={}", HARNESS.0), None).await;
    let harness_id = v[0]["id"].as_str().unwrap_or_default().to_string();
    let (s, _) = kc_admin(
        http,
        base,
        admin,
        Method::POST,
        "/authentication/flows/direct%20grant/copy",
        Some(json!({"newName": "axiom-direct-grant-mfa"})),
    )
    .await;
    assert!(s.is_success(), "copy direct grant flow: {s}");
    let (_, execs) = kc_admin(http, base, admin, Method::GET, "/authentication/flows/axiom-direct-grant-mfa/executions", None).await;
    for e in execs.as_array().cloned().unwrap_or_default() {
        let reference = match e["providerId"].as_str() {
            Some("direct-grant-validate-password") => "pwd",
            Some("direct-grant-validate-otp") => "otp",
            _ => continue,
        };
        let id = e["id"].as_str().unwrap_or_default().to_string();
        let (s, _) = kc_admin(
            http,
            base,
            admin,
            Method::POST,
            &format!("/authentication/executions/{id}/config"),
            Some(json!({"alias": format!("axiom-ref-{reference}"), "config": {"default.reference.value": reference, "default.reference.maxAge": "300"}})),
        )
        .await;
        assert!(s.is_success(), "execution reference {reference}: {s}");
    }
    let (_, flows) = kc_admin(http, base, admin, Method::GET, "/authentication/flows", None).await;
    let flow_id = flows
        .as_array()
        .and_then(|a| a.iter().find(|f| f["alias"] == "axiom-direct-grant-mfa"))
        .and_then(|f| f["id"].as_str())
        .unwrap_or_default()
        .to_string();
    let (_, mut client_rep) = kc_admin(http, base, admin, Method::GET, &format!("/clients/{harness_id}"), None).await;
    client_rep["authenticationFlowBindingOverrides"] = json!({"direct_grant": flow_id});
    let (s, _) = kc_admin(http, base, admin, Method::PUT, &format!("/clients/{harness_id}"), Some(client_rep)).await;
    assert!(s.is_success(), "bind flow: {s}");
    let (s, _) = kc_admin(
        http,
        base,
        admin,
        Method::POST,
        &format!("/clients/{harness_id}/protocol-mappers/models"),
        Some(json!({"name": "amr", "protocol": "openid-connect", "protocolMapper": "oidc-amr-mapper", "config": {"access.token.claim": "true", "introspection.token.claim": "true"}})),
    )
    .await;
    assert!(s.is_success(), "amr mapper: {s}");
}

fn enforcer() -> Enforcer {
    let e = Enforcer::new();
    for t in [T_ALPHA, T_BETA] {
        let mut p = default_policy(Uuid::parse_str(t).unwrap());
        p.roles.extend(agent_grants("ontology_admin", "axiom_admin", "axiom_admin", &[ONTOLOGY_SEARCH, ONTOLOGY_GET, PROPOSE_ACTION]));
        e.bootstrap_policy(p).unwrap();
    }
    e
}

async fn start(db: &TestDb, kc: &str, e: Enforcer) -> String {
    let jwks = RemoteJwks::new(&format!("{kc}/realms/{REALM}/protocol/openid-connect/certs")).unwrap();
    let validator = TokenValidator::new(
        ValidatorConfig::new(&format!("{kc}/realms/{REALM}"), "axiom-api"),
        Arc::new(jwks),
        Arc::new(InMemoryRevocations::default()),
    );
    let state = AppState::new(validator, e, db.tdb.clone(), RateLimits { capacity: 10_000.0, refill_per_sec: 1_000.0 });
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
    problem: bool,
}

async fn call(http: &Client, method: Method, url: String, bearer: Option<&str>, headers: &[(&str, &str)], body: Option<Value>) -> Resp {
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
    let problem =
        resp.headers().get("content-type").and_then(|v| v.to_str().ok()).is_some_and(|v| v.starts_with("application/problem+json"));
    let body = resp.json().await.unwrap_or(Value::Null);
    Resp { status, body, problem }
}

fn prop(name: &str, dt: DataType, required: bool) -> PropertyDef {
    PropertyDef { api_name: name.into(), display_name: name.into(), data_type: dt, required, ..PropertyDef::default() }
}

async fn seed(db: &TestDb) {
    let ctx = TenantContext::new(TenantId::from_uuid(Uuid::parse_str(T_ALPHA).unwrap()), "seed", ActorType::Service, "corr-seed");
    let mut tx = db.begin(&ctx).await.unwrap();
    usecase::seed(tx.conn(), "seed").await.unwrap();
    let mut d = usecase::definition();
    d.action_types.push(ActionType {
        api_name: "set_customer_health".into(),
        display_name: "Set customer health score".into(),
        target: "customer".into(),
        parameters: vec![
            prop("customer", DataType::ObjectRef { object_type: "customer".into() }, true),
            prop("new_health_score", DataType::Integer, true),
            prop("reason", DataType::String, true),
        ],
        requires_approval: true,
        rules: vec![ActionRule::ModifyObject {
            object: "customer".into(),
            set: [("health_score".to_string(), ValueSource::FromParameter("new_health_score".into()))].into_iter().collect(),
        }],
        ..ActionType::default()
    });
    let v = ostore::save_draft(tx.conn(), &d, "seed").await.unwrap();
    ostore::publish(tx.conn(), v, "seed").await.unwrap();
    tx.commit().await.unwrap();
}

async fn health(db: &TestDb, id: &str) -> i64 {
    let v: Value =
        sqlx::query_scalar("SELECT properties FROM axiom.entities WHERE id = $1::uuid").bind(id).fetch_one(&db.admin).await.unwrap();
    v["health_score"].as_i64().unwrap_or(-1)
}

fn agent_body() -> Value {
    json!({
        "agent_id": "risk-analyst",
        "display_name": "Risk analyst (synthetic)",
        "objective": "Find synthetic customers with financial exposure and propose health reviews.",
        "purpose": "exposure_review",
        "allowed_tools": [ONTOLOGY_SEARCH, ONTOLOGY_GET, PROPOSE_ACTION],
        "allowed_actions": ["set_customer_health"],
        "max_classification": "confidential",
        "model_preference": [support::SCRIPT_MODEL],
        "mode": "approval_required"
    })
}

#[tokio::test]
async fn agents_api_governed_flow_end_to_end() {
    let Ok(kc) = std::env::var("AXIOM_TEST_KEYCLOAK_URL") else {
        Evidence::new(SUITE, "AGE-000-keycloak").controls(CONTROLS).dependency_missing("AXIOM_TEST_KEYCLOAK_URL not set");
        return;
    };
    if std::env::var("AXIOM_TEST_KEYCLOAK_ADMIN_PASSWORD").is_err() {
        Evidence::new(SUITE, "AGE-000-keycloak-admin").controls(CONTROLS).dependency_missing("AXIOM_TEST_KEYCLOAK_ADMIN_PASSWORD not set");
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
    seed(&db).await;
    let e = enforcer();
    let api = start(&db, &kc, e.clone()).await;
    let alpha = Uuid::parse_str(T_ALPHA).unwrap();
    let script = golden_tasks().into_iter().find(|g| g.id.starts_with("G-001")).unwrap().script;
    let (gw, _) = support::scripted_gateway(&[alpha], script);
    let model: Arc<dyn ModelClient> = Arc::new(gw);
    let worker = Worker::new(db.tdb.clone(), e.clone(), model, "e2e-worker");

    let olga = user_token(&http, &kc, "olga", "Olga-local-only-pass-1", false).await; // steward, no MFA (requester)
    let alice = user_token(&http, &kc, "alice", "Alice-local-only-pass-1", false).await; // analyst
    let beth = user_token(&http, &kc, "beth", "Beth-local-only-pass-1", false).await; // other tenant
    let bob = user_token(&http, &kc, "bob", "Bob-local-only-pass-1", true).await; // MFA admin (reviewer)
    let mira = user_token(&http, &kc, "mira", "Mira-local-only-pass-1", true).await; // MFA admin + steward
    let (get, post, put) = (Method::GET, Method::POST, Method::PUT);
    let a = |p: &str| format!("{api}/api/v1/agents{p}");

    // AGE-001 authentication and tenant binding.
    let unauth = call(&http, get.clone(), a(""), None, &[], None).await;
    let wrong_tenant = call(&http, get.clone(), a(""), Some(&olga), &[("x-axiom-tenant", T_BETA)], None).await;
    record(
        "AGE-001-authn-and-tenant",
        "no token = 401 problem+json; a tenant header naming another tenant = 403",
        unauth.status == StatusCode::UNAUTHORIZED && unauth.problem && wrong_tenant.status == StatusCode::FORBIDDEN && wrong_tenant.problem,
        format!("{} {}", unauth.status, wrong_tenant.status),
    );

    // AGE-002 registration: only an MFA admin; it is published as a catalog AI asset.
    let by_olga = call(&http, post.clone(), a(""), Some(&olga), &[], Some(agent_body())).await;
    let by_bob = call(&http, post.clone(), a(""), Some(&bob), &[], Some(agent_body())).await;
    let asset_id = by_bob.body["catalog_asset_id"].as_str().unwrap_or_default().to_string();
    let asset_type: Option<String> = sqlx::query_scalar("SELECT asset_type FROM axiom.catalog_assets WHERE id = $1::uuid")
        .bind(&asset_id)
        .fetch_optional(&db.admin)
        .await
        .unwrap_or(None);
    let shown = call(&http, get.clone(), a("/risk-analyst"), Some(&olga), &[], None).await;
    record(
        "AGE-002-register-mfa-admin-only",
        "a steward without MFA cannot register an agent (403); an MFA admin can (201, catalog asset of type agent, profile in the policy)",
        by_olga.status == StatusCode::FORBIDDEN
            && by_bob.status == StatusCode::CREATED
            && asset_type.as_deref() == Some("agent")
            && shown.status == StatusCode::OK
            && shown.body["authz_actions"].as_array().is_some_and(|x| x.iter().any(|v| v == "ontology_action:execute")),
        format!("olga={} bob={} {} asset={asset_type:?} shown={}", by_olga.status, by_bob.status, by_bob.body, shown.status),
    );

    // AGE-003 a human starts a run; the worker plans it; one draft with a diff.
    let run = call(
        &http,
        post.clone(),
        a("/risk-analyst/runs"),
        Some(&olga),
        &[],
        Some(json!({"task": "Customer November looks at risk; propose 35."})),
    )
    .await;
    let run_id = run.body["run_id"].as_str().unwrap_or_default().to_string();
    let planned = worker.run_until_idle(alpha, 5).await.unwrap();
    let mine = call(&http, get.clone(), a("/drafts"), Some(&olga), &[], None).await;
    let items = mine.body["items"].as_array().cloned().unwrap_or_default();
    let d = items.first().cloned().unwrap_or(Value::Null);
    let did = d["id"].as_str().unwrap_or_default().to_string();
    let customer = d["parameters"]["customer"].as_str().unwrap_or_default().to_string();
    let run_view = call(&http, get.clone(), a(&format!("/runs/{run_id}")), Some(&olga), &[], None).await;
    record(
        "AGE-003-run-plans-a-draft",
        "202 run; the worker plans it; the requester sees one pending draft (requires approval) with a dry-run diff and the run's audited steps",
        run.status == StatusCode::ACCEPTED
            && matches!(planned.first(), Some(Processed::Planned { .. }))
            && items.len() == 1
            && d["status"] == "pending_approval"
            && d["viewer_role"] == "requester"
            && d["draft"]["policy_result"] == "requires_approval"
            && !d["diff"]["edits"].as_array().map(Vec::is_empty).unwrap_or(true)
            && run_view.body["steps"].as_array().is_some_and(|s| s.len() >= 3),
        format!("run={} planned={planned:?} items={} d={d}", run.status, items.len()),
    );

    // AGE-004 hidden == missing: an analyst and another tenant see nothing.
    let alice_list = call(&http, get.clone(), a("/drafts"), Some(&alice), &[], None).await;
    let alice_get = call(&http, get.clone(), a(&format!("/drafts/{did}")), Some(&alice), &[], None).await;
    let beth_get = call(&http, get.clone(), a(&format!("/drafts/{did}")), Some(&beth), &[], None).await;
    let missing = call(&http, get.clone(), a(&format!("/drafts/{}", Uuid::new_v4())), Some(&olga), &[], None).await;
    let alice_run = call(&http, get.clone(), a(&format!("/runs/{run_id}")), Some(&alice), &[], None).await;
    let beth_run = call(&http, get.clone(), a(&format!("/runs/{run_id}")), Some(&beth), &[], None).await;
    let missing_run = call(&http, get.clone(), a(&format!("/runs/{}", Uuid::new_v4())), Some(&olga), &[], None).await;
    record(
        "AGE-004-hidden-equals-missing",
        "drafts and runs are invisible to a non-reviewer and to another tenant: same 404 as a missing draft or run",
        alice_list.body["items"].as_array().is_none_or(Vec::is_empty)
            && alice_get.status == StatusCode::NOT_FOUND
            && beth_get.status == StatusCode::NOT_FOUND
            && missing.status == StatusCode::NOT_FOUND
            && alice_get.body["code"] == missing.body["code"]
            && alice_run.status == StatusCode::NOT_FOUND
            && beth_run.status == StatusCode::NOT_FOUND
            && missing_run.status == StatusCode::NOT_FOUND
            && alice_run.body["code"] == missing_run.body["code"],
        format!(
            "alice_list={} alice_get={} beth={} missing={} alice_run={} beth_run={} missing_run={}",
            alice_list.status, alice_get.status, beth_get.status, missing.status, alice_run.status, beth_run.status, missing_run.status
        ),
    );

    // AGE-005 requester edits; a reviewer cannot edit.
    let params = json!({"customer": customer, "new_health_score": 30, "reason": "synthetic review, edited"});
    let bob_edit =
        call(&http, put.clone(), a(&format!("/drafts/{did}")), Some(&bob), &[], Some(json!({"version": 1, "parameters": params}))).await;
    let edit =
        call(&http, put.clone(), a(&format!("/drafts/{did}")), Some(&olga), &[], Some(json!({"version": 1, "parameters": params}))).await;
    let after30 = edit.body["diff"]["edits"]
        .as_array()
        .and_then(|e| e.iter().find(|x| x["op"] == "modify"))
        .map(|m| m["after"]["health_score"].clone());
    record(
        "AGE-005-requester-edits",
        "only the requester edits; the edit re-runs the dry run and bumps the version",
        bob_edit.status == StatusCode::FORBIDDEN
            && edit.status == StatusCode::OK
            && edit.body["version"] == 2
            && after30 == Some(json!(30)),
        format!("bob={} olga={} v={} after={after30:?}", bob_edit.status, edit.status, edit.body["version"]),
    );

    // AGE-006 request changes -> edit -> approve; never by the requester, never on a stale version.
    let rc = call(
        &http,
        post.clone(),
        a(&format!("/drafts/{did}/decision")),
        Some(&bob),
        &[],
        Some(json!({"decision": "request_changes", "version": 2, "comment": "lower it"})),
    )
    .await;
    let edit2 =
        call(&http, put.clone(), a(&format!("/drafts/{did}")), Some(&olga), &[], Some(json!({"version": 2, "parameters": params}))).await;
    let self_appr = call(
        &http,
        post.clone(),
        a(&format!("/drafts/{did}/decision")),
        Some(&olga),
        &[],
        Some(json!({"decision": "approve", "version": 3})),
    )
    .await;
    let alice_appr = call(
        &http,
        post.clone(),
        a(&format!("/drafts/{did}/decision")),
        Some(&alice),
        &[],
        Some(json!({"decision": "approve", "version": 3})),
    )
    .await;
    let stale = call(
        &http,
        post.clone(),
        a(&format!("/drafts/{did}/decision")),
        Some(&bob),
        &[],
        Some(json!({"decision": "approve", "version": 2})),
    )
    .await;
    let ok = call(
        &http,
        post.clone(),
        a(&format!("/drafts/{did}/decision")),
        Some(&bob),
        &[],
        Some(json!({"decision": "approve", "version": 3})),
    )
    .await;
    record(
        "AGE-006-second-mfa-human-approves",
        "changes requested then re-edited; the requester's approval is 403, a non-reviewer's 404, a stale version 409; the MFA reviewer approves and an execution job is queued",
        rc.status == StatusCode::OK
            && rc.body["status"] == "changes_requested"
            && edit2.status == StatusCode::OK
            && self_appr.status == StatusCode::FORBIDDEN
            && self_appr.problem
            && alice_appr.status == StatusCode::NOT_FOUND
            && stale.status == StatusCode::CONFLICT
            && ok.status == StatusCode::OK
            && ok.body["status"] == "approved"
            && ok.body["execution_job_id"].is_string(),
        format!(
            "rc={} edit2={} self={} alice={} stale={} ok={} {}",
            rc.status, edit2.status, self_appr.status, alice_appr.status, stale.status, ok.status, ok.body
        ),
    );

    // AGE-007 the worker executes it under the agent session.
    // Audit and history record the token subject (Keycloak `sub`), not the username.
    let bob_sub = call(&http, get.clone(), format!("{api}/v1/me"), Some(&bob), &[], None).await.body["subject"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let before = health(&db, &customer).await;
    let exec = worker.run_until_idle(alpha, 5).await.unwrap();
    let after = health(&db, &customer).await;
    let shown = call(&http, get.clone(), a(&format!("/drafts/{did}")), Some(&olga), &[], None).await;
    let approved_audit: i64 = sqlx::query_scalar("SELECT count(*) FROM axiom.audit_events WHERE resource_id = $1 AND action = 'approved' AND approval_ref IS NOT NULL AND actor_id = $2")
        .bind(&did)
        .bind(&bob_sub)
        .fetch_one(&db.admin)
        .await
        .unwrap_or(0);
    record(
        "AGE-007-executed-after-approval",
        "the approved draft executes once; the object changes; history and audit show who approved",
        matches!(exec.first(), Some(Processed::Executed { .. }))
            && after == 30
            && before != 30
            && shown.body["status"] == "executed"
            && shown.body["history"]
                .as_array()
                .is_some_and(|h| h.iter().any(|x| x["event"] == "approved" && x["actor"] == bob_sub.as_str()))
            && !bob_sub.is_empty()
            && approved_audit == 1,
        format!("exec={exec:?} {before}->{after} status={} audit={approved_audit} history={}", shown.body["status"], shown.body["history"]),
    );

    // AGE-008 an MFA steward cannot approve their OWN draft.
    let mrun =
        call(&http, post.clone(), a("/risk-analyst/runs"), Some(&mira), &[], Some(json!({"task": "Customer November again."}))).await;
    worker.run_until_idle(alpha, 5).await.unwrap();
    let mira_drafts =
        call(&http, get.clone(), a(&format!("/drafts?run={}", mrun.body["run_id"].as_str().unwrap_or_default())), Some(&mira), &[], None)
            .await;
    let md = mira_drafts.body["items"][0].clone();
    let mid = md["id"].as_str().unwrap_or_default().to_string();
    let mira_self = call(
        &http,
        post.clone(),
        a(&format!("/drafts/{mid}/decision")),
        Some(&mira),
        &[],
        Some(json!({"decision": "approve", "version": 1})),
    )
    .await;
    let bob_rej = call(
        &http,
        post.clone(),
        a(&format!("/drafts/{mid}/decision")),
        Some(&bob),
        &[],
        Some(json!({"decision": "reject", "version": 1, "comment": "duplicate"})),
    )
    .await;
    let after_rej = call(
        &http,
        post.clone(),
        a(&format!("/drafts/{mid}/decision")),
        Some(&bob),
        &[],
        Some(json!({"decision": "approve", "version": 1})),
    )
    .await;
    record(
        "AGE-008-no-self-approval-even-with-mfa",
        "an MFA admin who requested the run cannot approve its draft (403); a different reviewer rejects it; a rejected draft cannot be approved (409)",
        mrun.status == StatusCode::ACCEPTED
            && md["viewer_role"] == "requester"
            && mira_self.status == StatusCode::FORBIDDEN
            && bob_rej.status == StatusCode::OK
            && bob_rej.body["status"] == "rejected"
            && after_rej.status == StatusCode::CONFLICT,
        format!("run={} self={} rej={} after={}", mrun.status, mira_self.status, bob_rej.status, after_rej.status),
    );

    // AGE-009 kill switch: MFA admin only; a stopped agent takes no runs.
    let ks_olga =
        call(&http, put.clone(), a("/risk-analyst/kill-switch"), Some(&olga), &[], Some(json!({"engaged": true, "reason": "drill"}))).await;
    let ks = call(
        &http,
        put.clone(),
        a("/risk-analyst/kill-switch"),
        Some(&bob),
        &[],
        Some(json!({"engaged": true, "reason": "synthetic incident drill"})),
    )
    .await;
    let blocked = call(&http, post.clone(), a("/risk-analyst/runs"), Some(&olga), &[], Some(json!({"task": "anything"}))).await;
    let release =
        call(&http, put.clone(), a("/risk-analyst/kill-switch"), Some(&bob), &[], Some(json!({"engaged": false, "reason": "drill over"})))
            .await;
    let tenant_ks =
        call(&http, put.clone(), a("/kill-switch"), Some(&bob), &[], Some(json!({"engaged": true, "reason": "tenant-wide drill"}))).await;
    let blocked2 = call(&http, post.clone(), a("/risk-analyst/runs"), Some(&olga), &[], Some(json!({"task": "anything"}))).await;
    let tenant_rel = call(&http, put.clone(), a("/kill-switch"), Some(&bob), &[], Some(json!({"engaged": false, "reason": "over"}))).await;
    record(
        "AGE-009-kill-switch",
        "only an MFA admin flips the switch; while engaged (agent or tenant-wide) runs are refused with 409 agent_stopped",
        ks_olga.status == StatusCode::FORBIDDEN
            && ks.status == StatusCode::OK
            && blocked.status == StatusCode::CONFLICT
            && blocked.body["code"] == "agent_stopped"
            && release.status == StatusCode::OK
            && tenant_ks.status == StatusCode::OK
            && blocked2.status == StatusCode::CONFLICT
            && tenant_rel.status == StatusCode::OK,
        format!(
            "olga={} ks={} blocked={} release={} tenant={} blocked2={}",
            ks_olga.status, ks.status, blocked.status, release.status, tenant_ks.status, blocked2.status
        ),
    );

    // AGE-010 compensation restores the previous value; never by the requester.
    let comp_olga =
        call(&http, post.clone(), a(&format!("/drafts/{did}/compensate")), Some(&olga), &[], Some(json!({"reason": "undo"}))).await;
    let comp =
        call(&http, post.clone(), a(&format!("/drafts/{did}/compensate")), Some(&bob), &[], Some(json!({"reason": "synthetic rollback"})))
            .await;
    let restored = health(&db, &customer).await;
    record(
        "AGE-010-compensation",
        "the requester cannot roll back; an MFA reviewer applies the recorded compensation and the value is restored",
        comp_olga.status.is_client_error() && comp.status == StatusCode::OK && comp.body["status"] == "compensated" && restored == before,
        format!("olga={} bob={} restored={restored} before={before}", comp_olga.status, comp.status),
    );

    // AGE-011 audit of denials survives: the self-approval attempts were recorded as denials.
    let denials: i64 =
        sqlx::query_scalar("SELECT count(*) FROM axiom.audit_events WHERE resource_type = 'agent_draft' AND decision = 'deny'")
            .fetch_one(&db.admin)
            .await
            .unwrap_or(0);
    record("AGE-011-denials-audited", "refused draft decisions are audited as denials", denials >= 2, format!("denials={denials}"));
}
