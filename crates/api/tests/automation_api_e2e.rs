//! HTTP-level tests of the M7 automation routes against REAL PostgreSQL 18 and REAL Keycloak
//! (MFA via TOTP for reviewers): workflow creation (JSON and YAML), certification with
//! separation of duties, hidden == missing, simulation without writes, manual runs with
//! idempotency keys, every write as an M5 draft approved by a SECOND MFA human (never the owner),
//! approval steps without self-approval, in-app notifications, kill switch, compensation
//! chaining, problem+json and audit. Synthetic data only.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../../agents/tests/support/script.rs"]
mod support;

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axiom_agents::planner::ModelClient;
use axiom_agents::policy::agent_grants;
use axiom_agents::tools::{ONTOLOGY_GET, ONTOLOGY_SEARCH, PROPOSE_ACTION};
use axiom_agents_store_pg::worker::Worker;
use axiom_api::{AppState, RateLimits, serve};
use axiom_authorization::{Classification, Enforcer, FieldRule, RoleGrant, Verb, default_policy};
use axiom_automation::policy::{WORKFLOW, WORKFLOW_RUN, automation_grants};
use axiom_automation_store_pg::worker::AutomationWorker;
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

const SUITE: &str = "automation-api-e2e";
const CONTROLS: &[&str] =
    &["DIRECTIVE-M7-AUTOMATION", "SOC2-CC6.1", "SOC2-CC6.3", "SOC2-CC7.2", "SOC2-CC8.1", "ISO27001-A.5.15", "ISO27001-A.8.2", "OWASP-A01"];
const REALM: &str = "axiom-automationapitest";
// Tenant ids are the ones the test realm fixture puts in the users' tokens.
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
    realm["displayName"] = json!("Axiom automation API e2e test realm (CI ONLY, synthetic users)");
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

fn enforcer() -> Enforcer {
    let e = Enforcer::new();
    for t in [T_ALPHA, T_BETA] {
        let mut p = default_policy(Uuid::parse_str(t).unwrap());
        p.roles.extend(agent_grants("ontology_admin", "axiom_admin", "axiom_admin", &[ONTOLOGY_SEARCH, ONTOLOGY_GET, PROPOSE_ACTION]));
        p.roles.extend(automation_grants("ontology_admin", "axiom_admin", "axiom_admin"));
        // Data stewards (sid: data_steward + analyst) read workflows and start runs, and read
        // customers through the analyst grant, which redacts `bank_account`: a reader whose view
        // does NOT cover the workflow principal's.
        for (id, rt, verbs) in [
            ("e2e-steward-workflows", WORKFLOW, vec![Verb::Read, Verb::List]),
            ("e2e-steward-runs", WORKFLOW_RUN, vec![Verb::Read, Verb::List, Verb::Create]),
        ] {
            p.roles.push(RoleGrant {
                id: id.into(),
                role: "data_steward".into(),
                resource_type: rt.into(),
                verbs: verbs.into_iter().collect(),
                max_classification: Classification::Confidential,
                conditions: vec![],
                fields: FieldRule::All,
            });
        }
        e.bootstrap_policy(p).unwrap();
    }
    e
}

async fn seed(db: &TestDb) {
    let ctx = TenantContext::new(TenantId::from_uuid(Uuid::parse_str(T_ALPHA).unwrap()), "seed", ActorType::Service, "corr-seed");
    let mut tx = db.begin(&ctx).await.unwrap();
    usecase::seed(tx.conn(), "seed").await.unwrap();
    let mut d = usecase::definition();
    if let Some(c) = d.object_types.iter_mut().find(|o| o.api_name == "customer") {
        c.properties.push(prop("bank_account", DataType::Integer, false));
    }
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

async fn first_of(db: &TestDb, object_type: &str, like: &str) -> String {
    let id: Uuid = sqlx::query_scalar(
        "SELECT e.id FROM axiom.entities e JOIN axiom.object_types t ON t.tenant_id = e.tenant_id AND t.id = e.object_type_id
         WHERE e.tenant_id = $1::uuid AND t.api_name = $2 AND coalesce(e.properties->>'name', '') LIKE $3 ORDER BY e.id LIMIT 1",
    )
    .bind(T_ALPHA)
    .bind(object_type)
    .bind(like)
    .fetch_one(&db.admin)
    .await
    .unwrap();
    id.to_string()
}

fn agent_body() -> Value {
    json!({
        "agent_id": "wf-executor",
        "display_name": "Workflow executor (synthetic)",
        "objective": "Execute certified workflow steps; every write is approved by a second human.",
        "purpose": "workflow_automation",
        "allowed_tools": [ONTOLOGY_SEARCH, ONTOLOGY_GET, PROPOSE_ACTION],
        "allowed_actions": ["set_customer_health"],
        "max_classification": "confidential",
        "model_preference": [support::SCRIPT_MODEL],
        "mode": "approval_required"
    })
}

fn wf(id: &str, steps: Value) -> Value {
    json!({
        "schema": "axiom.workflow/v1", "id": id, "name": format!("{id} (synthetic)"), "executor_agent": "wf-executor",
        "max_classification": "confidential",
        "inputs": [{"name": "customer", "type": "object_ref", "object_type": "customer", "required": true}],
        "trigger": {"kind": "manual"},
        "condition": "inputs.customer.properties.health_score < 1000",
        "steps": steps
    })
}

fn lower(score: i64) -> Value {
    json!({"name": "lower", "kind": "action", "action_type": "set_customer_health",
           "parameters": {"customer": {"$expr": "inputs.customer.id"}, "new_health_score": score, "reason": "automated (synthetic)"}})
}

const GATE_YAML: &str = r#"
schema: axiom.workflow/v1
id: gate_flow
name: Gate flow (synthetic)
executor_agent: wf-executor
max_classification: confidential
inputs:
  - {name: customer, type: object_ref, object_type: customer, required: true}
trigger: {kind: manual}
steps:
  - {name: gate, kind: approval, summary: Confirm the synthetic follow-up}
  - {name: tell, kind: notify, recipients: [owner, initiator], message: Gate passed (synthetic).}
"#;

async fn post_yaml(http: &Client, url: String, bearer: &str, body: &str) -> (StatusCode, Value) {
    let r = http.post(url).bearer_auth(bearer).header("content-type", "application/yaml").body(body.to_string()).send().await.unwrap();
    let s = r.status();
    (s, r.json().await.unwrap_or(Value::Null))
}

#[tokio::test]
async fn automation_api_end_to_end() {
    let Ok(kc) = std::env::var("AXIOM_TEST_KEYCLOAK_URL") else {
        Evidence::new(SUITE, "AE-000-keycloak").controls(CONTROLS).dependency_missing("AXIOM_TEST_KEYCLOAK_URL not set");
        return;
    };
    if std::env::var("AXIOM_TEST_KEYCLOAK_ADMIN_PASSWORD").is_err() {
        Evidence::new(SUITE, "AE-000-keycloak-admin").controls(CONTROLS).dependency_missing("AXIOM_TEST_KEYCLOAK_ADMIN_PASSWORD not set");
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
    let (gw, _) = support::scripted_gateway(&[alpha], vec![]);
    let model: Arc<dyn ModelClient> = Arc::new(gw);
    let m5 = Worker::new(db.tdb.clone(), e.clone(), model, "e2e-m5");
    let mut auto = AutomationWorker::new(db.tdb.clone(), e.clone(), "e2e-automation");
    auto.poll = Duration::from_secs(3600);

    let olga = user_token(&http, &kc, "olga", "Olga-local-only-pass-1", false).await; // author / owner
    let alice = user_token(&http, &kc, "alice", "Alice-local-only-pass-1", false).await; // analyst
    let beth = user_token(&http, &kc, "beth", "Beth-local-only-pass-1", false).await; // other tenant
    let bob = user_token(&http, &kc, "bob", "Bob-local-only-pass-1", true).await; // MFA admin (reviewer)
    let (get, post, put) = (Method::GET, Method::POST, Method::PUT);
    let a = |p: &str| format!("{api}/api/v1/automation{p}");
    let customer = first_of(&db, "customer", "Customer November%").await;
    let invoice = first_of(&db, "invoice", "%").await;

    // The executor agent: registered by the MFA admin through the M5 route (its profile is the
    // workflow's narrow grant).
    let reg = call(&http, post.clone(), format!("{api}/api/v1/agents"), Some(&bob), &[], Some(agent_body())).await;
    assert_eq!(reg.status, StatusCode::CREATED, "{:?}", reg.body);

    // AE-001 authentication and tenant binding.
    let unauth = call(&http, get.clone(), a("/workflows"), None, &[], None).await;
    let wrong = call(&http, get.clone(), a("/workflows"), Some(&olga), &[("x-axiom-tenant", T_BETA)], None).await;
    record(
        "AE-001-authn-and-tenant",
        "no token = 401 problem+json; a tenant header naming another tenant = 403",
        unauth.status == StatusCode::UNAUTHORIZED && unauth.problem && wrong.status == StatusCode::FORBIDDEN && wrong.problem,
        format!("{} {}", unauth.status, wrong.status),
    );

    // AE-002 create (JSON and YAML); an analyst cannot; invalid definitions are 422 problem+json.
    let created = call(&http, post.clone(), a("/workflows"), Some(&olga), &[], Some(wf("health_flow", json!([lower(35)])))).await;
    let by_alice = call(&http, post.clone(), a("/workflows"), Some(&alice), &[], Some(wf("alice_flow", json!([lower(35)])))).await;
    let mut bad = wf("bad_flow", json!([lower(35)]));
    bad["steps"][0]["action_type"] = json!("drop_everything");
    let invalid = call(&http, post.clone(), a("/workflows"), Some(&olga), &[], Some(bad)).await;
    let (ys, yb) = post_yaml(&http, a("/workflows"), &olga, GATE_YAML).await;
    record(
        "AE-002-create",
        "the author creates (JSON 201, YAML 201, status draft); an analyst gets 403; an action outside the agent allowlist / ontology is 422 problem+json",
        created.status == StatusCode::CREATED
            && created.body["status"] == "draft"
            && ys == StatusCode::CREATED
            && yb["workflow_id"] == "gate_flow"
            && by_alice.status == StatusCode::FORBIDDEN
            && invalid.status == StatusCode::UNPROCESSABLE_ENTITY
            && invalid.problem,
        format!(
            "created={} {} yaml={ys} alice={} invalid={} {}",
            created.status, created.body, by_alice.status, invalid.status, invalid.body
        ),
    );

    // AE-003 certification with separation of duties.
    let sub = call(&http, post.clone(), a("/workflows/health_flow/versions/1/submit"), Some(&olga), &[], None).await;
    let self_pub = call(&http, post.clone(), a("/workflows/health_flow/versions/1/publish"), Some(&olga), &[], None).await;
    let pubd = call(&http, post.clone(), a("/workflows/health_flow/versions/1/publish"), Some(&bob), &[], None).await;
    call(&http, post.clone(), a("/workflows/gate_flow/versions/1/submit"), Some(&olga), &[], None).await;
    let pub2 = call(&http, post.clone(), a("/workflows/gate_flow/versions/1/publish"), Some(&bob), &[], None).await;
    let edit_after =
        call(&http, put.clone(), a("/workflows/health_flow/versions/1"), Some(&olga), &[], Some(wf("health_flow", json!([lower(30)]))))
            .await;
    record(
        "AE-003-certification-sod",
        "the author submits; the author cannot publish (403); a different MFA reviewer publishes (agent version pinned); a published version cannot be edited",
        sub.status == StatusCode::OK
            && self_pub.status == StatusCode::FORBIDDEN
            && self_pub.problem
            && pubd.status == StatusCode::OK
            && pubd.body["agent_version"] == 1
            && pub2.status == StatusCode::OK
            && edit_after.status.is_client_error(),
        format!(
            "sub={} self={} pub={} {} pub2={} edit={}",
            sub.status, self_pub.status, pubd.status, pubd.body, pub2.status, edit_after.status
        ),
    );

    // AE-004 hidden == missing.
    let alice_get = call(&http, get.clone(), a("/workflows/health_flow"), Some(&alice), &[], None).await;
    let beth_get = call(&http, get.clone(), a("/workflows/health_flow"), Some(&beth), &[], None).await;
    let missing = call(&http, get.clone(), a("/workflows/no_such_flow"), Some(&olga), &[], None).await;
    let alice_list = call(&http, get.clone(), a("/workflows"), Some(&alice), &[], None).await;
    record(
        "AE-004-hidden-equals-missing",
        "a workflow is invisible to a non-author role and to another tenant: the same 404 as a missing one",
        alice_get.status == StatusCode::NOT_FOUND
            && beth_get.status == StatusCode::NOT_FOUND
            && missing.status == StatusCode::NOT_FOUND
            && alice_get.body["code"] == missing.body["code"]
            && alice_list.body["items"].as_array().is_none_or(Vec::is_empty),
        format!("alice={} beth={} missing={} list={}", alice_get.status, beth_get.status, missing.status, alice_list.status),
    );

    // AE-005 simulation writes nothing; a hidden input is 404.
    let before = health(&db, &customer).await;
    let sim =
        call(&http, post.clone(), a("/workflows/health_flow/simulate"), Some(&olga), &[], Some(json!({"inputs": {"customer": customer}})))
            .await;
    let sim_hidden =
        call(&http, post.clone(), a("/workflows/health_flow/simulate"), Some(&olga), &[], Some(json!({"inputs": {"customer": invoice}})))
            .await;
    let runs_after_sim: i64 = sqlx::query_scalar("SELECT count(*) FROM axiom.automation_runs").fetch_one(&db.admin).await.unwrap();
    record(
        "AE-005-simulate",
        "simulation returns the M5 dry-run diff (would_propose), writes nothing (no run, value unchanged); a finance-marked object as input is 404",
        sim.status == StatusCode::OK
            && sim.body["steps"][0]["outcome"] == "would_propose"
            && sim.body["writes_performed"] == 0
            && health(&db, &customer).await == before
            && runs_after_sim == 0
            && sim_hidden.status == StatusCode::NOT_FOUND,
        format!("sim={} {} hidden={} runs={runs_after_sim}", sim.status, sim.body, sim_hidden.status),
    );

    // AE-006 a manual run: idempotent start, the step is an M5 draft, owner cannot approve,
    // a second MFA human approves, the M5 worker executes, the run succeeds.
    let key = [("idempotency-key", "run-key-000001")];
    let r1 =
        call(&http, post.clone(), a("/workflows/health_flow/runs"), Some(&olga), &key, Some(json!({"inputs": {"customer": customer}})))
            .await;
    let r1b =
        call(&http, post.clone(), a("/workflows/health_flow/runs"), Some(&olga), &key, Some(json!({"inputs": {"customer": customer}})))
            .await;
    let hidden_run =
        call(&http, post.clone(), a("/workflows/health_flow/runs"), Some(&olga), &[], Some(json!({"inputs": {"customer": invoice}}))).await;
    let run_id = r1.body["run_id"].as_str().unwrap_or_default().to_string();
    auto.run_until_idle(alpha, 5).await.unwrap();
    let view = call(&http, get.clone(), a(&format!("/runs/{run_id}")), Some(&olga), &[], None).await;
    let did = view.body["steps"][0]["draft_id"].as_str().unwrap_or_default().to_string();
    let olga_appr = call(
        &http,
        post.clone(),
        format!("{api}/api/v1/agents/drafts/{did}/decision"),
        Some(&olga),
        &[],
        Some(json!({"decision": "approve", "version": 1})),
    )
    .await;
    let mid = health(&db, &customer).await;
    let bob_appr = call(
        &http,
        post.clone(),
        format!("{api}/api/v1/agents/drafts/{did}/decision"),
        Some(&bob),
        &[],
        Some(json!({"decision": "approve", "version": 1})),
    )
    .await;
    m5.run_until_idle(alpha, 5).await.unwrap();
    auto.wake_waiting(alpha).await.unwrap();
    auto.run_until_idle(alpha, 5).await.unwrap();
    let done = call(&http, get.clone(), a(&format!("/runs/{run_id}")), Some(&olga), &[], None).await;
    let alice_run = call(&http, get.clone(), a(&format!("/runs/{run_id}")), Some(&alice), &[], None).await;
    let after = health(&db, &customer).await;
    record(
        "AE-006-governed-run",
        "202 then 202 with the same run for the same Idempotency-Key; hidden input 404; the step waits as an M5 draft (nothing written); the owner's approval is refused; a second MFA human approves; the M5 worker executes; the run succeeds; others get 404",
        r1.status == StatusCode::ACCEPTED
            && r1b.status == StatusCode::ACCEPTED
            && r1b.body["run_id"] == r1.body["run_id"]
            && hidden_run.status == StatusCode::NOT_FOUND
            && view.body["status"] == "waiting_for_approval"
            && mid == before
            && olga_appr.status == StatusCode::FORBIDDEN
            && bob_appr.status == StatusCode::OK
            && done.body["status"] == "succeeded"
            && done.body["steps"][0]["status"] == "succeeded"
            && after == 35
            && alice_run.status == StatusCode::NOT_FOUND,
        format!(
            "r1={} r1b={} hidden={} view={} olga={} bob={} done={} after={after} alice={}",
            r1.status, r1b.status, hidden_run.status, view.body["status"], olga_appr.status, bob_appr.status, done.body, alice_run.status
        ),
    );

    // AE-007 approval step: never by the owner/initiator; a different MFA human decides.
    let g =
        call(&http, post.clone(), a("/workflows/gate_flow/runs"), Some(&olga), &[], Some(json!({"inputs": {"customer": customer}}))).await;
    let gid = g.body["run_id"].as_str().unwrap_or_default().to_string();
    auto.run_until_idle(alpha, 5).await.unwrap();
    let gv = call(&http, get.clone(), a(&format!("/runs/{gid}")), Some(&olga), &[], None).await;
    let aid = gv.body["steps"][0]["approval_id"].as_str().unwrap_or_default().to_string();
    let olga_list = call(&http, get.clone(), a("/approvals"), Some(&olga), &[], None).await;
    let bob_list = call(&http, get.clone(), a("/approvals"), Some(&bob), &[], None).await;
    let olga_dec =
        call(&http, post.clone(), a(&format!("/approvals/{aid}/decision")), Some(&olga), &[], Some(json!({"decision": "approve"}))).await;
    let bob_dec = call(
        &http,
        post.clone(),
        a(&format!("/approvals/{aid}/decision")),
        Some(&bob),
        &[],
        Some(json!({"decision": "approve", "comment": "ok"})),
    )
    .await;
    auto.run_until_idle(alpha, 5).await.unwrap();
    let gdone = call(&http, get.clone(), a(&format!("/runs/{gid}")), Some(&olga), &[], None).await;
    let notes = call(&http, get.clone(), a("/notifications"), Some(&olga), &[], None).await;
    record(
        "AE-007-approval-step",
        "the owner does not see the approval in the queue and cannot decide it (no approval grant: 404, hidden == missing; with a grant: 403 self-approval); the MFA reviewer sees and approves it; the run succeeds and notifies the owner in-app",
        olga_list.body["items"].as_array().is_none_or(Vec::is_empty)
            && bob_list.body["items"].as_array().is_some_and(|i| i.iter().any(|x| x["id"] == aid.as_str()))
            && (olga_dec.status == StatusCode::FORBIDDEN || olga_dec.status == StatusCode::NOT_FOUND)
            && olga_dec.problem
            && bob_dec.status == StatusCode::OK
            && gdone.body["status"] == "succeeded"
            && notes.body["items"]
                .as_array()
                .is_some_and(|n| n.iter().any(|x| x["message"] == "Gate passed (synthetic)." && x["channel"] == "in_app")),
        format!(
            "olga_list={} bob_list={} olga={} bob={} done={} notes={}",
            olga_list.body, bob_list.body, olga_dec.status, bob_dec.status, gdone.body["status"], notes.body
        ),
    );

    // AE-008 kill switch: MFA admin only; while engaged no run starts.
    let ks_olga = call(
        &http,
        put.clone(),
        a("/workflows/gate_flow/kill-switch"),
        Some(&olga),
        &[],
        Some(json!({"engaged": true, "reason": "drill"})),
    )
    .await;
    let ks = call(
        &http,
        put.clone(),
        a("/workflows/gate_flow/kill-switch"),
        Some(&bob),
        &[],
        Some(json!({"engaged": true, "reason": "synthetic drill"})),
    )
    .await;
    let blocked =
        call(&http, post.clone(), a("/workflows/gate_flow/runs"), Some(&olga), &[], Some(json!({"inputs": {"customer": customer}}))).await;
    let rel = call(
        &http,
        put.clone(),
        a("/workflows/gate_flow/kill-switch"),
        Some(&bob),
        &[],
        Some(json!({"engaged": false, "reason": "drill over"})),
    )
    .await;
    let tenant_ks =
        call(&http, put.clone(), a("/kill-switch"), Some(&bob), &[], Some(json!({"engaged": true, "reason": "tenant drill"}))).await;
    let blocked2 =
        call(&http, post.clone(), a("/workflows/health_flow/runs"), Some(&olga), &[], Some(json!({"inputs": {"customer": customer}})))
            .await;
    let tenant_rel = call(&http, put.clone(), a("/kill-switch"), Some(&bob), &[], Some(json!({"engaged": false, "reason": "over"}))).await;
    record(
        "AE-008-kill-switch",
        "the author cannot flip it (403); the MFA admin engages (workflow or tenant-wide) and runs are refused with 409 workflow_stopped; release works",
        ks_olga.status == StatusCode::FORBIDDEN
            && ks.status == StatusCode::OK
            && blocked.status == StatusCode::CONFLICT
            && blocked.body["code"] == "workflow_stopped"
            && rel.status == StatusCode::OK
            && tenant_ks.status == StatusCode::OK
            && blocked2.status == StatusCode::CONFLICT
            && tenant_rel.status == StatusCode::OK,
        format!(
            "olga={} ks={} blocked={} rel={} tenant={} blocked2={}",
            ks_olga.status, ks.status, blocked.status, rel.status, tenant_ks.status, blocked2.status
        ),
    );

    // AE-009 compensation chaining: an executed step, then a rejected gate -> compensating; the
    // owner cannot compensate; the MFA reviewer restores the value.
    let comp_def = wf("comp_flow", json!([lower(20), {"name": "gate", "kind": "approval", "summary": "final check (synthetic)"}]));
    call(&http, post.clone(), a("/workflows"), Some(&olga), &[], Some(comp_def)).await;
    call(&http, post.clone(), a("/workflows/comp_flow/versions/1/submit"), Some(&olga), &[], None).await;
    call(&http, post.clone(), a("/workflows/comp_flow/versions/1/publish"), Some(&bob), &[], None).await;
    let c =
        call(&http, post.clone(), a("/workflows/comp_flow/runs"), Some(&olga), &[], Some(json!({"inputs": {"customer": customer}}))).await;
    let cid = c.body["run_id"].as_str().unwrap_or_default().to_string();
    auto.run_until_idle(alpha, 5).await.unwrap();
    let cv = call(&http, get.clone(), a(&format!("/runs/{cid}")), Some(&olga), &[], None).await;
    let cdid = cv.body["steps"][0]["draft_id"].as_str().unwrap_or_default().to_string();
    call(
        &http,
        post.clone(),
        format!("{api}/api/v1/agents/drafts/{cdid}/decision"),
        Some(&bob),
        &[],
        Some(json!({"decision": "approve", "version": 1})),
    )
    .await;
    m5.run_until_idle(alpha, 5).await.unwrap();
    auto.wake_waiting(alpha).await.unwrap();
    auto.run_until_idle(alpha, 5).await.unwrap();
    let at20 = health(&db, &customer).await;
    let cv2 = call(&http, get.clone(), a(&format!("/runs/{cid}")), Some(&olga), &[], None).await;
    let caid = cv2.body["steps"][1]["approval_id"].as_str().unwrap_or_default().to_string();
    call(
        &http,
        post.clone(),
        a(&format!("/approvals/{caid}/decision")),
        Some(&bob),
        &[],
        Some(json!({"decision": "reject", "comment": "roll back"})),
    )
    .await;
    auto.run_until_idle(alpha, 5).await.unwrap();
    let compensating = call(&http, get.clone(), a(&format!("/runs/{cid}")), Some(&olga), &[], None).await;
    let comp_olga =
        call(&http, post.clone(), a(&format!("/runs/{cid}/compensate")), Some(&olga), &[], Some(json!({"reason": "undo"}))).await;
    let comp_bob =
        call(&http, post.clone(), a(&format!("/runs/{cid}/compensate")), Some(&bob), &[], Some(json!({"reason": "synthetic rollback"})))
            .await;
    let restored = health(&db, &customer).await;
    let succeeded_comp =
        call(&http, post.clone(), a(&format!("/runs/{run_id}/compensate")), Some(&bob), &[], Some(json!({"reason": "x"}))).await;
    record(
        "AE-009-compensation",
        "after the gate is rejected the run is compensating; the owner's compensation is refused; the MFA reviewer compensates and the previous value returns; a succeeded run cannot be compensated (409)",
        at20 == 20
            && compensating.body["status"] == "compensating"
            && comp_olga.status == StatusCode::FORBIDDEN
            && comp_bob.status == StatusCode::OK
            && restored == 35
            && succeeded_comp.status == StatusCode::CONFLICT,
        format!(
            "at20={at20} status={} olga={} bob={} {} restored={restored} succ={}",
            compensating.body["status"], comp_olga.status, comp_bob.status, comp_bob.body, succeeded_comp.status
        ),
    );

    // AE-010 denials and lifecycle are audited.
    let denials: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM axiom.audit_events WHERE resource_type IN ('workflow', 'workflow_run', 'workflow_approval') AND decision = 'deny'",
    )
    .fetch_one(&db.admin)
    .await
    .unwrap_or(0);
    let lifecycle: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM axiom.audit_events WHERE resource_type IN ('workflow', 'workflow_run') AND action IN ('create', 'publish', 'start', 'complete')",
    )
    .fetch_one(&db.admin)
    .await
    .unwrap_or(0);
    let action_taken: i64 = sqlx::query_scalar("SELECT count(*) FROM axiom.outbox_events WHERE event_type = 'outcomes.action_taken'")
        .fetch_one(&db.admin)
        .await
        .unwrap_or(0);
    record(
        "AE-010-audit-and-events",
        "refused operations are audited as denials; create / publish / start / complete are audited; each executed action step emitted one outcomes.action_taken",
        denials >= 4 && lifecycle >= 6 && action_taken == 2,
        format!("denials={denials} lifecycle={lifecycle} action_taken={action_taken}"),
    );

    // AE-011 (review M1) the run's starter never decides the draft their run proposed.
    let mira = user_token(&http, &kc, "mira", "Mira-local-only-pass-1", true).await; // MFA admin + author role
    let m = call(&http, post.clone(), a("/workflows/health_flow/runs"), Some(&mira), &[], Some(json!({"inputs": {"customer": customer}})))
        .await;
    let mid_run = m.body["run_id"].as_str().unwrap_or_default().to_string();
    auto.run_until_idle(alpha, 5).await.unwrap();
    let mv = call(&http, get.clone(), a(&format!("/runs/{mid_run}")), Some(&mira), &[], None).await;
    let mdid = mv.body["steps"][0]["draft_id"].as_str().unwrap_or_default().to_string();
    let decide = |who: String, dec: &'static str| {
        let (http, url) = (http.clone(), format!("{api}/api/v1/agents/drafts/{mdid}/decision"));
        async move { call(&http, Method::POST, url, Some(&who), &[], Some(json!({"decision": dec, "version": 1}))).await }
    };
    let by_starter = decide(mira.clone(), "approve").await;
    let reject_starter = decide(mira.clone(), "reject").await;
    let by_bob = decide(bob.clone(), "approve").await;
    m5.run_until_idle(alpha, 5).await.unwrap();
    auto.wake_waiting(alpha).await.unwrap();
    auto.run_until_idle(alpha, 5).await.unwrap();
    let mdone = call(&http, get.clone(), a(&format!("/runs/{mid_run}")), Some(&mira), &[], None).await;
    record(
        "AE-011-starter-cannot-decide",
        "a non-owner MFA reviewer who started the run gets 403 problem+json approving or rejecting its draft (API check + DB guard); a different MFA human approves and the run succeeds",
        m.status == StatusCode::ACCEPTED
            && by_starter.status == StatusCode::FORBIDDEN
            && by_starter.problem
            && reject_starter.status == StatusCode::FORBIDDEN
            && by_bob.status == StatusCode::OK
            && mdone.body["status"] == "succeeded",
        format!(
            "start={} starter={} {} reject={} bob={} {} done={}",
            m.status, by_starter.status, by_starter.body, reject_starter.status, by_bob.status, by_bob.body, mdone.body["status"]
        ),
    );

    // AE-012 (review M2) a reader cannot infer a field redacted for them: simulate and start give
    // the same answers whatever the hidden value, the run's outcome is withheld from them, the
    // owner sees everything; simulations are audited and rate-limited; key reuse is 409.
    let sid = user_token(&http, &kc, "sid", "Sid-local-only-pass-1", false).await; // data steward (bank_account redacted)
    sqlx::query("UPDATE axiom.entities SET properties = properties || '{\"bank_account\": 7}'::jsonb WHERE id = $1::uuid")
        .bind(&customer)
        .execute(&db.admin)
        .await
        .unwrap();
    for (id, cond) in
        [("probe_lo", "inputs.customer.properties.bank_account > 5"), ("probe_hi", "inputs.customer.properties.bank_account > 9")]
    {
        let mut d =
            wf(id, json!([{"name": "tell", "kind": "notify", "recipients": ["owner", "initiator"], "message": "probe (synthetic)"}]));
        d["condition"] = json!(cond);
        call(&http, post.clone(), a("/workflows"), Some(&olga), &[], Some(d)).await;
        call(&http, post.clone(), a(&format!("/workflows/{id}/versions/1/submit")), Some(&olga), &[], None).await;
        call(&http, post.clone(), a(&format!("/workflows/{id}/versions/1/publish")), Some(&bob), &[], None).await;
    }
    let body = json!({"inputs": {"customer": customer}});
    let s_lo = call(&http, post.clone(), a("/workflows/probe_lo/simulate"), Some(&sid), &[], Some(body.clone())).await;
    let s_hi = call(&http, post.clone(), a("/workflows/probe_hi/simulate"), Some(&sid), &[], Some(body.clone())).await;
    let o_lo = call(&http, post.clone(), a("/workflows/probe_lo/simulate"), Some(&olga), &[], Some(body.clone())).await;
    let o_hi = call(&http, post.clone(), a("/workflows/probe_hi/simulate"), Some(&olga), &[], Some(body.clone())).await;
    let shape = |r: &Resp| {
        (r.status, r.body["result"].clone(), r.body["condition_holds"].clone(), r.body["steps"].clone(), r.body["withheld"].clone())
    };
    let st_lo = call(&http, post.clone(), a("/workflows/probe_lo/runs"), Some(&sid), &[], Some(body.clone())).await;
    let st_hi = call(&http, post.clone(), a("/workflows/probe_hi/runs"), Some(&sid), &[], Some(body.clone())).await;
    auto.run_until_idle(alpha, 10).await.unwrap();
    let (rl, rh) =
        (st_lo.body["run_id"].as_str().unwrap_or_default().to_string(), st_hi.body["run_id"].as_str().unwrap_or_default().to_string());
    let g_lo = call(&http, get.clone(), a(&format!("/runs/{rl}")), Some(&sid), &[], None).await;
    let g_hi = call(&http, get.clone(), a(&format!("/runs/{rh}")), Some(&sid), &[], None).await;
    let og_lo = call(&http, get.clone(), a(&format!("/runs/{rl}")), Some(&olga), &[], None).await;
    let og_hi = call(&http, get.clone(), a(&format!("/runs/{rh}")), Some(&olga), &[], None).await;
    let sid_cancelled = call(&http, get.clone(), a("/runs?status=cancelled"), Some(&sid), &[], None).await;
    let vis = |r: &Resp| {
        (
            r.status,
            r.body["status"].clone(),
            r.body["steps"].clone(),
            r.body.get("outcome").cloned(),
            r.body["outcome_withheld"].is_string(),
        )
    };
    let other_customer: Uuid = sqlx::query_scalar(
        "SELECT e.id FROM axiom.entities e JOIN axiom.object_types t ON t.tenant_id = e.tenant_id AND t.id = e.object_type_id
         WHERE e.tenant_id = $1::uuid AND t.api_name = 'customer' AND e.id <> $2::uuid ORDER BY e.id LIMIT 1",
    )
    .bind(T_ALPHA)
    .bind(&customer)
    .fetch_one(&db.admin)
    .await
    .unwrap();
    let reuse = call(
        &http,
        post.clone(),
        a("/workflows/health_flow/runs"),
        Some(&olga),
        &key,
        Some(json!({"inputs": {"customer": other_customer}})),
    )
    .await;
    let mut limited = None;
    for i in 0..40 {
        let r = call(&http, post.clone(), a("/workflows/probe_lo/simulate"), Some(&sid), &[], Some(body.clone())).await;
        if r.status == StatusCode::TOO_MANY_REQUESTS {
            limited = Some((i, r.body["code"].clone()));
            break;
        }
    }
    let sim_audit: i64 =
        sqlx::query_scalar("SELECT count(*) FROM axiom.audit_events WHERE resource_type = 'workflow' AND action = 'simulate'")
            .fetch_one(&db.admin)
            .await
            .unwrap_or(0);
    let sim_log: i64 = sqlx::query_scalar("SELECT count(*) FROM axiom.automation_simulations").fetch_one(&db.admin).await.unwrap_or(0);
    record(
        "AE-012-no-inference-of-hidden-fields",
        "with bank_account redacted for the reader: both simulations answer 200 withheld (no condition, no steps) and are identical; both starts are 202 with a run id; both runs read as accepted with the outcome withheld and are not selected by a status filter; the owner sees true/false, succeeded/cancelled; Idempotency-Key reuse with another body is 409; simulations are logged + audited and the reader is rate-limited (429)",
        shape(&s_lo) == shape(&s_hi)
            && s_lo.status == StatusCode::OK
            && s_lo.body["result"] == "withheld"
            && s_lo.body["condition_holds"].is_null()
            && o_lo.body["condition_holds"] == true
            && o_hi.body["condition_holds"] == false
            && st_lo.status == StatusCode::ACCEPTED
            && st_hi.status == StatusCode::ACCEPTED
            && st_lo.body["status"] == st_hi.body["status"]
            && vis(&g_lo) == vis(&g_hi)
            && g_lo.body["status"] == "accepted"
            && g_lo.body["outcome_withheld"].is_string()
            && og_lo.body["status"] == "succeeded"
            && og_hi.body["status"] == "cancelled"
            && og_hi.body["outcome"] == "condition_false"
            && sid_cancelled.body["items"].as_array().is_some_and(|i| !i.iter().any(|x| x["id"] == rh.as_str()))
            && reuse.status == StatusCode::CONFLICT
            && reuse.body["code"] == "idempotency_key_reused"
            && limited.as_ref().is_some_and(|(_, c)| c == "rate_limited")
            && sim_audit >= 30
            && sim_log >= 30,
        format!(
            "s_lo={} {} s_hi={} {} o_lo={} o_hi={} st={} {} g_lo={} g_hi={} og={} {} cancelled={} reuse={} {} limited={limited:?} audit={sim_audit} log={sim_log}",
            s_lo.status,
            s_lo.body,
            s_hi.status,
            s_hi.body,
            o_lo.body["condition_holds"],
            o_hi.body["condition_holds"],
            st_lo.status,
            st_hi.status,
            g_lo.body,
            g_hi.body,
            og_lo.body["status"],
            og_hi.body["status"],
            sid_cancelled.body,
            reuse.status,
            reuse.body
        ),
    );

    // AE-013 (review M3) owner authority freshness: an attestation older than 24 h (or followed by
    // a session revocation of the owner) stops runs until the owner re-attests with MFA.
    let mflow = wf("mira_flow", json!([{"name": "tell", "kind": "notify", "recipients": ["owner"], "message": "fresh (synthetic)"}]));
    let mc = call(&http, post.clone(), a("/workflows"), Some(&mira), &[], Some(mflow)).await;
    let mira_sub = mc.body["owner"].as_str().unwrap_or_default().to_string();
    call(&http, post.clone(), a("/workflows/mira_flow/versions/1/submit"), Some(&mira), &[], None).await;
    let mp = call(&http, post.clone(), a("/workflows/mira_flow/versions/1/publish"), Some(&bob), &[], None).await;
    let mut c = db.admin.begin().await.unwrap();
    sqlx::query("SET LOCAL session_replication_role = replica").execute(&mut *c).await.unwrap();
    sqlx::query("UPDATE axiom.automation_owner_attestations SET attested_at = now() - interval '25 hours' WHERE workflow_id = 'mira_flow'")
        .execute(&mut *c)
        .await
        .unwrap();
    c.commit().await.unwrap();
    let stale = call(&http, post.clone(), a("/workflows/mira_flow/runs"), Some(&mira), &[], Some(body.clone())).await;
    let stale_view = call(&http, get.clone(), a("/workflows/mira_flow"), Some(&mira), &[], None).await;
    let olga_attest = call(&http, post.clone(), a("/workflows/health_flow/attest"), Some(&olga), &[], None).await;
    let bob_attest = call(&http, post.clone(), a("/workflows/mira_flow/attest"), Some(&bob), &[], None).await;
    let mira_attest = call(&http, post.clone(), a("/workflows/mira_flow/attest"), Some(&mira), &[], None).await;
    let fresh = call(&http, post.clone(), a("/workflows/mira_flow/runs"), Some(&mira), &[], Some(body.clone())).await;
    let revoke = "SELECT axiom.record_session_revocation('https://idp.example.test/realms/axiom', NULL, $1, 'logout-ae013', clock_timestamp(), 3600)";
    sqlx::query(revoke).bind(&mira_sub).execute(&db.admin).await.unwrap();
    let revoked = call(&http, post.clone(), a("/workflows/mira_flow/runs"), Some(&mira), &[], Some(body.clone())).await;
    let mira_attest2 = call(&http, post.clone(), a("/workflows/mira_flow/attest"), Some(&mira), &[], None).await;
    let again = call(&http, post.clone(), a("/workflows/mira_flow/runs"), Some(&mira), &[], Some(body.clone())).await;
    record(
        "AE-013-owner-attestation",
        "after 24 h the owner's attestation is stale: start is 409 owner_attestation_required and the workflow shows fresh=false; only the owner with MFA re-attests (olga without MFA 403, bob not owner 403); after it runs start (202); a session revocation of the owner stops runs again until the next attestation",
        mp.status == StatusCode::OK
            && stale.status == StatusCode::CONFLICT
            && stale.body["code"] == "owner_attestation_required"
            && stale_view.body["owner_attestation"]["fresh"] == false
            && olga_attest.status == StatusCode::FORBIDDEN
            && bob_attest.status.is_client_error()
            && mira_attest.status == StatusCode::OK
            && fresh.status == StatusCode::ACCEPTED
            && revoked.status == StatusCode::CONFLICT
            && mira_attest2.status == StatusCode::OK
            && again.status == StatusCode::ACCEPTED,
        format!(
            "pub={} stale={} {} view={} olga={} bob={} mira={} fresh={} revoked={} {} mira2={} again={}",
            mp.status,
            stale.status,
            stale.body,
            stale_view.body["owner_attestation"],
            olga_attest.status,
            bob_attest.status,
            mira_attest.status,
            fresh.status,
            revoked.status,
            revoked.body,
            mira_attest2.status,
            again.status
        ),
    );

    // AE-014 (M0.4, follow-up F1) durable owner status: an MFA administrator offboards the owner;
    // starts answer 409 owner_disabled, pending runs FAIL (outcome owner_disabled, not paused);
    // non-admins and the subject itself are refused; re-activation restores starts.
    let ps = format!("{api}/api/v1/admin/principals/{mira_sub}/status");
    let off = json!({"status": "offboarded", "reason": "synthetic offboarding (AE-014)"});
    let olga_off = call(&http, put.clone(), ps.clone(), Some(&olga), &[], Some(off.clone())).await;
    let mira_self = call(&http, put.clone(), ps.clone(), Some(&mira), &[], Some(json!({"status": "active", "reason": "self"}))).await;
    let bob_off = call(&http, put.clone(), ps.clone(), Some(&bob), &[], Some(off.clone())).await;
    let bob_get = call(&http, get.clone(), ps.clone(), Some(&bob), &[], None).await;
    let disabled_start = call(&http, post.clone(), a("/workflows/mira_flow/runs"), Some(&mira), &[], Some(body.clone())).await;
    auto.run_until_idle(alpha, 20).await.unwrap();
    let outcomes: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT status, outcome FROM axiom.automation_runs WHERE workflow_id = 'mira_flow' AND status NOT IN ('succeeded', 'cancelled')",
    )
    .fetch_all(&db.admin)
    .await
    .unwrap();
    let bob_on =
        call(&http, put.clone(), ps.clone(), Some(&bob), &[], Some(json!({"status": "active", "reason": "synthetic re-activation"}))).await;
    let restored = call(&http, post.clone(), a("/workflows/mira_flow/runs"), Some(&mira), &[], Some(body.clone())).await;
    record(
        "AE-014-owner-offboarded",
        "offboarding by an MFA admin (olga 403, self 403) makes starts 409 owner_disabled and pending runs fail with outcome owner_disabled; status is readable by the admin; re-activation restores starts (202)",
        olga_off.status == StatusCode::FORBIDDEN
            && mira_self.status == StatusCode::FORBIDDEN
            && bob_off.status == StatusCode::OK
            && bob_get.body["status"] == "offboarded"
            && disabled_start.status == StatusCode::CONFLICT
            && disabled_start.body["code"] == "owner_disabled"
            && !outcomes.is_empty()
            && outcomes.iter().all(|(st, o)| st == "failed" && o.as_deref() == Some("owner_disabled"))
            && bob_on.status == StatusCode::OK
            && restored.status == StatusCode::ACCEPTED,
        format!(
            "olga={} self={} bob={} {} get={} start={} {} runs={outcomes:?} on={} restored={}",
            olga_off.status,
            mira_self.status,
            bob_off.status,
            bob_off.body,
            bob_get.body,
            disabled_start.status,
            disabled_start.body,
            bob_on.status,
            restored.status
        ),
    );
}
