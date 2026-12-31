//! HTTP-level tests of the M7b routes against REAL PostgreSQL 18 and REAL Keycloak (MFA via TOTP
//! for the reviewer): reconciliation rules (both-sides authorship), golden CRM-vs-billing findings
//! (FACT, evidence from both sides, union markings), hidden == missing for rules, runs and
//! records (no count leak), stored runs shown only to readers who cover them, fix proposals as M5
//! drafts approved by a SECOND MFA human (never the proposer), scheduled read-only discovery with
//! drift and feed items, dry-run migration plans (never executed), problem+json and audit.
//! Synthetic data only.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../../agents/tests/support/script.rs"]
mod support;

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use axiom_agents::planner::ModelClient;
use axiom_agents::policy::agent_grants;
use axiom_agents::tools::{ONTOLOGY_GET, ONTOLOGY_SEARCH, PROPOSE_ACTION};
use axiom_agents_store_pg::worker::Worker;
use axiom_api::{AppState, RateLimits, serve};
use axiom_authorization::{Classification, Enforcer, default_policy};
use axiom_connector_sdk::connector::{Connector, ObjectRef, ReadRequest, Record};
use axiom_connector_sdk::pagination::Page;
use axiom_connector_sdk::schema::{FieldSchema, ObjectKind, ObjectSchema};
use axiom_connector_sdk::{ConnectorError, ConnectorManifest};
use axiom_evidence::Evidence;
use axiom_identity::{InMemoryRevocations, RemoteJwks, TokenValidator, ValidatorConfig};
use axiom_ontology::model::{ActionRule, ActionType, DataType, ObjectType, PropertyDef, ValueSource};
use axiom_ontology_store_pg::store as ostore;
use axiom_ontology_store_pg::usecase;
use axiom_reconcile::policy::reconcile_grants;
use axiom_reconcile_store_pg::discovery::{ConnectionLabels, ConnectorProvider, DiscoveryRunner, SourceRow};
use axiom_tenancy::{ActorType, BoundPrincipal, TenantContext, TenantId, TenantTx};
use axiom_testkit::TestDb;
use hmac::{Hmac, Mac};
use reqwest::{Client, Method, StatusCode, Url};
use serde_json::{Value, json};
use sha2::Sha256;
use uuid::Uuid;

const SUITE: &str = "reconcile-api-e2e";
const CONTROLS: &[&str] =
    &["DIRECTIVE-M7-AUTOMATION", "SOC2-CC6.1", "SOC2-CC6.3", "SOC2-CC7.2", "SOC2-CC8.1", "ISO27001-A.5.15", "ISO27001-A.8.2", "OWASP-A01"];
const REALM: &str = "axiom-reconcileapitest";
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
    realm["displayName"] = json!("Axiom reconcile API e2e test realm (CI ONLY, synthetic users)");
    if let Some(o) = realm.as_object_mut() {
        o.remove("identityProviders");
        o.remove("identityProviderMappers");
    }
    // fern / finn: ontology admins (rule authors) holding finance + legal / finance only.
    if let Some(g) = realm["groups"].as_array_mut().and_then(|gs| gs.iter_mut().find(|g| g["name"] == "axiom-markings")) {
        g["subGroups"].as_array_mut().unwrap().push(json!({"name": "legal"}));
    }
    let olga = realm["users"].as_array().unwrap().iter().find(|u| u["username"] == "olga").cloned().unwrap();
    for (name, pw, groups) in [
        ("fern", "Fern-local-only-pass-1", json!(["/tenant-alpha", "/axiom-markings/finance", "/axiom-markings/legal"])),
        ("finn", "Finn-local-only-pass-1", json!(["/tenant-alpha", "/axiom-markings/finance"])),
    ] {
        let mut u = olga.clone();
        u["username"] = json!(name);
        u["email"] = json!(format!("{name}@axiom.test"));
        u["firstName"] = json!(name);
        u["groups"] = groups;
        u["credentials"] = json!([{"type": "password", "value": pw, "temporary": false}]);
        realm["users"].as_array_mut().unwrap().push(u);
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
        p.roles.extend(reconcile_grants("ontology_admin", "analyst"));
        p.roles.extend(axiom_catalog::policy::steward_grants("ontology_admin"));
        e.bootstrap_policy(p).unwrap();
    }
    e
}

fn tctx(actor: &str, kind: ActorType) -> TenantContext {
    TenantContext::new(TenantId::from_uuid(Uuid::parse_str(T_ALPHA).unwrap()), actor, kind, "corr-reconcile-e2e")
}

async fn ent(tx: &mut TenantTx, src: &str, ext: &str, props: Value, class: &str, marks: &[&str]) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO axiom.entities (object_type_id, classification, markings, properties, external_source, external_id, synthetic)
         VALUES ((SELECT id FROM axiom.object_types WHERE api_name = 'service_contract' ORDER BY version DESC LIMIT 1), $1, $2, $3, $4, $5, true)
         RETURNING id",
    )
    .bind(class)
    .bind(marks.iter().map(|m| m.to_string()).collect::<Vec<_>>())
    .bind(props)
    .bind(src)
    .bind(ext)
    .fetch_one(tx.conn())
    .await
    .unwrap()
}

/// Ontology: the synthetic use case plus `service_contract` and the fix action `set_contract_total`.
/// Data: CRM (unmarked) vs billing (finance; C-002's invoice also legal).
async fn seed(db: &TestDb) -> Uuid {
    let mut tx = db.begin(&tctx("seed", ActorType::Service)).await.unwrap();
    usecase::seed(tx.conn(), "seed").await.unwrap();
    let mut d = usecase::definition();
    let t: ObjectType = serde_json::from_value(json!({
        "api_name": "service_contract", "display_name": "Service contract (synthetic)",
        "properties": serde_json::to_value(vec![prop("contract_no", DataType::String, true), prop("total", DataType::Decimal, false), prop("currency", DataType::String, false)]).unwrap()
    }))
    .unwrap();
    d.object_types.push(t);
    d.action_types.push(ActionType {
        api_name: "set_contract_total".into(),
        display_name: "Set a contract total".into(),
        target: "service_contract".into(),
        parameters: vec![
            prop("contract", DataType::ObjectRef { object_type: "service_contract".into() }, true),
            prop("new_total", DataType::Decimal, true),
            prop("reason", DataType::String, true),
        ],
        requires_approval: true,
        rules: vec![ActionRule::ModifyObject {
            object: "contract".into(),
            set: [("total".to_string(), ValueSource::FromParameter("new_total".into()))].into_iter().collect(),
        }],
        ..ActionType::default()
    });
    let v = ostore::save_draft(tx.conn(), &d, "seed").await.unwrap();
    ostore::publish(tx.conn(), v, "seed").await.unwrap();
    tx.commit().await.unwrap();
    let mut tx =
        db.tdb.begin_as(&tctx("seed-svc", ActorType::Service), &BoundPrincipal::new("seed-svc", ActorType::Service, false)).await.unwrap();
    let mut c002 = Uuid::nil();
    for (no, total, cur) in [
        ("C-001", json!(1000), "EUR"),
        ("C-002", json!(2500), "EUR"),
        ("C-003", json!(400), "EUR"),
        ("C-004", json!(999.99), "EUR"),
        ("C-005", json!(120), "EUR"),
    ] {
        let id =
            ent(&mut tx, "crm", &format!("crm-{no}"), json!({"contract_no": no, "total": total, "currency": cur}), "internal", &[]).await;
        if no == "C-002" {
            c002 = id;
        }
    }
    for (no, total, cur, marks) in [
        ("C-001", json!("1000.00"), "EUR", vec!["finance"]),
        ("C-002", json!(2400.5), "EUR", vec!["finance", "legal"]),
        ("C-003", json!(400), "USD", vec!["finance"]),
        ("C-004", json!(1000.0), "EUR", vec!["finance"]),
        ("C-007", json!(310), "EUR", vec!["finance"]),
    ] {
        ent(&mut tx, "billing", &format!("inv-{no}"), json!({"contract_no": no, "total": total, "currency": cur}), "confidential", &marks)
            .await;
    }
    tx.commit().await.unwrap();
    c002
}

async fn total_of(db: &TestDb, id: Uuid) -> Value {
    let v: Value = sqlx::query_scalar("SELECT properties FROM axiom.entities WHERE id = $1").bind(id).fetch_one(&db.admin).await.unwrap();
    v["total"].clone()
}

const RULE: &str = r#"{
  "schema": "axiom.reconcile/v1", "id": "contract_totals", "name": "CRM contract totals vs billing (synthetic)",
  "object_type": "service_contract",
  "left": {"source_system": "crm", "label": "CRM"},
  "right": {"source_system": "billing", "label": "Billing", "markings": ["finance"], "classification": "confidential"},
  "keys": [{"left": "contract_no", "right": "contract_no", "normalize": "trim_lower"}],
  "compare": [
    {"left": "total", "right": "total", "how": {"kind": "number", "abs_tolerance": 0.05}},
    {"left": "currency", "right": "currency", "how": {"kind": "text", "case_insensitive": true}}
  ],
  "fix": {"executor_agent": "recon-fixer", "action_type": "set_contract_total",
          "parameters": {"contract": {"$ref": "left.id"}, "new_total": {"$ref": "right.properties.total"}, "reason": "billing is authoritative (synthetic)"}}
}"#;

/// A rule over unmarked sides that any author can see, requesting the SAME id as `RULE`.
const RULE_OPEN: &str = r#"{
  "schema": "axiom.reconcile/v1", "id": "contract_totals", "name": "Open comparison (synthetic)", "object_type": "service_contract",
  "left": {"source_system": "crm"}, "right": {"source_system": "crm_backup"},
  "keys": [{"left": "contract_no", "right": "contract_no"}],
  "compare": [{"left": "total", "right": "total", "how": {"kind": "number", "abs_tolerance": 0.05}}]
}"#;

/// Catalog sources (M3) for the explicit-link checks.
async fn seed_catalog(db: &TestDb, pg: &str) {
    let mut tx =
        db.tdb.begin_as(&tctx("seed-svc", ActorType::Service), &BoundPrincipal::new("seed-svc", ActorType::Service, false)).await.unwrap();
    for (name, connector, class) in [
        ("finance_wh", "other_connector", Classification::Internal),
        ("secret_cat", pg, Classification::Restricted),
        ("pg_cat", pg, Classification::Confidential),
    ] {
        axiom_catalog_store_pg::assets::create_source(
            tx.conn(),
            &axiom_catalog::model::NewSource {
                name: name.into(),
                source_system: "postgres".into(),
                description: None,
                connector_id: Some(connector.into()),
                classification: class,
            },
            "seed-svc",
        )
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();
}

const RULE_YAML: &str = r#"
schema: axiom.reconcile/v1
id: contract_currency
name: CRM vs billing currency (synthetic)
object_type: service_contract
left: {source_system: crm}
right: {source_system: billing, markings: [finance], classification: confidential}
keys:
  - {left: contract_no, right: contract_no, normalize: trim_lower}
compare:
  - {left: currency, right: currency, how: {kind: text, case_insensitive: true}}
"#;

#[derive(Debug)]
struct Synthetic {
    manifest: ConnectorManifest,
    objects: Mutex<Vec<ObjectSchema>>,
}

#[async_trait]
impl Connector for Synthetic {
    fn manifest(&self) -> &ConnectorManifest {
        &self.manifest
    }
    async fn discover_objects(&self) -> Result<Vec<ObjectRef>, ConnectorError> {
        Ok(self.objects.lock().unwrap().iter().map(|o| ObjectRef { name: o.name.clone(), label: None, kind: o.kind }).collect())
    }
    async fn describe_object(&self, object: &str) -> Result<ObjectSchema, ConnectorError> {
        self.objects.lock().unwrap().iter().find(|o| o.name == object).cloned().ok_or_else(|| ConnectorError::Unsupported(object.into()))
    }
    async fn read_page(&self, _: &ReadRequest) -> Result<Page<Record>, ConnectorError> {
        Err(ConnectorError::Unsupported("never called by discovery".into()))
    }
}

struct Provider(Arc<Synthetic>);

impl ConnectorProvider for Provider {
    fn connector(&self, _: Uuid, _: &SourceRow) -> Option<Arc<dyn Connector>> {
        Some(self.0.clone() as Arc<dyn Connector>)
    }
    fn labels(&self, _: Uuid, _: &SourceRow) -> Option<ConnectionLabels> {
        Some(ConnectionLabels { classification: Classification::Public, markings: Default::default() })
    }
}

fn obj(name: &str, fields: &[(&str, &str)]) -> ObjectSchema {
    ObjectSchema {
        name: name.into(),
        label: None,
        kind: ObjectKind::Custom,
        primary_key: vec!["Id".into()],
        cursor_field: None,
        fields: fields
            .iter()
            .map(|(n, t)| FieldSchema {
                name: (*n).into(),
                label: None,
                data_type: (*t).into(),
                nullable: true,
                custom: false,
                references: vec![],
            })
            .collect(),
        relationships: vec![],
        vendor_metadata: Value::Null,
    }
}

fn kinds(findings: &Value) -> Vec<(String, String)> {
    findings
        .as_array()
        .map(|a| {
            a.iter().map(|f| (f["match_key"].as_str().unwrap_or("").to_string(), f["kind"].as_str().unwrap_or("").to_string())).collect()
        })
        .unwrap_or_default()
}

fn mentions_hidden(v: &Value) -> bool {
    v.to_string().to_lowercase().contains("hidden")
}

#[tokio::test]
async fn reconcile_api_end_to_end() {
    let Ok(kc) = std::env::var("AXIOM_TEST_KEYCLOAK_URL") else {
        Evidence::new(SUITE, "RE-000-keycloak").controls(CONTROLS).dependency_missing("AXIOM_TEST_KEYCLOAK_URL not set");
        return;
    };
    if std::env::var("AXIOM_TEST_KEYCLOAK_ADMIN_PASSWORD").is_err() {
        Evidence::new(SUITE, "RE-000-keycloak-admin").controls(CONTROLS).dependency_missing("AXIOM_TEST_KEYCLOAK_ADMIN_PASSWORD not set");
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
    let c002 = seed(&db).await;
    let e = enforcer();
    let api = start(&db, &kc, e.clone()).await;
    let alpha = Uuid::parse_str(T_ALPHA).unwrap();
    let (gw, _) = support::scripted_gateway(&[alpha], vec![]);
    let model: Arc<dyn ModelClient> = Arc::new(gw);
    let m5 = Worker::new(db.tdb.clone(), e.clone(), model, "e2e-m5");

    let fern = user_token(&http, &kc, "fern", "Fern-local-only-pass-1", false).await; // author: finance + legal
    let finn = user_token(&http, &kc, "finn", "Finn-local-only-pass-1", false).await; // author: finance only
    let olga = user_token(&http, &kc, "olga", "Olga-local-only-pass-1", false).await; // author: no markings
    let alice = user_token(&http, &kc, "alice", "Alice-local-only-pass-1", false).await; // analyst
    let beth = user_token(&http, &kc, "beth", "Beth-local-only-pass-1", false).await; // other tenant
    let bob = user_token(&http, &kc, "bob", "Bob-local-only-pass-1", true).await; // MFA admin (reviewer)
    let (get, post, put) = (Method::GET, Method::POST, Method::PUT);
    let r = |p: &str| format!("{api}/api/v1/reconcile{p}");

    // RE-001 authentication and tenant binding.
    let unauth = call(&http, get.clone(), r("/rules"), None, &[], None).await;
    let wrong = call(&http, get.clone(), r("/rules"), Some(&fern), &[("x-axiom-tenant", T_BETA)], None).await;
    record(
        "RE-001-authn-and-tenant",
        "no token = 401 problem+json; a tenant header naming another tenant = 403 problem+json",
        unauth.status == StatusCode::UNAUTHORIZED && unauth.problem && wrong.status == StatusCode::FORBIDDEN && wrong.problem,
        format!("{} {}", unauth.status, wrong.status),
    );

    // RE-002 authorship: only an author who can see BOTH sides creates a rule.
    let rule: Value = serde_json::from_str(RULE).unwrap();
    let by_olga = call(&http, post.clone(), r("/rules"), Some(&olga), &[], Some(rule.clone())).await;
    let by_alice = call(&http, post.clone(), r("/rules"), Some(&alice), &[], Some(rule.clone())).await;
    let mut bad = rule.clone();
    bad["webhook"] = json!("https://example.invalid/hook");
    let invalid = call(&http, post.clone(), r("/rules"), Some(&fern), &[], Some(bad)).await;
    let created = call(&http, post.clone(), r("/rules"), Some(&fern), &[], Some(rule.clone())).await;
    let yaml =
        http.post(r("/rules")).bearer_auth(&fern).header("content-type", "application/yaml").body(RULE_YAML).send().await.unwrap().status();
    // Rule ids are generated by the server: the requested id is only a readable prefix.
    let rid = created.body["rule_id"].as_str().unwrap_or_default().to_string();
    record(
        "RE-002-authorship",
        "an author without the billing side's marking gets 403; an analyst 403; unknown members 422 problem+json; the author seeing both sides 201 (JSON) and 201 (YAML)",
        by_olga.status == StatusCode::FORBIDDEN
            && by_olga.problem
            && by_alice.status == StatusCode::FORBIDDEN
            && invalid.status == StatusCode::UNPROCESSABLE_ENTITY
            && invalid.problem
            && created.status == StatusCode::CREATED
            && created.body["version"] == 1
            && created.body["markings"] == json!(["finance"])
            && rid.starts_with("contract_totals_")
            && rid.len() == "contract_totals_".len() + 16
            && yaml == StatusCode::CREATED,
        format!(
            "olga={} alice={} invalid={} created={} {} yaml={yaml}",
            by_olga.status, by_alice.status, invalid.status, created.status, created.body
        ),
    );

    // RE-003 hidden == missing for rules.
    let olga_get = call(&http, get.clone(), r(&format!("/rules/{rid}")), Some(&olga), &[], None).await;
    let beth_get = call(&http, get.clone(), r(&format!("/rules/{rid}")), Some(&beth), &[], None).await;
    let missing = call(&http, get.clone(), r("/rules/no_such_rule"), Some(&fern), &[], None).await;
    let olga_list = call(&http, get.clone(), r("/rules"), Some(&olga), &[], None).await;
    let olga_run = call(&http, post.clone(), r(&format!("/rules/{rid}/runs")), Some(&olga), &[], None).await;
    record(
        "RE-003-hidden-equals-missing",
        "a rule over a side the caller cannot see, another tenant's rule and a missing rule are the same 404; the list is empty; running it is 404",
        olga_get.status == StatusCode::NOT_FOUND
            && beth_get.status == StatusCode::NOT_FOUND
            && missing.status == StatusCode::NOT_FOUND
            && olga_get.body["code"] == missing.body["code"]
            && olga_get.body["detail"] == missing.body["detail"]
            && olga_list.body["items"].as_array().is_some_and(Vec::is_empty)
            && olga_run.status == StatusCode::NOT_FOUND,
        format!(
            "olga={} beth={} missing={} list={} run={}",
            olga_get.status, beth_get.status, missing.status, olga_list.body, olga_run.status
        ),
    );

    // RE-004 golden findings for a reader of both sides.
    let run = call(&http, post.clone(), r(&format!("/rules/{rid}/runs")), Some(&fern), &[], None).await;
    let run_id = run.body["run_id"].as_str().unwrap_or_default().to_string();
    let golden = vec![
        ("c-002".to_string(), "field_mismatch".to_string()),
        ("c-003".to_string(), "field_mismatch".to_string()),
        ("c-005".to_string(), "missing_in_right".to_string()),
        ("c-007".to_string(), "missing_in_left".to_string()),
    ];
    let f0 = &run.body["findings"][0];
    record(
        "RE-004-golden-findings",
        "201; findings c-002 total mismatch, c-003 currency mismatch, c-005 missing in billing, c-007 missing in CRM; 2 matched (C-004 within tolerance 0.05); FACT with evidence from both sides; markings include finance (union)",
        run.status == StatusCode::CREATED
            && kinds(&run.body["findings"]) == golden
            && run.body["counts"]["matched"] == 2
            && run.body["counts"]["field_mismatch"] == 2
            && f0["label"] == "FACT"
            && f0["evidence"].as_array().is_some_and(|e| e.len() == 2)
            && f0["diffs"][0]["name"] == "total"
            && f0["markings"].as_array().is_some_and(|m| m.contains(&json!("finance")) && m.contains(&json!("legal"))),
        format!("{} {}", run.status, run.body),
    );

    // RE-005 a reader who cannot see every compared record never sees the stored run (not even
    // its counts); running the rule themselves treats the hidden invoice exactly as absent.
    let finn_run = call(&http, get.clone(), r(&format!("/runs/{run_id}")), Some(&finn), &[], None).await;
    let finn_findings = call(&http, get.clone(), r(&format!("/runs/{run_id}/findings")), Some(&finn), &[], None).await;
    let no_run = call(&http, get.clone(), r(&format!("/runs/{}", Uuid::now_v7())), Some(&finn), &[], None).await;
    let finn_own = call(&http, post.clone(), r(&format!("/rules/{rid}/runs")), Some(&finn), &[], None).await;
    let fern_view = call(&http, get.clone(), r(&format!("/runs/{run_id}")), Some(&fern), &[], None).await;
    record(
        "RE-005-no-count-leak",
        "finn (no legal marking) gets the same 404 for fern's run as for a missing run; finn's own run shows c-002 as missing in billing (hidden == missing), 1 mismatch, and never mentions hidden data; fern still reads her run",
        finn_run.status == StatusCode::NOT_FOUND
            && finn_findings.status == StatusCode::NOT_FOUND
            && finn_run.body["detail"] == no_run.body["detail"]
            && finn_own.status == StatusCode::CREATED
            && kinds(&finn_own.body["findings"]).first() == Some(&("c-002".to_string(), "missing_in_right".to_string()))
            && finn_own.body["counts"]["field_mismatch"] == 1
            && finn_own.body["counts"]["right_records"] == 4
            && !mentions_hidden(&finn_own.body)
            && fern_view.status == StatusCode::OK
            && fern_view.body["findings_count"] == 4,
        format!(
            "finn_run={} findings={} own={} {} fern={}",
            finn_run.status, finn_findings.status, finn_own.status, finn_own.body["counts"], fern_view.status
        ),
    );

    // RE-006 fix proposals are M5 drafts: never applied directly, never approved by the proposer.
    let reg = call(
        &http,
        post.clone(),
        format!("{api}/api/v1/agents"),
        Some(&bob),
        &[],
        Some(json!({
            "agent_id": "recon-fixer", "display_name": "Reconciliation fixer (synthetic)",
            "objective": "Propose corrections found by reconciliation; every write is approved by a second human.",
            "purpose": "reconciliation", "allowed_tools": [ONTOLOGY_SEARCH, ONTOLOGY_GET, PROPOSE_ACTION],
            "allowed_actions": ["set_contract_total"], "max_classification": "confidential",
            "model_preference": [support::SCRIPT_MODEL], "mode": "approval_required"
        })),
    )
    .await;
    let fid = run.body["findings"][0]["id"].as_str().unwrap_or_default().to_string();
    let before = total_of(&db, c002).await;
    let olga_fix = call(&http, post.clone(), r(&format!("/findings/{fid}/propose-fix")), Some(&olga), &[], None).await;
    let fix = call(&http, post.clone(), r(&format!("/findings/{fid}/propose-fix")), Some(&fern), &[], None).await;
    let fix_again = call(&http, post.clone(), r(&format!("/findings/{fid}/propose-fix")), Some(&fern), &[], None).await;
    let did = fix.body["draft_id"].as_str().unwrap_or_default().to_string();
    let mid = total_of(&db, c002).await;
    let self_appr = call(
        &http,
        post.clone(),
        format!("{api}/api/v1/agents/drafts/{did}/decision"),
        Some(&fern),
        &[],
        Some(json!({"decision": "approve", "version": 1})),
    )
    .await;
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
    let after = total_of(&db, c002).await;
    record(
        "RE-006-fix-as-m5-draft",
        "a hidden finding is 404; the proposal is an M5 draft pending approval (nothing written; repeat = same draft); the proposer cannot approve it; a second MFA human approves and the M5 worker applies it",
        reg.status == StatusCode::CREATED
            && olga_fix.status == StatusCode::NOT_FOUND
            && fix.status == StatusCode::CREATED
            && fix.body["status"] == "pending_approval"
            && fix_again.status == StatusCode::OK
            && fix_again.body["draft_id"] == fix.body["draft_id"]
            && mid == before
            && self_appr.status == StatusCode::FORBIDDEN
            && bob_appr.status == StatusCode::OK
            && after.as_f64() == Some(2400.5),
        format!(
            "reg={} olga={} fix={} {} again={} before={before} mid={mid} self={} bob={} {} after={after}",
            reg.status, olga_fix.status, fix.status, fix.body, fix_again.status, self_appr.status, bob_appr.status, bob_appr.body
        ),
    );

    // RE-007 discovery: configured by people, run read-only on a schedule, drift as FACT feed items.
    let manifest = axiom_connector_sdk::manifest::ManifestValidator::new()
        .unwrap()
        .validate_str(include_str!("../../../connectors/manifests/postgres.yaml"))
        .unwrap()
        .manifest;
    let connector_id = manifest.connector.clone();
    let syn = Arc::new(Synthetic {
        manifest,
        objects: Mutex::new(vec![obj("Contract", &[("Id", "id"), ("Number", "string"), ("Amount", "string")])]),
    });
    let src = call(
        &http,
        post.clone(),
        r("/discovery/sources"),
        Some(&fern),
        &[],
        Some(json!({"name": "crm", "connector_id": connector_id, "interval_seconds": 300})),
    )
    .await;
    let fin_src = call(
        &http,
        post.clone(),
        r("/discovery/sources"),
        Some(&fern),
        &[],
        Some(json!({"name": "billing_sys", "connector_id": connector_id, "interval_seconds": 300, "markings": ["finance"], "classification": "confidential"})),
    )
    .await;
    let too_fast = call(
        &http,
        post.clone(),
        r("/discovery/sources"),
        Some(&fern),
        &[],
        Some(json!({"name": "fast", "connector_id": connector_id, "interval_seconds": 5})),
    )
    .await;
    seed_catalog(&db, &connector_id).await;
    let src_body = |name: &str, cat: &str, class: &str| json!({"name": name, "connector_id": connector_id, "interval_seconds": 300, "classification": class, "markings": ["finance"], "catalog_source": cat});
    let link_foreign =
        call(&http, post.clone(), r("/discovery/sources"), Some(&fern), &[], Some(src_body("l1", "finance_wh", "confidential"))).await;
    let link_secret =
        call(&http, post.clone(), r("/discovery/sources"), Some(&fern), &[], Some(src_body("l2", "secret_cat", "confidential"))).await;
    let link_missing =
        call(&http, post.clone(), r("/discovery/sources"), Some(&fern), &[], Some(src_body("l3", "no_such_cat", "confidential"))).await;
    let link_low = call(&http, post.clone(), r("/discovery/sources"), Some(&fern), &[], Some(src_body("l4", "pg_cat", "internal"))).await;
    let linked =
        call(&http, post.clone(), r("/discovery/sources"), Some(&fern), &[], Some(src_body("linked", "pg_cat", "confidential"))).await;
    record(
        "RE-010-explicit-catalog-link",
        "a catalog source of another connector is 422; one the author may not update and a missing one are the same audited 403; labels below the catalog source's are 422; a sound link is 201 with the catalog source bound",
        link_foreign.status == StatusCode::UNPROCESSABLE_ENTITY
            && link_secret.status == StatusCode::FORBIDDEN
            && link_missing.status == StatusCode::FORBIDDEN
            && link_secret.body["detail"] == link_missing.body["detail"]
            && link_low.status == StatusCode::UNPROCESSABLE_ENTITY
            && linked.status == StatusCode::CREATED
            && linked.body["catalog_source_id"].is_string()
            && linked.body.get("catalog_authority").is_none(),
        format!(
            "foreign={} secret={} missing={} low={} linked={} {}",
            link_foreign.status, link_secret.status, link_missing.status, link_low.status, linked.status, linked.body
        ),
    );
    let runner = DiscoveryRunner::new(db.tdb.clone(), Arc::new(Provider(syn.clone())), "discovery-runner").with_enforcer(e.clone());
    let first = runner.tick(alpha, 10).await.unwrap();
    *syn.objects.lock().unwrap() = vec![
        obj("Contract", &[("Id", "id"), ("Number", "string"), ("Amount", "string"), ("Region", "string")]),
        obj("Invoice", &[("Id", "id")]),
    ];
    sqlx::query("UPDATE axiom.discovery_sources SET next_due_at = now() - interval '1 second' WHERE tenant_id = $1::uuid")
        .bind(T_ALPHA)
        .execute(&db.admin)
        .await
        .unwrap();
    let second = runner.tick(alpha, 10).await.unwrap();
    let drift = call(&http, get.clone(), r("/discovery/sources/crm/drift"), Some(&olga), &[], None).await;
    let feed = call(&http, get.clone(), r("/discovery/feed"), Some(&olga), &[], None).await;
    let olga_fin = call(&http, get.clone(), r("/discovery/sources/billing_sys"), Some(&olga), &[], None).await;
    let olga_update = call(&http, put.clone(), r("/discovery/sources/crm"), Some(&olga), &[], Some(json!({"enabled": false}))).await;
    let alice_update = call(&http, put.clone(), r("/discovery/sources/crm"), Some(&alice), &[], Some(json!({"enabled": false}))).await;
    record(
        "RE-007-discovery-and-drift",
        "sources created (201); interval below 300 s is 422; the runner takes a baseline then records drift (Invoice added; Contract changed, additive); drift and feed items are FACT and readable by a reader of the source; a finance-marked source is 404 to a reader without finance; an analyst cannot change a source",
        src.status == StatusCode::CREATED
            && fin_src.status == StatusCode::CREATED
            && too_fast.status == StatusCode::UNPROCESSABLE_ENTITY
            && first.iter().all(|x| x.status == "baseline")
            && first.iter().any(|x| x.source == "linked" && x.catalog.is_some())
            && first.iter().filter(|x| x.source != "linked").all(|x| x.catalog.is_none())
            && second.iter().any(|x| x.source == "crm" && x.status == "drift")
            && drift.status == StatusCode::OK
            && drift.body["items"].as_array().is_some_and(|a| a.len() == 2)
            && feed.body["items"]
                .as_array()
                .is_some_and(|a| a.iter().all(|i| i["label"] == "FACT" && i["source"] == "crm") && a.len() == 2)
            && olga_fin.status == StatusCode::NOT_FOUND
            && olga_update.status == StatusCode::OK
            && alice_update.status == StatusCode::FORBIDDEN,
        format!(
            "src={} fin={} fast={} first={:?} second={:?} drift={} {} feed={} olga_fin={} upd={} alice={}",
            src.status,
            fin_src.status,
            too_fast.status,
            first.iter().map(|x| (&x.source, &x.status)).collect::<Vec<_>>(),
            second.iter().map(|x| (&x.source, &x.status)).collect::<Vec<_>>(),
            drift.status,
            drift.body,
            feed.body,
            olga_fin.status,
            olga_update.status,
            alice_update.status
        ),
    );

    // RE-008 migration planning is a dry run: plan, row diff, data quality; nothing executed.
    let spec = json!({
        "schema": "axiom.migration/v1", "id": "crm_contracts", "source_system": "crm",
        "mappings": [{"name": "contracts", "source_object": "Contract", "target_object_type": "service_contract",
                      "key": {"source": "Number", "target": "contract_no"},
                      "fields": [{"source": "Amount", "target": "total", "transform": "to_decimal"}]}]
    });
    let entities_before: i64 = sqlx::query_scalar("SELECT count(*) FROM axiom.entities").fetch_one(&db.admin).await.unwrap();
    let plan = call(
        &http,
        post.clone(),
        r("/migrations/plans"),
        Some(&olga),
        &[],
        Some(json!({"source": "crm", "spec": spec, "rows": {"contracts": [
            {"Number": "C-001", "Amount": "1000"}, {"Number": "C-001", "Amount": "1"}, {"Number": "C-100", "Amount": "x"}, {"Number": "C-101", "Amount": "50"}
        ]}})),
    )
    .await;
    let entities_after: i64 = sqlx::query_scalar("SELECT count(*) FROM axiom.entities").fetch_one(&db.admin).await.unwrap();
    let pid = plan.body["plan_id"].as_str().unwrap_or_default().to_string();
    let own = call(&http, get.clone(), r(&format!("/migrations/plans/{pid}")), Some(&olga), &[], None).await;
    let other = call(&http, get.clone(), r(&format!("/migrations/plans/{pid}")), Some(&fern), &[], None).await;
    let mut bad_spec = spec.clone();
    bad_spec["mappings"][0]["fields"][0]["source"] = json!("NoSuchField");
    let invalid_plan =
        call(&http, post.clone(), r("/migrations/plans"), Some(&olga), &[], Some(json!({"source": "crm", "spec": bad_spec}))).await;
    let actions: Vec<String> = plan.body["report"]["diff"]
        .as_array()
        .map(|a| a.iter().map(|d| d["action"].as_str().unwrap_or("").to_string()).collect())
        .unwrap_or_default();
    record(
        "RE-008-migration-dry-run",
        "201 with order, row diff (C-001 unchanged-or-update against the visible CRM record, duplicate key error, conversion error, create) and quality; execution not available; no entity written; only the author reads the plan; a field missing from the snapshot is 422",
        plan.status == StatusCode::CREATED
            && plan.body["order"] == json!(["contracts"])
            && actions.len() == 4
            && actions[1] == "error"
            && actions[2] == "error"
            && actions[3] == "create"
            && plan.body["report"]["quality"]["contracts"]["duplicate_keys"] == 1
            && plan.body["execution"].as_str().is_some_and(|s| s.starts_with("not_available"))
            && entities_before == entities_after
            && own.status == StatusCode::OK
            && other.status == StatusCode::NOT_FOUND
            && invalid_plan.status == StatusCode::UNPROCESSABLE_ENTITY,
        format!(
            "plan={} {} own={} other={} invalid={} {}",
            plan.status, plan.body, own.status, other.status, invalid_plan.status, invalid_plan.body
        ),
    );

    // RE-011 rule ids cannot be taken over, and a hidden rule's id is never confirmed.
    let rule_body: Value = serde_json::from_str(RULE).unwrap();
    let olga_ver = call(&http, post.clone(), r(&format!("/rules/{rid}/versions")), Some(&olga), &[], Some(rule_body.clone())).await;
    let olga_missing = call(&http, post.clone(), r("/rules/no_such_rule_x/versions"), Some(&olga), &[], Some(rule_body.clone())).await;
    let open: Value = serde_json::from_str(RULE_OPEN).unwrap();
    let olga_new = call(&http, post.clone(), r("/rules"), Some(&olga), &[], Some(open)).await;
    let finn_sub = finn_own.body["started_by"].as_str().unwrap_or_default().to_string();
    let finn_ver = call(&http, post.clone(), r(&format!("/rules/{rid}/versions")), Some(&finn), &[], Some(rule_body.clone())).await;
    let someone = json!({"principal": "another-person"});
    let finn_grant = call(&http, post.clone(), r(&format!("/rules/{rid}/editors")), Some(&finn), &[], Some(someone)).await;
    let fern_grant =
        call(&http, post.clone(), r(&format!("/rules/{rid}/editors")), Some(&fern), &[], Some(json!({"principal": finn_sub}))).await;
    let finn_ver2 = call(&http, post.clone(), r(&format!("/rules/{rid}/versions")), Some(&finn), &[], Some(rule_body.clone())).await;
    let fern_ver3 = call(&http, post.clone(), r(&format!("/rules/{rid}/versions")), Some(&fern), &[], Some(rule_body.clone())).await;
    record(
        "RE-011-no-rule-takeover",
        "a caller who cannot see the rule gets the same 404 for a new version as for a missing id; asking for the same id makes a NEW rule (different generated id, version 1); a reader who is not the author gets 403 for a version or a grant; after the author's grant the editor adds version 2; the former author is then refused version 3",
        olga_ver.status == StatusCode::NOT_FOUND
            && olga_missing.status == StatusCode::NOT_FOUND
            && olga_ver.body["detail"] == olga_missing.body["detail"]
            && olga_ver.body["code"] == olga_missing.body["code"]
            && olga_new.status == StatusCode::CREATED
            && olga_new.body["version"] == 1
            && olga_new.body["rule_id"].as_str().is_some_and(|id| id != rid && id.starts_with("contract_totals_"))
            && !finn_sub.is_empty()
            && finn_ver.status == StatusCode::FORBIDDEN
            && finn_grant.status == StatusCode::FORBIDDEN
            && fern_grant.status == StatusCode::CREATED
            && finn_ver2.status == StatusCode::CREATED
            && finn_ver2.body["version"] == 2
            && finn_ver2.body["created_by"] == json!(finn_sub)
            && fern_ver3.status == StatusCode::FORBIDDEN,
        format!(
            "olga_ver={} missing={} new={} {} finn_ver={} finn_grant={} fern_grant={} {} finn_ver2={} {} fern_ver3={}",
            olga_ver.status,
            olga_missing.status,
            olga_new.status,
            olga_new.body,
            finn_ver.status,
            finn_grant.status,
            fern_grant.status,
            fern_grant.body,
            finn_ver2.status,
            finn_ver2.body,
            fern_ver3.status
        ),
    );

    // RE-009 audit: denials and lifecycle operations are recorded.
    let denials: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM axiom.audit_events WHERE resource_type IN ('reconcile_rule', 'reconcile_run', 'discovery_source', 'migration_plan') AND decision = 'deny'",
    )
    .fetch_one(&db.admin)
    .await
    .unwrap();
    let lifecycle: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM axiom.audit_events WHERE resource_type IN ('reconcile_rule', 'reconcile_run', 'discovery_source', 'migration_plan')
         AND decision = 'allow' AND action IN ('create', 'propose_fix', 'update')",
    )
    .fetch_one(&db.admin)
    .await
    .unwrap();
    record(
        "RE-009-audit",
        "refused operations are audited as denials; rule / run / source / plan creation, fix proposals and updates are audited",
        denials >= 3 && lifecycle >= 7,
        format!("denials={denials} lifecycle={lifecycle}"),
    );
}
