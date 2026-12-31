//! Section 18 end-to-end business demonstration over HTTP against REAL PostgreSQL 18 and REAL
//! Keycloak (MFA via TOTP). One synthetic story, every step asserting real responses:
//! connectors (CSV/JSON files and a read-only PostgreSQL source) -> catalog discovery, lineage and
//! sensitivity propagation -> ontology objects and links with markings -> the five
//! financial-exposure questions with labels -> insight in the Home feed -> outcome on a certified
//! metric -> an insight-triggered M7 workflow -> M5 draft with a dry-run diff -> approval refused
//! for the requester and for a non-MFA administrator, approved by a second MFA human -> governed
//! execution, audit and outbox -> action_taken ingested by M6 -> KPI re-measured -> attribution
//! (INFERRED) and a contracted ledger entry -> compensation -> a restricted user sees none of the
//! finance-marked data -> a verified readiness report lists this test's evidence ids.
//!
//! No external network, no live model provider (the scripted gateway is wired but never asked to
//! plan: workflow drafts are proposed by the automation runtime), the connector write gate stays
//! off (read-only connectors). Synthetic data only. Narrative, step table and limitations:
//! docs/DEMO_E2E.md.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

mod support;

#[path = "../../agents/tests/support/script.rs"]
mod script;

use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration as StdDuration;

use axiom_agents::planner::ModelClient;
use axiom_agents::policy::agent_grants;
use axiom_agents::tools::{ONTOLOGY_GET, ONTOLOGY_SEARCH, PROPOSE_ACTION};
use axiom_agents_store_pg::worker::{Processed, Worker};
use axiom_api::{AppState, RateLimits, serve};
use axiom_assurance::SigningKey;
use axiom_assurance::ingest::{Ingested, ingest_text};
use axiom_assurance::report::{Inputs, Report};
use axiom_authorization::{Enforcer, default_policy};
use axiom_automation::policy::automation_grants;
use axiom_automation_store_pg::worker::AutomationWorker;
use axiom_catalog::policy::catalog_grants;
use axiom_config::Profile;
use axiom_connector_sdk::connector::{Connector, ReadRequest};
use axiom_connector_sdk::schema::ObjectSchema;
use axiom_connectors_builtin::files::FilesConnector;
use axiom_connectors_builtin::postgres::{PgSourceConfig, PostgresConnector};
use axiom_evidence::Evidence;
use axiom_identity::{InMemoryRevocations, RemoteJwks, TokenValidator, ValidatorConfig};
use axiom_ontology::OntologyDefinition;
use axiom_ontology::model::{ActionRule, ActionType, DataType, PropertyDef, ValueSource};
use axiom_testkit::TestDb;
use chrono::{Duration, Utc};
use reqwest::{Client, Method, StatusCode};
use serde_json::{Value, json};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use uuid::Uuid;

const SUITE: &str = "demo-e2e-18";
const CONTROLS: &[&str] = &[
    "DIRECTIVE-PARALLEL-18",
    "SOC2-CC6.1",
    "SOC2-CC6.3",
    "SOC2-CC7.2",
    "SOC2-CC8.1",
    "ISO27001-A.5.15",
    "ISO27001-A.8.15",
    "ISO42001-A.6.2.6",
    "OWASP-A01",
];
const REALM: &str = "axiom-demo18test";
// Tenant ids are the ones the shared test realm fixture puts in the users' tokens.
const T_ALPHA: &str = "0193f5a0-0000-7000-8000-0000000a11a0";
const T_BETA: &str = "0193f5a0-0000-7000-8000-0000000be7a0";
const NOMFA_PW: &str = "Nomfa-local-only-pass-1";
const OUTCOME: &str = "reduce_overdue_exposure";
const CONTRACT: &str = "overdue_settlement_fee";
const WORKFLOW: &str = "exposure_settlement";
const AGENT: &str = "exposure-executor";

const INVOICES_CSV: &str = "invoice_ref,customer_ref,amount_minor,currency,days_overdue,paid
SYN-INV-001,SYN-CUST-N,4800000,EUR,45,false
SYN-INV-002,SYN-CUST-T,1250000,GBP,30,false
SYN-INV-003,SYN-CUST-A,900000,EUR,0,true
";

const CUSTOMERS_JSON: &str = r#"[
  {"customer_ref": "SYN-CUST-N", "name": "Customer November (synthetic)", "segment": "enterprise"},
  {"customer_ref": "SYN-CUST-T", "name": "Customer Tango (synthetic)", "segment": "enterprise"},
  {"customer_ref": "SYN-CUST-A", "name": "Customer Alfa (synthetic)", "segment": "mid_market"}
]"#;

const PG_SETUP: &str = r"
CREATE TABLE public.contracts (
    contract_ref text PRIMARY KEY,
    customer_ref text NOT NULL,
    contract_value_minor bigint NOT NULL,
    currency text NOT NULL,
    end_date date NOT NULL
);
CREATE TABLE public.payments (
    payment_ref text PRIMARY KEY,
    contract_ref text NOT NULL REFERENCES public.contracts (contract_ref),
    amount_minor bigint NOT NULL,
    received_on date NOT NULL
);
INSERT INTO public.contracts VALUES
  ('SYN-C-N1', 'SYN-CUST-N', 48000000, 'EUR', current_date + 60),
  ('SYN-C-T1', 'SYN-CUST-T', 9500000, 'GBP', current_date + 200);
INSERT INTO public.payments VALUES
  ('SYN-P-1', 'SYN-C-N1', 1200000, current_date - 40),
  ('SYN-P-2', 'SYN-C-T1', 800000, current_date - 10),
  ('SYN-P-3', 'SYN-C-T1', 450000, current_date - 3);
";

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

fn record(id: &str, expected: &str, ok: bool, actual: String) {
    Evidence::new(SUITE, id).controls(CONTROLS).expected(expected).outcome(ok, actual.clone());
    assert!(ok, "{id}: expected {expected}; actual {actual}");
}

#[derive(Debug)]
struct Resp {
    status: StatusCode,
    body: Value,
    text: String,
    problem: bool,
}

async fn call(http: &Client, method: Method, url: String, bearer: Option<&str>, body: Option<(&str, String)>) -> Resp {
    let mut r = http.request(method, url);
    if let Some(b) = bearer {
        r = r.bearer_auth(b);
    }
    if let Some((ct, b)) = body {
        r = r.header("content-type", ct).body(b);
    }
    let resp = r.send().await.unwrap();
    let status = resp.status();
    let problem =
        resp.headers().get("content-type").and_then(|v| v.to_str().ok()).is_some_and(|v| v.starts_with("application/problem+json"));
    let text = resp.text().await.unwrap_or_default();
    let body = serde_json::from_str(&text).unwrap_or(Value::Null);
    Resp { status, body, text, problem }
}

async fn get(http: &Client, url: String, bearer: &str) -> Resp {
    call(http, Method::GET, url, Some(bearer), None).await
}

async fn post(http: &Client, url: String, bearer: &str, body: Value) -> Resp {
    call(http, Method::POST, url, Some(bearer), Some(("application/json", body.to_string()))).await
}

async fn put(http: &Client, url: String, bearer: &str, body: Value) -> Resp {
    call(http, Method::PUT, url, Some(bearer), Some(("application/json", body.to_string()))).await
}

fn s(v: &Value) -> String {
    v.as_str().unwrap_or_default().to_string()
}

fn items(r: &Resp) -> Vec<Value> {
    r.body["items"].as_array().cloned().unwrap_or_default()
}

fn marked_finance(v: &Value) -> bool {
    v["markings"].as_array().is_some_and(|m| m.contains(&json!("finance")))
}

fn day(offset: i64) -> String {
    (Utc::now().date_naive() + Duration::days(offset)).to_string()
}

/// The realm: the shared CI test realm plus, for this story, the synthetic `finance` marking
/// (OD-10 group path) for `olga` (workflow owner, outcome author) and `bob` (MFA reviewer), and
/// `nomfa`, an administrator with the finance marking but WITHOUT an OTP credential (mfa=false).
async fn setup_realm(http: &Client, base: &str) {
    let admin = support::admin_token(http, base).await;
    let _ = http.delete(format!("{base}/admin/realms/{REALM}")).bearer_auth(&admin).send().await;
    let mut realm: Value = serde_json::from_str(include_str!("../../identity/tests/fixtures/idtest-realm.json")).unwrap();
    realm["realm"] = json!(REALM);
    realm["displayName"] = json!("Axiom section 18 demonstration realm (CI ONLY, synthetic users)");
    if let Some(o) = realm.as_object_mut() {
        o.remove("identityProviders");
        o.remove("identityProviderMappers");
    }
    let users = realm["users"].as_array_mut().unwrap();
    for u in users.iter_mut().filter(|u| u["username"] == "olga" || u["username"] == "bob") {
        if let Some(groups) = u["groups"].as_array_mut() {
            groups.push(json!("/axiom-markings/finance"));
        }
    }
    let mut nomfa = users.iter().find(|u| u["username"] == "bob").cloned().unwrap();
    nomfa["username"] = json!("nomfa");
    nomfa["email"] = json!("nomfa@axiom.test");
    nomfa["firstName"] = json!("Nomfa");
    if let Some(creds) = nomfa["credentials"].as_array_mut() {
        creds.retain(|c| c["type"] == "password");
        for c in creds.iter_mut() {
            c["value"] = json!(NOMFA_PW);
        }
    }
    users.push(nomfa);
    let r = http
        .post(format!("{base}/admin/realms"))
        .bearer_auth(&admin)
        .header("content-type", "application/json")
        .body(realm.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED, "create realm: {}", r.text().await.unwrap_or_default());
    support::bind_mfa_direct_grant(http, base, &admin, REALM, support::HARNESS.0).await;
}

#[derive(Debug)]
struct Tokens {
    olga: String,
    alice: String,
    fiona: String,
    bob: String,
    nomfa: String,
    beth: String,
}

/// Fresh tokens (the realm's access tokens live 300 s; the story re-logs in between phases).
async fn login(http: &Client, kc: &str) -> Tokens {
    let t = |u: &'static str, pw: &'static str, otp: bool| support::user_token_mfa(http, kc, REALM, u, pw, otp);
    Tokens {
        olga: t("olga", "Olga-local-only-pass-1", false).await, // ontology admin + finance: author / workflow owner
        alice: t("alice", "Alice-local-only-pass-1", false).await, // analyst WITHOUT finance: the restricted user
        fiona: t("fiona", "Fiona-local-only-pass-1", false).await, // analyst + finance: finance reader
        bob: t("bob", "Bob-local-only-pass-1", true).await,     // administrator + finance, password + TOTP (mfa=true)
        nomfa: t("nomfa", NOMFA_PW, false).await,               // administrator + finance, no OTP (mfa=false)
        beth: t("beth", "Beth-local-only-pass-1", false).await, // analyst, other tenant
    }
}

fn validator(kc: &str) -> TokenValidator {
    let jwks = RemoteJwks::new(&format!("{kc}/realms/{REALM}/protocol/openid-connect/certs")).unwrap();
    TokenValidator::new(
        ValidatorConfig::new(&format!("{kc}/realms/{REALM}"), "axiom-api"),
        Arc::new(jwks),
        Arc::new(InMemoryRevocations::default()),
    )
}

async fn spawn(state: AppState) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve(listener, state).await;
    });
    format!("http://{addr}")
}

fn enforcer() -> Enforcer {
    let e = Enforcer::new();
    for t in [T_ALPHA, T_BETA] {
        let mut p = default_policy(Uuid::parse_str(t).unwrap());
        p.roles.extend(agent_grants("ontology_admin", "axiom_admin", "axiom_admin", &[ONTOLOGY_SEARCH, ONTOLOGY_GET, PROPOSE_ACTION]));
        p.roles.extend(automation_grants("ontology_admin", "axiom_admin", "axiom_admin"));
        // Catalog curation: reader = analyst, steward = ontology_admin (as in catalog_api_e2e.rs).
        p.roles.extend(catalog_grants("analyst", "ontology_admin"));
        e.bootstrap_policy(p).unwrap();
    }
    e
}

fn prop(name: &str, dt: DataType, required: bool) -> PropertyDef {
    PropertyDef { api_name: name.into(), display_name: name.into(), data_type: dt, required, ..PropertyDef::default() }
}

/// The typed ontology action the workflow proposes: record the settlement of one overdue invoice.
fn settle_invoice_action() -> ActionType {
    ActionType {
        api_name: "settle_invoice".into(),
        display_name: "Record invoice settlement (synthetic)".into(),
        target: "invoice".into(),
        parameters: vec![
            prop("invoice", DataType::ObjectRef { object_type: "invoice".into() }, true),
            prop("reason", DataType::String, true),
        ],
        requires_approval: true,
        rules: vec![ActionRule::ModifyObject {
            object: "invoice".into(),
            set: [("paid".to_string(), ValueSource::Static(json!(true))), ("days_overdue".to_string(), ValueSource::Static(json!(0)))]
                .into_iter()
                .collect(),
        }],
        ..ActionType::default()
    }
}

/// A `connector.schema_discovered` envelope (M3 consumer contract) built from what a connector
/// discovered; amount / value columns carry the built-in `financial` classification hint.
fn discovery_event(source: &str, schemas: &[ObjectSchema]) -> Value {
    let objects: Vec<Value> = schemas
        .iter()
        .map(|o| {
            let fields: Vec<Value> = o
                .fields
                .iter()
                .map(|f| {
                    let hints: Vec<&str> = if f.name.contains("amount") || f.name.contains("value") { vec!["financial"] } else { vec![] };
                    json!({"name": f.name, "data_type": f.data_type, "nullable": f.nullable, "custom": f.custom, "classification_hints": hints})
                })
                .collect();
            json!({"name": o.name, "primary_key": o.primary_key, "fields": fields})
        })
        .collect();
    let event = Uuid::now_v7();
    json!({
        "event_id": event, "tenant_id": T_ALPHA, "event_type": "connector.schema_discovered", "aggregate_type": "connector",
        "aggregate_id": Uuid::now_v7(), "idempotency_key": format!("demo18-disc-{event}"), "correlation_id": null,
        "occurred_at": Utc::now(), "attempt": 1,
        "payload": {"source_name": source, "snapshot_id": format!("{source}-snap-1"), "complete": true, "objects": objects}
    })
}

async fn asset_id(db: &TestDb, qualified_name: &str) -> String {
    let id: Option<Uuid> = sqlx::query_scalar("SELECT id FROM axiom.catalog_assets WHERE tenant_id = $1::uuid AND qualified_name = $2")
        .bind(T_ALPHA)
        .bind(qualified_name)
        .fetch_optional(&db.admin)
        .await
        .unwrap();
    id.map(|u| u.to_string()).unwrap_or_default()
}

async fn entity_id(db: &TestDb, object_type: &str, like: &str) -> String {
    let id: Option<Uuid> = sqlx::query_scalar(
        "SELECT e.id FROM axiom.entities e JOIN axiom.object_types t ON t.tenant_id = e.tenant_id AND t.id = e.object_type_id
         WHERE e.tenant_id = $1::uuid AND t.api_name = $2 AND coalesce(e.properties->>'name', '') LIKE $3 ORDER BY e.id LIMIT 1",
    )
    .bind(T_ALPHA)
    .bind(object_type)
    .bind(like)
    .fetch_optional(&db.admin)
    .await
    .unwrap();
    id.map(|u| u.to_string()).unwrap_or_default()
}

async fn invoice_paid(db: &TestDb, id: &str) -> Option<bool> {
    let v: Value =
        sqlx::query_scalar("SELECT properties FROM axiom.entities WHERE id = $1::uuid").bind(id).fetch_one(&db.admin).await.unwrap();
    v["paid"].as_bool()
}

async fn count(db: &TestDb, sql: &'static str, bind: &str) -> i64 {
    sqlx::query_scalar(sql).bind(bind).fetch_one(&db.admin).await.unwrap_or(0)
}

/// This test's own evidence records (written by `record` above in this run), for the readiness step.
fn own_evidence(since: &str) -> String {
    let dir = axiom_evidence::evidence_dir();
    let mut lines = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&dir) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if !(name.starts_with("demo-e2e-18-") && name.ends_with(".jsonl")) {
                continue;
            }
            for l in std::fs::read_to_string(e.path()).unwrap_or_default().lines() {
                let v: Value = serde_json::from_str(l).unwrap_or(Value::Null);
                if s(&v["test_id"]).starts_with("DEMO-18-") && s(&v["timestamp"]).as_str() >= since {
                    lines.push(l.to_string());
                }
            }
        }
    }
    lines.join("\n")
}

#[tokio::test]
async fn demo_e2e_18_business_scenario() {
    let Ok(kc) = std::env::var("AXIOM_TEST_KEYCLOAK_URL") else {
        Evidence::new(SUITE, "DEMO-18-00-keycloak").controls(CONTROLS).dependency_missing("AXIOM_TEST_KEYCLOAK_URL not set");
        return;
    };
    if std::env::var("AXIOM_TEST_KEYCLOAK_ADMIN_PASSWORD").is_err() {
        Evidence::new(SUITE, "DEMO-18-00-keycloak-admin")
            .controls(CONTROLS)
            .dependency_missing("AXIOM_TEST_KEYCLOAK_ADMIN_PASSWORD not set");
        return;
    }
    let started = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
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
    let e = enforcer();
    let limits = RateLimits { capacity: 10_000.0, refill_per_sec: 1_000.0 };
    let api = spawn(AppState::new(validator(&kc), e.clone(), db.tdb.clone(), limits).with_profile(Profile::LocalCore)).await;
    let alpha = Uuid::parse_str(T_ALPHA).unwrap();
    let (gw, _) = script::scripted_gateway(&[alpha], vec![]);
    let model: Arc<dyn ModelClient> = Arc::new(gw);
    let m5 = Worker::new(db.tdb.clone(), e.clone(), model, "demo18-m5");
    let mut auto = AutomationWorker::new(db.tdb.clone(), e.clone(), "demo18-automation");
    auto.poll = StdDuration::from_secs(3600);
    let mut tk = login(&http, &kc).await;
    let cat = |p: &str| format!("{api}/api/v1/catalog{p}");
    let aut = |p: &str| format!("{api}/api/v1/automation{p}");
    let agt = |p: &str| format!("{api}/api/v1/agents{p}");
    let out = |p: &str| format!("{api}/api/v1/outcomes{p}");
    // Restricted-user (alice) and cross-tenant (beth) checks gathered at every step: (step, ok, detail).
    let mut restricted: Vec<(&str, bool, String)> = Vec::new();
    let bob_mfa = get(&http, format!("{api}/v1/me"), &tk.bob).await.body["mfa"].clone();
    let nomfa_mfa = get(&http, format!("{api}/v1/me"), &tk.nomfa).await.body["mfa"].clone();
    assert!(bob_mfa == json!(true) && nomfa_mfa == json!(false), "mfa claims: bob={bob_mfa} nomfa={nomfa_mfa}");

    // ---------------------------------------------------------------------------------------
    // DEMO-18-01 connectors ingest: CSV/JSON files and a read-only PostgreSQL source.
    let files_dir = std::env::temp_dir().join(format!("axiom-demo18-{}", Uuid::new_v4().simple()));
    std::fs::create_dir_all(&files_dir).unwrap();
    std::fs::write(files_dir.join("invoices.csv"), INVOICES_CSV).unwrap();
    std::fs::write(files_dir.join("customers.json"), CUSTOMERS_JSON).unwrap();
    let files = FilesConnector::new(&files_dir).unwrap().with_key("invoices.csv", "invoice_ref").with_key("customers.json", "customer_ref");
    let file_objects: Vec<String> = files.discover_objects().await.unwrap().into_iter().map(|o| o.name).collect();
    let mut file_schemas = Vec::new();
    let mut file_rows = Vec::new();
    for o in &file_objects {
        file_schemas.push(files.describe_object(o).await.unwrap());
        let page = files.read_page(&ReadRequest { object: o.clone(), watermark: None, page: None, page_size: 100 }).await.unwrap();
        file_rows.push((o.clone(), page.items.len(), page.items.first().map(|r| r.id.clone()).unwrap_or_default()));
    }

    let admin_url = std::env::var("AXIOM_TEST_ADMIN_URL").unwrap();
    let base = PgConnectOptions::from_str(&admin_url).unwrap();
    let suffix = Uuid::new_v4().simple().to_string();
    let src_db = format!("axiom_demo18_src_{}", &suffix[..16]);
    let src_role = format!("axiom_demo18_reader_{}", &suffix[..12]);
    let src_pw = Uuid::new_v4().simple().to_string();
    let server = PgPoolOptions::new().max_connections(1).connect_with(base.clone()).await.unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE DATABASE {src_db}"))).execute(&server).await.unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE ROLE {src_role} LOGIN PASSWORD '{src_pw}'"))).execute(&server).await.unwrap();
    let src_admin = PgPoolOptions::new().max_connections(1).connect_with(base.clone().database(&src_db)).await.unwrap();
    sqlx::raw_sql(PG_SETUP).execute(&src_admin).await.unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "GRANT USAGE ON SCHEMA public TO {src_role}; GRANT SELECT ON ALL TABLES IN SCHEMA public TO {src_role}; REVOKE CREATE ON SCHEMA public FROM PUBLIC;"
    )))
    .execute(&src_admin)
    .await
    .unwrap();
    let reader = PgPoolOptions::new()
        .max_connections(2)
        .connect_with(base.clone().database(&src_db).username(&src_role).password(&src_pw))
        .await
        .unwrap();
    let superuser_refused = PostgresConnector::connect(src_admin.clone(), PgSourceConfig::default()).await.is_err();
    let pg = PostgresConnector::connect(reader.clone(), PgSourceConfig::default()).await.unwrap();
    let pg_objects: Vec<String> = pg.discover_objects().await.unwrap().into_iter().map(|o| o.name).collect();
    let mut pg_schemas = Vec::new();
    let mut pg_rows = Vec::new();
    for o in &pg_objects {
        pg_schemas.push(pg.describe_object(o).await.unwrap());
        let page = pg.read_page(&ReadRequest { object: o.clone(), watermark: None, page: None, page_size: 100 }).await.unwrap();
        pg_rows.push((o.clone(), page.items.len()));
    }
    let payments_fk = pg_schemas
        .iter()
        .find(|o| o.name == "public.payments")
        .and_then(|o| o.field("contract_ref"))
        .is_some_and(|f| f.references == vec!["public.contracts".to_string()]);
    let write_refused = sqlx::query("INSERT INTO public.contracts VALUES ('SYN-C-X', 'SYN-CUST-X', 1, 'EUR', current_date)")
        .execute(&reader)
        .await
        .is_err();
    record(
        "DEMO-18-01-connectors-ingest",
        "files connector discovers customers.json + invoices.csv and reads 3 + 3 keyed rows; the PostgreSQL connector refuses a superuser login, discovers public.contracts + public.payments through a SELECT-only login (payments.contract_ref -> public.contracts), reads 2 + 3 rows, and that login cannot write",
        file_objects == vec!["customers.json".to_string(), "invoices.csv".to_string()]
            && file_rows.iter().all(|(_, n, _)| *n == 3)
            && file_rows.iter().any(|(o, _, id)| o == "invoices.csv" && id == "SYN-INV-001")
            && superuser_refused
            && pg_objects == vec!["public.contracts".to_string(), "public.payments".to_string()]
            && pg_rows == vec![("public.contracts".to_string(), 2), ("public.payments".to_string(), 3)]
            && payments_fk
            && write_refused,
        format!(
            "files={file_objects:?} rows={file_rows:?} superuser_refused={superuser_refused} pg={pg_objects:?} rows={pg_rows:?} fk={payments_fk} write_refused={write_refused}"
        ),
    );
    // The source database is no longer needed: drop it (best effort) before the platform steps.
    drop(pg);
    reader.close().await;
    src_admin.close().await;
    let _ = sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP DATABASE IF EXISTS {src_db} WITH (FORCE)"))).execute(&server).await;
    let _ = sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP ROLE IF EXISTS {src_role}"))).execute(&server).await;
    server.close().await;
    let _ = std::fs::remove_dir_all(&files_dir);

    // ---------------------------------------------------------------------------------------
    // DEMO-18-02 catalog discovery, lineage and sensitivity propagation.
    let src1 = post(&http, cat("/sources"), &tk.olga, json!({"name": "billing_files", "source_system": "files"})).await;
    let src2 = post(&http, cat("/sources"), &tk.olga, json!({"name": "contracts_pg", "source_system": "postgresql"})).await;
    let disc1 = post(&http, cat("/discovery/events"), &tk.olga, discovery_event("billing_files", &file_schemas)).await;
    let disc2 = post(&http, cat("/discovery/events"), &tk.olga, discovery_event("contracts_pg", &pg_schemas)).await;
    let expected = |sch: &[ObjectSchema]| sch.iter().map(|o| 1 + o.fields.len()).sum::<usize>();
    let (exp1, exp2) = (expected(&file_schemas), expected(&pg_schemas));
    let inv_table = asset_id(&db, "billing_files/invoices.csv").await;
    let pay_table = asset_id(&db, "contracts_pg/public.payments").await;
    let amount_col = asset_id(&db, "contracts_pg/public.payments/amount_minor").await;
    let board = post(
        &http,
        cat("/assets"),
        &tk.olga,
        json!({"asset_type": "dashboard", "qualified_name": "bi.overdue_exposure_board", "name": "Overdue exposure board (synthetic)",
               "description": "Synthetic board fed by the billing export and the contracts database", "domain": "finance"}),
    )
    .await;
    let board_id = s(&board.body["id"]);
    let e1 = post(&http, cat("/lineage"), &tk.olga, json!({"source": inv_table, "target": board_id, "level": "table"})).await;
    let e2 = post(&http, cat("/lineage"), &tk.olga, json!({"source": pay_table, "target": board_id, "level": "table"})).await;
    let mark = put(&http, cat(&format!("/assets/{inv_table}")), &tk.olga, json!({"markings": ["finance"]})).await;
    let label = post(&http, cat(&format!("/assets/{inv_table}/labels")), &tk.olga, json!({"label": "financial", "propagate": true})).await;
    let col_f = get(&http, cat(&format!("/assets/{amount_col}")), &tk.fiona).await;
    let board_f = get(&http, cat(&format!("/assets/{board_id}")), &tk.fiona).await;
    let up_f = get(&http, cat(&format!("/assets/{board_id}/lineage?direction=upstream&depth=3")), &tk.fiona).await;
    let up_ids: Vec<String> = up_f.body["nodes"].as_array().map(|a| a.iter().map(|n| s(&n["id"])).collect()).unwrap_or_default();
    let inv_a = get(&http, cat(&format!("/assets/{inv_table}")), &tk.alice).await;
    let board_a = get(&http, cat(&format!("/assets/{board_id}")), &tk.alice).await;
    let pay_a = get(&http, cat(&format!("/assets/{pay_table}")), &tk.alice).await;
    let board_beth = get(&http, cat(&format!("/assets/{board_id}")), &tk.beth).await;
    restricted.push((
        "catalog",
        inv_a.status == StatusCode::NOT_FOUND
            && board_a.status == StatusCode::NOT_FOUND
            && pay_a.status == StatusCode::OK
            && board_beth.status == StatusCode::NOT_FOUND,
        format!(
            "alice invoices_table={} board={} payments_table={} beth board={}",
            inv_a.status, board_a.status, pay_a.status, board_beth.status
        ),
    ));
    record(
        "DEMO-18-02-catalog-discovery-lineage-propagation",
        "both sources registered; each discovery event creates one table + one column asset per discovered field; the financial hint makes the amount column confidential; after the invoice table is marked finance with a propagating financial label, the downstream board inherits finance + confidential through lineage; upstream lineage of the board lists both source tables",
        src1.status == StatusCode::CREATED
            && src2.status == StatusCode::CREATED
            && disc1.status == StatusCode::OK
            && disc1.body["created"] == json!(exp1)
            && disc2.status == StatusCode::OK
            && disc2.body["created"] == json!(exp2)
            && !inv_table.is_empty()
            && !pay_table.is_empty()
            && board.status == StatusCode::CREATED
            && e1.status == StatusCode::CREATED
            && e2.status == StatusCode::CREATED
            && mark.status.is_success()
            && label.status == StatusCode::OK
            && col_f.body["effective_classification"] == json!("confidential")
            && board_f.status == StatusCode::OK
            && marked_finance(&board_f.body)
            && board_f.body["effective_classification"] == json!("confidential")
            && up_ids.contains(&inv_table)
            && up_ids.contains(&pay_table),
        format!(
            "src={} {} disc1={} {} (exp {exp1}) disc2={} {} (exp {exp2}) board={} edges={} {} mark={} {} label={} col={} board_f={} up={up_ids:?}",
            src1.status,
            src2.status,
            disc1.status,
            disc1.text,
            disc2.status,
            disc2.text,
            board.status,
            e1.status,
            e2.status,
            mark.status,
            mark.text,
            label.status,
            col_f.body["effective_classification"],
            board_f.text
        ),
    );

    // ---------------------------------------------------------------------------------------
    // DEMO-18-03 ontology: synthetic multi-system dataset mapped to objects / links with markings,
    // plus the typed action the workflow will propose (new published version).
    let seeded = call(&http, Method::POST, format!("{api}/v1/demo/synthetic-dataset"), Some(&tk.olga), None).await;
    let current = get(&http, format!("{api}/v1/ontology"), &tk.olga).await;
    let mut def: OntologyDefinition = serde_json::from_value(current.body["definition"].clone()).unwrap();
    def.action_types.push(settle_invoice_action());
    let draft_v = call(
        &http,
        Method::POST,
        format!("{api}/v1/ontology/drafts"),
        Some(&tk.olga),
        Some(("application/json", serde_json::to_string(&def).unwrap())),
    )
    .await;
    let v_new = draft_v.body["version"].as_i64().unwrap_or(0);
    let published = call(&http, Method::POST, format!("{api}/v1/ontology/versions/{v_new}/publish"), Some(&tk.olga), None).await;
    let now_version = get(&http, format!("{api}/v1/ontology"), &tk.olga).await.body["version"].clone();
    let invoice = entity_id(&db, "invoice", "INV-n-1 (synthetic)").await;
    let customer = entity_id(&db, "customer", "Customer November%").await;
    let inv_search_f = get(&http, format!("{api}/v1/objects?type=invoice"), &tk.fiona).await;
    let inv_obj_f = get(&http, format!("{api}/v1/objects/{invoice}"), &tk.fiona).await;
    let path_f = get(&http, format!("{api}/v1/objects/{invoice}/path/{customer}"), &tk.fiona).await;
    let cust_a = get(&http, format!("{api}/v1/objects/{customer}"), &tk.alice).await;
    let inv_search_a = get(&http, format!("{api}/v1/objects?type=invoice"), &tk.alice).await;
    let inv_obj_a = get(&http, format!("{api}/v1/objects/{invoice}"), &tk.alice).await;
    let path_a = get(&http, format!("{api}/v1/objects/{invoice}/path/{customer}"), &tk.alice).await;
    let inv_obj_beth = get(&http, format!("{api}/v1/objects/{invoice}"), &tk.beth).await;
    restricted.push((
        "ontology",
        items(&inv_search_a).is_empty()
            && !inv_search_a.text.contains(&invoice)
            && inv_obj_a.status == StatusCode::NOT_FOUND
            && path_a.status == StatusCode::NOT_FOUND
            && inv_obj_beth.status == StatusCode::NOT_FOUND,
        format!(
            "alice search={} n={} object={} path={} beth object={}",
            inv_search_a.status,
            items(&inv_search_a).len(),
            inv_obj_a.status,
            path_a.status,
            inv_obj_beth.status
        ),
    ));
    record(
        "DEMO-18-03-ontology-objects-links-markings",
        "the synthetic dataset seeds (200); a new version adding the typed settle_invoice action is drafted (201) and published (200) and is current; the finance reader sees 5 finance-marked invoices with source evidence and the invoice -> contract -> customer path; the customer is visible to the restricted user",
        seeded.status == StatusCode::OK
            && draft_v.status == StatusCode::CREATED
            && published.status == StatusCode::OK
            && now_version == json!(v_new)
            && !invoice.is_empty()
            && !customer.is_empty()
            && items(&inv_search_f).len() == 5
            && inv_obj_f.status == StatusCode::OK
            && inv_obj_f.body["sources"][0]["evidence"]["id"].is_string()
            && path_f.status == StatusCode::OK
            && cust_a.status == StatusCode::OK,
        format!(
            "seed={} draft={} v={v_new} publish={} {} current={now_version} invoices={} inv={} path={} {} cust_alice={}",
            seeded.status,
            draft_v.status,
            published.status,
            published.text,
            items(&inv_search_f).len(),
            inv_obj_f.status,
            path_f.status,
            path_f.text,
            cust_a.status
        ),
    );

    // ---------------------------------------------------------------------------------------
    // DEMO-18-04 intelligence: the five financial-exposure questions, with labels.
    let qf = get(&http, format!("{api}/api/v1/intelligence/questions"), &tk.fiona).await;
    let qa = get(&http, format!("{api}/api/v1/intelligence/questions"), &tk.alice).await;
    let nov = |b: &Value| -> Value {
        b["q1_customers_with_financial_exposure"]
            .as_array()
            .and_then(|a| a.iter().find(|c| s(&c["customer"]).starts_with("Customer November")).cloned())
            .unwrap_or(Value::Null)
    };
    let (nf, na) = (nov(&qf.body), nov(&qa.body));
    let five =
        ["q1_customers_with_financial_exposure", "q2_affected_contracts", "q3_contributing_projects", "q4_evidence", "q5_visibility"]
            .iter()
            .all(|k| qf.body.get(*k).is_some());
    restricted.push((
        "intelligence-questions",
        qa.status == StatusCode::OK
            && na["overdue_minor"] == json!({})
            && qa.body["q5_visibility"]["not_visible_types"] == json!(["invoice"])
            && !qa.text.contains(&invoice),
        format!("alice q1 November overdue={} q5={}", na["overdue_minor"], qa.body["q5_visibility"]),
    ));
    record(
        "DEMO-18-04-five-questions-labelled",
        "the finance reader gets all five answers: 3 exposed customers; Customer November overdue {EUR: 4800000} labelled DERIVED and contract value at risk {EUR: 48000000} labelled INFERRED",
        qf.status == StatusCode::OK
            && five
            && qf.body["q1_customers_with_financial_exposure"].as_array().map(Vec::len) == Some(3)
            && nf["overdue_minor"] == json!({"EUR": 4_800_000})
            && nf["overdue_label"] == json!("DERIVED")
            && nf["contract_value_at_risk_minor"] == json!({"EUR": 48_000_000})
            && nf["contract_value_at_risk_label"] == json!("INFERRED"),
        format!("status={} five={five} november={nf}", qf.status),
    );

    // ---------------------------------------------------------------------------------------
    // DEMO-18-05 the insight and the Home feed.
    let ins_f = get(&http, format!("{api}/api/v1/intelligence/insights"), &tk.fiona).await;
    let insight = items(&ins_f)
        .into_iter()
        .find(|i| i["category"] == json!("financial_exposure") && s(&i["subject"]["object_id"]) == customer)
        .unwrap_or(Value::Null);
    let insight_id = s(&insight["id"]);
    let feed_f = get(&http, format!("{api}/api/v1/feed"), &tk.fiona).await;
    let in_feed = items(&feed_f).iter().any(|i| s(&i["id"]) == insight_id);
    let ins_a = get(&http, format!("{api}/api/v1/intelligence/insights"), &tk.alice).await;
    let feed_a = get(&http, format!("{api}/api/v1/feed"), &tk.alice).await;
    restricted.push((
        "insights-and-feed",
        ins_a.status == StatusCode::OK
            && !items(&ins_a).iter().any(marked_finance)
            && !ins_a.text.contains(&invoice)
            && feed_a.status == StatusCode::OK
            && !items(&feed_a).iter().any(marked_finance)
            && !feed_a.text.contains(&invoice),
        format!("alice insights={} feed={} (none finance-marked, no invoice id)", items(&ins_a).len(), items(&feed_a).len()),
    ));
    record(
        "DEMO-18-05-insight-in-home-feed",
        "an axiom.insight/v1 financial_exposure insight for Customer November, finance-marked, with a label and an EUR amount, appears in the finance reader's Home feed under the same stable id",
        ins_f.status == StatusCode::OK
            && insight_id.starts_with("ins_")
            && marked_finance(&insight)
            && insight["label"].is_string()
            && insight["amounts"]["EUR"].is_number()
            && feed_f.status == StatusCode::OK
            && feed_f.body["rules_version"] == json!("axiom.feed_rules/v1")
            && in_feed,
        format!("insight={insight} in_feed={in_feed}"),
    );

    // ---------------------------------------------------------------------------------------
    // DEMO-18-06 an outcome on a certified metric, baseline measured.
    let metric = call(
        &http,
        Method::POST,
        format!("{api}/api/v1/intelligence/metrics"),
        Some(&tk.olga),
        Some(("application/yaml", METRIC.to_string())),
    )
    .await;
    let certify_url = format!("{api}/api/v1/intelligence/metrics/overdue_by_segment/versions/1/certify");
    let cert_author = post(&http, certify_url.clone(), &tk.olga, json!({})).await;
    let cert_bob = post(&http, certify_url, &tk.bob, json!({})).await;
    let outcome_def = json!({
        "format": "axiom.outcome/v1", "name": OUTCOME, "title": "Reduce overdue EUR exposure (synthetic)", "category": "financial_risk",
        "kpi": {"metric": "overdue_by_segment", "metric_version": 1, "measure": "overdue_amount",
                "dimensions": {"currency": "EUR", "segment": "enterprise"}, "empty_as_zero": true},
        "direction": "decrease", "unit": "EUR_minor",
        "baseline": {"value": "4800000", "as_of": day(-1)}, "target": {"value": "0", "by": day(90)},
        "measurement": {"start": day(-1), "end": day(90)}, "owner": "finance-ops (synthetic)", "risk_class": "medium",
        "value_assumption": {"per_unit": "0.001", "currency": "EUR", "rationale": "1% of the recovered amount (assumption)"},
        "markings": ["finance"]
    });
    let outcome = post(&http, out(""), &tk.olga, outcome_def).await;
    let m1 = post(&http, out(&format!("/{OUTCOME}/measure")), &tk.olga, json!({})).await;
    let value = |r: &Resp| r.body["measurement"]["series"][0]["observation"]["value"].clone();
    let rec = post(
        &http,
        out(&format!("/{OUTCOME}/recommendations")),
        &tk.olga,
        json!({"insight_id": insight_id, "action_type": "settle_invoice", "rationale": "Settle the overdue EUR invoice behind the exposure (synthetic)"}),
    )
    .await;
    let rec_id = s(&rec.body["recommendation"]["id"]);
    let outcome_a = get(&http, out(&format!("/{OUTCOME}")), &tk.alice).await;
    let outcome_missing = get(&http, out("/no_such_outcome"), &tk.alice).await;
    let outcome_beth = get(&http, out(&format!("/{OUTCOME}")), &tk.beth).await;
    restricted.push((
        "outcome",
        outcome_a.status == StatusCode::NOT_FOUND
            && outcome_missing.status == StatusCode::NOT_FOUND
            && outcome_beth.status == StatusCode::NOT_FOUND,
        format!("alice outcome={} missing={} beth={}", outcome_a.status, outcome_missing.status, outcome_beth.status),
    ));
    record(
        "DEMO-18-06-outcome-on-certified-metric",
        "the metric is saved (201); its author cannot certify it (403); a different MFA human certifies it (200, certified); the finance-marked outcome pinned to metric v1 is created (201); the baseline measures 4800000.000000; a recommendation links the insight to settle_invoice (201)",
        metric.status == StatusCode::CREATED
            && cert_author.status == StatusCode::FORBIDDEN
            && cert_bob.status == StatusCode::OK
            && cert_bob.body["metric"]["certified"] == json!(true)
            && outcome.status == StatusCode::CREATED
            && m1.status == StatusCode::CREATED
            && value(&m1) == json!("4800000.000000")
            && rec.status == StatusCode::CREATED
            && !rec_id.is_empty(),
        format!(
            "metric={} author={} bob={} {} outcome={} {} m1={} {} rec={} {}",
            metric.status,
            cert_author.status,
            cert_bob.status,
            cert_bob.text,
            outcome.status,
            outcome.text,
            m1.status,
            value(&m1),
            rec.status,
            rec.text
        ),
    );

    // ---------------------------------------------------------------------------------------
    // DEMO-18-07 an M7 workflow, certified by a second MFA human, triggered by the insight.
    tk = login(&http, &kc).await;
    let agent = post(
        &http,
        agt(""),
        &tk.bob,
        json!({
            "agent_id": AGENT, "display_name": "Exposure settlement executor (synthetic)",
            "objective": "Execute the certified exposure workflow step; every write is approved by a second MFA human.",
            "purpose": "workflow_automation", "allowed_tools": [ONTOLOGY_SEARCH, ONTOLOGY_GET, PROPOSE_ACTION],
            "allowed_actions": ["settle_invoice"], "markings_ceiling": ["finance"], "max_classification": "confidential",
            "model_preference": [script::SCRIPT_MODEL], "mode": "approval_required"
        }),
    )
    .await;
    let wf_def = json!({
        "schema": "axiom.workflow/v1", "id": WORKFLOW, "name": "Overdue exposure settlement (synthetic)", "executor_agent": AGENT,
        "max_classification": "confidential", "markings_ceiling": ["finance"],
        "trigger": {"kind": "insight", "category": "financial_exposure"},
        "condition": format!("trigger.object.id == '{customer}'"),
        "steps": [{"name": "settle", "kind": "action", "action_type": "settle_invoice",
                   "parameters": {"invoice": invoice, "reason": "Record the settlement of the overdue invoice behind the exposure (synthetic)"}}]
    });
    let wf = post(&http, aut("/workflows"), &tk.olga, wf_def).await;
    let submit = post(&http, aut(&format!("/workflows/{WORKFLOW}/versions/1/submit")), &tk.olga, json!({})).await;
    let self_publish = post(&http, aut(&format!("/workflows/{WORKFLOW}/versions/1/publish")), &tk.olga, json!({})).await;
    let publish = post(&http, aut(&format!("/workflows/{WORKFLOW}/versions/1/publish")), &tk.bob, json!({})).await;
    let polled = auto.poll_insights(alpha, Utc::now()).await.unwrap();
    let repolled = auto.poll_insights(alpha, Utc::now()).await.unwrap();
    auto.run_until_idle(alpha, 5).await.unwrap();
    let runs = get(&http, aut("/runs"), &tk.olga).await;
    let run_id = polled.created.first().map(Uuid::to_string).unwrap_or_default();
    let listed = items(&runs).iter().any(|r| s(&r["id"]) == run_id && r["workflow"] == json!(WORKFLOW));
    let view = get(&http, aut(&format!("/runs/{run_id}")), &tk.olga).await;
    let did = s(&view.body["steps"][0]["draft_id"]);
    let wf_a = get(&http, aut(&format!("/workflows/{WORKFLOW}")), &tk.alice).await;
    let run_a = get(&http, aut(&format!("/runs/{run_id}")), &tk.alice).await;
    let wf_beth = get(&http, aut(&format!("/workflows/{WORKFLOW}")), &tk.beth).await;
    restricted.push((
        "workflow",
        wf_a.status == StatusCode::NOT_FOUND && run_a.status == StatusCode::NOT_FOUND && wf_beth.status == StatusCode::NOT_FOUND,
        format!("alice workflow={} run={} beth workflow={}", wf_a.status, run_a.status, wf_beth.status),
    ));
    record(
        "DEMO-18-07-workflow-triggered-by-insight",
        "the MFA admin registers the executor agent (201); the owner creates (201) and submits the insight-triggered workflow; the owner cannot publish it (403); a second MFA human publishes it (200); polling the insight feed starts exactly one run (the condition keeps it to Customer November) and re-polling starts none; the run waits for approval on an M5 draft",
        agent.status == StatusCode::CREATED
            && wf.status == StatusCode::CREATED
            && submit.status == StatusCode::OK
            && self_publish.status == StatusCode::FORBIDDEN
            && publish.status == StatusCode::OK
            && polled.created.len() == 1
            && repolled.created.is_empty()
            && listed
            && view.status == StatusCode::OK
            && view.body["status"] == json!("waiting_for_approval")
            && !did.is_empty(),
        format!(
            "agent={} {} wf={} {} submit={} self={} publish={} {} polled={} repolled={} view={} {}",
            agent.status,
            agent.text,
            wf.status,
            wf.text,
            submit.status,
            self_publish.status,
            publish.status,
            publish.text,
            polled.created.len(),
            repolled.created.len(),
            view.status,
            view.text
        ),
    );

    // ---------------------------------------------------------------------------------------
    // DEMO-18-08 the agent draft with its dry-run diff; nothing written yet.
    let draft = get(&http, agt(&format!("/drafts/{did}")), &tk.bob).await;
    let modify =
        draft.body["diff"]["edits"].as_array().and_then(|e| e.iter().find(|x| x["op"] == json!("modify")).cloned()).unwrap_or(Value::Null);
    let paid_before = invoice_paid(&db, &invoice).await;
    let draft_a = get(&http, agt(&format!("/drafts/{did}")), &tk.alice).await;
    let drafts_a = get(&http, agt("/drafts"), &tk.alice).await;
    restricted.push((
        "agent-draft",
        draft_a.status == StatusCode::NOT_FOUND && items(&drafts_a).is_empty(),
        format!("alice draft={} list={}", draft_a.status, items(&drafts_a).len()),
    ));
    record(
        "DEMO-18-08-agent-draft-dry-run-diff",
        "the reviewer sees the pending draft (requires approval) for settle_invoice on the invoice with a dry-run diff modifying paid -> true and days_overdue -> 0; the invoice itself is still unpaid",
        draft.status == StatusCode::OK
            && draft.body["status"] == json!("pending_approval")
            && draft.body["draft"]["policy_result"] == json!("requires_approval")
            && s(&draft.body["parameters"]["invoice"]) == invoice
            && modify["after"]["paid"] == json!(true)
            && modify["after"]["days_overdue"] == json!(0)
            && paid_before == Some(false),
        format!("draft={} {} paid_before={paid_before:?}", draft.status, draft.text),
    );

    // ---------------------------------------------------------------------------------------
    // DEMO-18-09 approval: refused for the requester and for a non-MFA admin, approved by a
    // second MFA human.
    let decide = agt(&format!("/drafts/{did}/decision"));
    let by_owner = post(&http, decide.clone(), &tk.olga, json!({"decision": "approve", "version": 1})).await;
    let by_nomfa = post(&http, decide.clone(), &tk.nomfa, json!({"decision": "approve", "version": 1})).await;
    let paid_mid = invoice_paid(&db, &invoice).await;
    let by_bob = post(&http, decide, &tk.bob, json!({"decision": "approve", "version": 1})).await;
    record(
        "DEMO-18-09-approval-sod-and-mfa",
        "the requester (workflow owner) is refused (403 problem+json); an administrator without MFA is refused with 404 problem+json (the administrator grant requires MFA, so without it no grant applies: hidden == missing); nothing is written; a different MFA human approves (200, approved, execution job queued)",
        by_owner.status == StatusCode::FORBIDDEN
            && by_owner.problem
            && by_nomfa.status == StatusCode::NOT_FOUND
            && by_nomfa.problem
            && paid_mid == Some(false)
            && by_bob.status == StatusCode::OK
            && by_bob.body["status"] == json!("approved"),
        format!(
            "owner={} {} nomfa={} {} paid_mid={paid_mid:?} bob={} {}",
            by_owner.status, by_owner.text, by_nomfa.status, by_nomfa.text, by_bob.status, by_bob.text
        ),
    );

    // ---------------------------------------------------------------------------------------
    // DEMO-18-10 governed execution, audit and outbox.
    let exec = m5.run_until_idle(alpha, 5).await.unwrap();
    auto.wake_waiting(alpha).await.unwrap();
    auto.run_until_idle(alpha, 5).await.unwrap();
    let done = get(&http, aut(&format!("/runs/{run_id}")), &tk.olga).await;
    let paid_after = invoice_paid(&db, &invoice).await;
    let approved_audit = count(
        &db,
        "SELECT count(*) FROM axiom.audit_events WHERE resource_id = $1 AND action = 'approved' AND approval_ref IS NOT NULL",
        &did,
    )
    .await;
    // A trigger-started run is audited as `create` (service principal) and `complete`; the
    // insights of the other exposed customers are audited as `trigger_condition_false`.
    let run_audit = count(
        &db,
        "SELECT count(DISTINCT action) FROM axiom.audit_events WHERE resource_id = $1 AND action IN ('create', 'complete')",
        &run_id,
    )
    .await;
    let cond_false =
        count(&db, "SELECT count(*) FROM axiom.audit_events WHERE resource_id = $1 AND action = 'trigger_condition_false'", WORKFLOW).await;
    let denials = count(
        &db,
        "SELECT count(*) FROM axiom.audit_events WHERE resource_type = 'agent_draft' AND decision = 'deny' AND tenant_id = $1::uuid",
        T_ALPHA,
    )
    .await;
    let events: Vec<Value> =
        sqlx::query_scalar("SELECT payload FROM axiom.outbox_events WHERE tenant_id = $1::uuid AND event_type = 'outcomes.action_taken'")
            .bind(T_ALPHA)
            .fetch_all(&db.admin)
            .await
            .unwrap();
    let ev = events.first().cloned().unwrap_or(Value::Null);
    record(
        "DEMO-18-10-governed-execution-audit-outbox",
        "the M5 worker executes the approved draft once; the run succeeds; the invoice is now paid; the approval is audited with its approval reference, the trigger-started run's create and complete are audited, the other customers' insights are audited as trigger_condition_false, the refused decisions are audited as denials; exactly one outcomes.action_taken event (source automation, completed, approval_ref, the invoice as target, the insight id) is in the outbox",
        exec.iter().any(|p| matches!(p, Processed::Executed { .. }))
            && done.body["status"] == json!("succeeded")
            && paid_after == Some(true)
            && approved_audit >= 1
            && run_audit == 2
            && cond_false >= 1
            && denials >= 1
            && events.len() == 1
            && ev["source"] == json!("automation")
            && ev["status"] == json!("completed")
            && ev["approval_ref"].is_string()
            && ev["targets"].as_array().is_some_and(|t| t.contains(&json!(invoice)))
            && s(&ev["insight_id"]) == insight_id,
        format!(
            "exec={exec:?} run={} paid_after={paid_after:?} approved_audit={approved_audit} run_audit={run_audit} cond_false={cond_false} denials={denials} events={events:?}",
            done.body["status"]
        ),
    );

    // ---------------------------------------------------------------------------------------
    // DEMO-18-11 the action_taken event ingested by M6 (relayed as emitted), plus the outcome
    // owner's attestation that links this execution to the outcome (M6 counts only attested
    // actions for attribution; the M7 event carries no outcome name).
    tk = login(&http, &kc).await;
    let relay = post(&http, out("/actions"), &tk.olga, ev.clone()).await;
    let relay_again = post(&http, out("/actions"), &tk.olga, ev.clone()).await;
    let attested = json!({
        "schema": "axiom.action_taken/v1", "event_id": Uuid::new_v4(), "idempotency_key": format!("demo18-attest-{run_id}"),
        "action_type": "settle_invoice", "source": "automation", "executed_by": ev["executed_by"], "status": "completed",
        "occurred_at": ev["occurred_at"], "outcome": OUTCOME, "recommendation_id": rec_id, "insight_id": insight_id,
        "targets": ev.get("targets").cloned().unwrap_or(json!([])), "approval_ref": ev["approval_ref"], "markings": ["finance"]
    });
    let attest = post(&http, out("/actions"), &tk.olga, attested).await;
    record(
        "DEMO-18-11-action-taken-ingested",
        "the outbox event is accepted by the M6 ingestion route exactly as emitted (201, created) and its redelivery is idempotent (200, created=false); the outcome owner's attested record of the same execution (outcome, recommendation, insight, approval reference) is accepted (201)",
        relay.status == StatusCode::CREATED
            && relay.body["created"] == json!(true)
            && relay_again.status == StatusCode::OK
            && relay_again.body["created"] == json!(false)
            && attest.status == StatusCode::CREATED,
        format!("relay={} {} again={} attest={} {}", relay.status, relay.text, relay_again.status, attest.status, attest.text),
    );

    // ---------------------------------------------------------------------------------------
    // DEMO-18-12 the KPI re-measured.
    tokio::time::sleep(StdDuration::from_millis(1100)).await;
    let m2 = post(&http, out(&format!("/{OUTCOME}/measure")), &tk.olga, json!({})).await;
    let rep = get(&http, out(&format!("/{OUTCOME}")), &tk.fiona).await;
    record(
        "DEMO-18-12-kpi-remeasured",
        "after the governed settlement the KPI measures 0.000000 and the finance reader's outcome status is verified",
        m2.status == StatusCode::CREATED && value(&m2) == json!("0.000000") && rep.body["progress"]["status"] == json!("verified"),
        format!("m2={} {} progress={}", m2.status, value(&m2), rep.body["progress"]),
    );

    // ---------------------------------------------------------------------------------------
    // DEMO-18-13 attribution (INFERRED) and the contracted ledger entry.
    let a = &rep.body["attribution"];
    let contract = json!({
        "format": "axiom.outcome_contract/v1", "name": CONTRACT, "title": "Overdue settlement success fee (synthetic)",
        "outcome": OUTCOME, "outcome_version": 1, "currency": "EUR",
        "success_fee": {"rate": "0.02", "kpi_unit_value": "0.01"}, "cap": "5000",
        "basis": "measured_improvement", "billing_period": {"start": day(-1), "end": day(90)}
    });
    let c = post(&http, out("/contracts"), &tk.olga, contract).await;
    let approve_url = out(&format!("/contracts/{CONTRACT}/versions/1/approve"));
    let c_author = post(&http, approve_url.clone(), &tk.olga, json!({})).await;
    let c_nomfa = post(&http, approve_url.clone(), &tk.nomfa, json!({})).await;
    let c_bob = post(&http, approve_url, &tk.bob, json!({})).await;
    let fee =
        post(&http, out("/ledger/contracted"), &tk.olga, json!({"contract": CONTRACT, "version": 1, "idempotency_key": "demo18-fee-1"}))
            .await;
    let entry = &fee.body["entry"];
    let entry_id = s(&entry["id"]);
    let ledger_a = get(&http, out("/ledger"), &tk.alice).await;
    let totals_a = get(&http, out("/ledger/totals"), &tk.alice).await;
    restricted.push((
        "ledger",
        ledger_a.body["entries"] == json!([]) && totals_a.body["totals"] == json!({}),
        format!("alice entries={} totals={}", ledger_a.body["entries"], totals_a.body["totals"]),
    ));
    record(
        "DEMO-18-13-attribution-and-contracted-ledger",
        "attribution before_after: measured improvement 4800000.000000 DERIVED, attributed INFERRED, the share linked to the recommendation; the contract is created (201); approval refused for its author (403) and for the administrator without MFA (403); approved by a second MFA human (200); contracted entry 960.000000 EUR DERIVED, uncertified (201)",
        a["method"] == json!("before_after")
            && a["measured_improvement"] == json!("4800000.000000")
            && a["measured_label"] == json!("DERIVED")
            && a["attributed_label"] == json!("INFERRED")
            && a["shares"][0]["recommendation_id"] == json!(rec_id)
            && c.status == StatusCode::CREATED
            && c_author.status == StatusCode::FORBIDDEN
            && c_nomfa.status == StatusCode::FORBIDDEN
            && c_bob.status == StatusCode::OK
            && c_bob.body["contract"]["approved"] == json!(true)
            && fee.status == StatusCode::CREATED
            && entry["kind"] == json!("contracted")
            && entry["amount"] == json!("960.000000")
            && entry["currency"] == json!("EUR")
            && entry["label"] == json!("DERIVED")
            && entry["certified"] == json!(false),
        format!(
            "attribution={a} contract={} author={} nomfa={} bob={} {} fee={} {}",
            c.status, c_author.status, c_nomfa.status, c_bob.status, c_bob.text, fee.status, fee.text
        ),
    );

    // ---------------------------------------------------------------------------------------
    // DEMO-18-14 compensation: the governed write is rolled back and the fee reversed.
    let run_comp = post(&http, aut(&format!("/runs/{run_id}/compensate")), &tk.bob, json!({"reason": "synthetic rollback"})).await;
    let comp_url = agt(&format!("/drafts/{did}/compensate"));
    let comp_owner = post(&http, comp_url.clone(), &tk.olga, json!({"reason": "undo"})).await;
    let comp_bob = post(&http, comp_url, &tk.bob, json!({"reason": "synthetic rollback of the settlement"})).await;
    let paid_restored = invoice_paid(&db, &invoice).await;
    let rev_author = post(&http, out(&format!("/ledger/{entry_id}/reverse")), &tk.olga, json!({"reason": "author"})).await;
    let rev =
        post(&http, out(&format!("/ledger/{entry_id}/reverse")), &tk.bob, json!({"reason": "settlement compensated (synthetic)"})).await;
    tokio::time::sleep(StdDuration::from_millis(1100)).await;
    let m3 = post(&http, out(&format!("/{OUTCOME}/measure")), &tk.olga, json!({})).await;
    let totals_f = get(&http, out("/ledger/totals"), &tk.fiona).await;
    let net = s(&totals_f.body["totals"]["EUR"]["fact_uncertified"]).parse::<f64>().unwrap_or(-1.0);
    record(
        "DEMO-18-14-compensation",
        "a succeeded run cannot be compensated as a run (409); the requester cannot compensate the draft (409: the draft state machine has no requester compensation); a second MFA human applies the recorded compensation (200, compensated) and the invoice is unpaid again; the fee entry cannot be reversed by its author (403) but is reversed by another human (201, reversal -960.000000); the KPI re-measures 4800000.000000 and the finance reader's EUR fact total nets to 0",
        run_comp.status == StatusCode::CONFLICT
            && comp_owner.status == StatusCode::CONFLICT
            && comp_bob.status == StatusCode::OK
            && comp_bob.body["status"] == json!("compensated")
            && paid_restored == Some(false)
            && rev_author.status == StatusCode::FORBIDDEN
            && rev.status == StatusCode::CREATED
            && rev.body["entry"]["kind"] == json!("reversal")
            && rev.body["entry"]["amount"] == json!("-960.000000")
            && m3.status == StatusCode::CREATED
            && value(&m3) == json!("4800000.000000")
            && net.abs() < f64::EPSILON,
        format!(
            "run_comp={} owner={} {} bob={} {} paid={paid_restored:?} rev_author={} rev={} {} m3={} totals={}",
            run_comp.status,
            comp_owner.status,
            comp_owner.text,
            comp_bob.status,
            comp_bob.text,
            rev_author.status,
            rev.status,
            rev.text,
            value(&m3),
            totals_f.text
        ),
    );

    // ---------------------------------------------------------------------------------------
    // DEMO-18-15 the restricted user saw none of the finance-marked data at any step.
    let ok = restricted.iter().all(|(_, ok, _)| *ok);
    let detail: Vec<String> = restricted.iter().map(|(step, ok, d)| format!("{step}: {ok} ({d})")).collect();
    record(
        "DEMO-18-15-restricted-user-sees-no-finance-data",
        "at every step the analyst without the finance marking gets 404 (hidden == missing) or empty results for the finance-marked catalog assets, invoices, path, outcome, workflow, run, draft and ledger, and no finance-marked or invoice-bearing insight / feed / answer; another tenant's analyst gets 404",
        ok,
        detail.join("; "),
    );

    // ---------------------------------------------------------------------------------------
    // DEMO-18-16 a verified readiness report built from this run's evidence lists these ids.
    tk = login(&http, &kc).await;
    let mut ing = Ingested::default();
    ingest_text("demo-e2e-18.jsonl", &own_evidence(&started), &mut ing);
    let key = SigningKey::new(b"demo18-test-ledger-key-0123456789abcdef-not-a-secret").unwrap();
    let (ledger, report) = Report::generate(Inputs {
        matrix: include_str!("../../../compliance/control_matrix.csv"),
        overlay: include_str!("../../../compliance/assurance/control_overlay.csv"),
        evidence_map: include_str!("../../../compliance/assurance/evidence_map.csv"),
        ai_register: include_str!("../../../compliance/assurance/ai_register.json"),
        ingested: ing,
        run_id: "demo-e2e-18".into(),
        git_commit: axiom_evidence::git_commit().into(),
        now: Utc::now().to_rfc3339(),
        ledger_file: "evidence-ledger.jsonl".into(),
        key: Some(&key),
    })
    .unwrap();
    let (verified, _) = Report::load_verified(&serde_json::to_string(&report).unwrap(), &ledger.to_jsonl().unwrap(), Some(&key)).unwrap();
    let assurance = spawn(AppState::new(validator(&kc), e.clone(), db.tdb.clone(), limits).with_assurance_report(verified)).await;
    let ctl = get(&http, format!("{assurance}/api/v1/assurance/controls/AX-GOV-004"), &tk.bob).await;
    let ev_list = get(&http, format!("{assurance}/api/v1/assurance/controls/AX-GOV-004/evidence"), &tk.bob).await;
    let refs = ev_list.body["data"]["evidence"].as_array().cloned().unwrap_or_default();
    let demo_ref = refs.iter().any(|r| {
        r["suite"] == json!(SUITE)
            && s(&r["test_id"]).starts_with("DEMO-18-09")
            && r["status"] == json!("pass")
            && s(&r["entry_hash"]).len() == 64
    });
    let alice_view = get(&http, format!("{assurance}/api/v1/assurance/controls/AX-GOV-004/evidence"), &tk.alice).await;
    record(
        "DEMO-18-16-readiness-report-lists-demo-evidence",
        "a readiness report generated and verified (signed ledger) from this run's DEMO-18 records serves AX-GOV-004 (segregation of duties, full coverage row) as implemented_tested with the DEMO-18-09 record (pass, ledger entry hash); the restricted analyst is refused",
        ctl.status == StatusCode::OK
            && ctl.body["data"]["status"] == json!("implemented_tested")
            && ev_list.status == StatusCode::OK
            && demo_ref
            && alice_view.status == StatusCode::FORBIDDEN,
        format!(
            "control={} {} evidence_refs={} demo_ref={demo_ref} alice={}",
            ctl.status,
            ctl.body["data"]["status"],
            refs.len(),
            alice_view.status
        ),
    );
}
