//! HTTP-level tests of the M10 routes against REAL PostgreSQL 18 with tokens from the in-process
//! ES256 test issuer (the same validator, authentication middleware, central enforcer, durable
//! permits, tenant binding and audit as production; Keycloak-issued tokens are exercised by the
//! other API e2e suites). Synthetic Salesforce-shaped fixture connector only; no vendor is called.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use axiom_api::{AppState, DataIntelRuntime, RateLimits, router};
use axiom_authorization::{Enforcer, default_policy};
use axiom_cloud::{SecretProvider, SecretValue};
use axiom_cloud_local::MemorySecretStore;
use axiom_connector_sdk::connector::Connector;
use axiom_dataintel::fixtures::FixtureConnector;
use axiom_evidence::Evidence;
use axiom_identity::testing::TestIssuer;
use axiom_identity::{InMemoryRevocations, StaticJwks, TokenValidator, ValidatorConfig};
use axiom_ontology::model::{DataType, ObjectType, PropertyDef};
use axiom_ontology_store_pg::store as ostore;
use axiom_tenancy::{ActorType, TenantContext, TenantId};
use axiom_testkit::TestDb;
use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use chrono::{Duration, TimeZone, Utc};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;

const SUITE: &str = "dataintel-api-e2e";
const CONTROLS: &[&str] =
    &["DIRECTIVE-M10-DATA-INTEL", "SOC2-CC6.1", "SOC2-CC6.3", "SOC2-CC7.2", "ISO27001-A.5.15", "OWASP-A01", "RFC9457"];
const ISS: &str = "https://id.test.invalid/realms/axiom-dataintel";
const AUD: &str = "axiom-api";

fn record(id: &str, expected: &str, ok: bool, actual: String) {
    Evidence::new(SUITE, id).controls(CONTROLS).expected(expected).outcome(ok, actual.clone());
    assert!(ok, "{id}: expected {expected}; actual {actual}");
}

#[derive(Debug)]
struct Rt {
    alpha: Uuid,
    sf: Arc<FixtureConnector>,
    secrets: Arc<MemorySecretStore>,
    /// Every other tenant's (empty) secret namespace.
    other_secrets: Arc<MemorySecretStore>,
}

impl DataIntelRuntime for Rt {
    fn connector(&self, tenant: Uuid, connector: &str, connection: &str) -> Option<Arc<dyn Connector>> {
        (tenant == self.alpha && connector == "salesforce" && connection == "prod").then(|| self.sf.clone() as Arc<dyn Connector>)
    }
    fn secrets(&self, tenant: Uuid) -> Arc<dyn SecretProvider> {
        if tenant == self.alpha { self.secrets.clone() } else { self.other_secrets.clone() }
    }
}

fn prop(n: &str, t: DataType, required: bool) -> PropertyDef {
    PropertyDef { api_name: n.into(), display_name: n.into(), data_type: t, required, ..PropertyDef::default() }
}

struct Env {
    db: TestDb,
    app: Router,
    issuer: TestIssuer,
    alpha: Uuid,
    beta: Uuid,
}

async fn env() -> Env {
    let db = TestDb::create().await;
    let alpha = db.provision_tenant("dataintel-api-a").await;
    let beta = db.provision_tenant("dataintel-api-b").await;
    let mut def = axiom_ontology_store_pg::usecase::definition();
    def.object_types.push(ObjectType {
        api_name: "customer_account".into(),
        display_name: "Customer account (synthetic)".into(),
        properties: vec![
            prop("account_name", DataType::String, true),
            prop("industry", DataType::String, false),
            prop("annual_revenue", DataType::Decimal, false),
            prop("domain", DataType::String, false),
            prop("tier", DataType::String, false),
            prop("last_modified", DataType::Timestamp, false),
        ],
        shared_properties: vec![],
        implements: vec![],
        classification: "internal".into(),
        markings: vec![],
        title_property: Some("account_name".into()),
        source_mappings: vec![],
    });
    let e = Enforcer::new();
    for t in [alpha, beta] {
        let mut tx = db.begin(&TenantContext::new(TenantId::from_uuid(t), "seed", ActorType::Service, "seed")).await.unwrap();
        let v = ostore::save_draft(tx.conn(), &def, "seed").await.unwrap();
        ostore::publish(tx.conn(), v, "seed").await.unwrap();
        tx.commit().await.unwrap();
        // M10 grants come from the central default policy (no self-installed grants).
        e.bootstrap_policy(default_policy(t)).unwrap();
    }
    let sf = FixtureConnector::salesforce();
    let t0 = Utc.with_ymd_and_hms(2026, 11, 1, 10, 0, 0).unwrap();
    for (i, (id, name)) in
        [("001SYN0000000001", "Example Alpha Ltd"), ("001SYN0000000002", "Example Beta"), ("001SYN0000000003", "Example Gamma")]
            .into_iter()
            .enumerate()
    {
        let at = t0 + Duration::minutes(i as i64);
        sf.put("Account", id, json!({"Id": id, "Name": name, "Industry": "Software", "AnnualRevenue": 1000, "Website": "example.test", "Synthetic_Tier__c": "Gold", "SystemModstamp": at.to_rfc3339()}), at);
    }
    let secrets = Arc::new(MemorySecretStore::default());
    secrets.put_secret("connectors-salesforce-prod-v2", &SecretValue::new(b"synthetic-secret".to_vec())).await.unwrap();
    let issuer = TestIssuer::new(ISS, AUD);
    let validator =
        TokenValidator::new(ValidatorConfig::new(ISS, AUD), Arc::new(StaticJwks(issuer.jwks())), Arc::new(InMemoryRevocations::default()));
    let st = AppState::new(validator, e, db.tdb.clone(), RateLimits { capacity: 10_000.0, refill_per_sec: 1_000.0 })
        .with_dataintel_runtime(Arc::new(Rt { alpha, sf: Arc::new(sf), secrets, other_secrets: Arc::new(MemorySecretStore::default()) }));
    Env { app: router(st), db, issuer, alpha, beta }
}

impl Env {
    fn tok(&self, sub: &str, tenant: Uuid, roles: &[&str], mfa: bool, service: bool) -> String {
        let mut c = self.issuer.claims(sub, &tenant.to_string(), roles);
        if !mfa {
            c["amr"] = json!(["pwd"]);
        }
        if service {
            c["client_id"] = json!("synthetic-service");
        }
        self.issuer.sign(&c)
    }
    async fn call(
        &self,
        method: Method,
        path: &str,
        tok: Option<&str>,
        body: Option<Value>,
        headers: &[(&str, String)],
    ) -> (StatusCode, Value, String) {
        let mut b = Request::builder().method(method).uri(path).header("x-request-id", "dataintel-e2e-0001");
        if let Some(t) = tok {
            b = b.header("authorization", format!("Bearer {t}"));
        }
        for (k, v) in headers {
            b = b.header(*k, v);
        }
        let req = match body {
            Some(v) => b.header("content-type", "application/json").body(Body::from(v.to_string())).unwrap(),
            None => b.body(Body::empty()).unwrap(),
        };
        let resp = self.app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let ct = resp.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
        let bytes = axum::body::to_bytes(resp.into_body(), 8 * 1024 * 1024).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null), ct)
    }
}

const BASE: &str = "/api/v1/data-intel";

#[tokio::test]
async fn da_001_mapping_lifecycle_over_http_with_sod_mfa_tenancy_and_provenance() {
    let e = env().await;
    let ana = e.tok("ana", e.alpha, &["axiom-ontology-admin"], true, false);
    let sid = e.tok("sid", e.alpha, &["axiom-data-steward"], true, false);
    let sid_nomfa = e.tok("sid", e.alpha, &["axiom-data-steward"], false, false);
    let viewer = e.tok("vic", e.alpha, &["axiom-viewer"], true, false);
    let svc = e.tok("svc", e.alpha, &["axiom-data-steward"], true, true);
    let eve = e.tok("eve", e.beta, &["axiom-ontology-admin"], true, false);

    let (s, _, ct) = e.call(Method::GET, &format!("{BASE}/mappings"), None, None, &[]).await;
    record(
        "DA-001-unauthenticated",
        "401 problem+json",
        s == StatusCode::UNAUTHORIZED && ct.starts_with("application/problem+json"),
        format!("{s} {ct}"),
    );

    let (s, b, _) = e.call(Method::POST, &format!("{BASE}/connections/salesforce/prod/discover"), Some(&ana), None, &[]).await;
    record(
        "DA-002-discover",
        "200, snapshot v1 with a custom object",
        s == StatusCode::OK && b["outcome"]["snapshot"]["version"] == 1 && b["outcome"]["snapshot"]["custom_object_count"] == 1,
        format!("{s} {b}"),
    );
    let (s, b, _) = e.call(Method::POST, &format!("{BASE}/connections/salesforce/prod/discover"), Some(&viewer), None, &[]).await;
    record("DA-003-discover-denied", "viewer: 403", s == StatusCode::FORBIDDEN, format!("{s} {b}"));

    let (s, b, _) = e
        .call(
            Method::POST,
            &format!("{BASE}/connections/salesforce/prod/suggest"),
            Some(&ana),
            Some(json!({"object": "Account", "target_type": "customer_account"})),
            &[],
        )
        .await;
    let spec = b["suggestion"]["spec"].clone();
    record(
        "DA-004-suggest",
        "200 and a valid suggested spec",
        s == StatusCode::OK && b["suggestion"]["issues"] == json!([]) && spec["source_object"] == "Account",
        format!("{s} {b}"),
    );

    let (s, m, _) =
        e.call(Method::POST, &format!("{BASE}/mappings"), Some(&ana), Some(json!({"key": "sf_account", "spec": spec})), &[]).await;
    let id = m["id"].as_str().unwrap_or_default().to_string();
    record(
        "DA-005-create",
        "201 draft authored by ana",
        s == StatusCode::CREATED && m["status"] == "draft" && m["author"] == "ana",
        format!("{s} {m}"),
    );
    let (s, m, _) = e.call(Method::POST, &format!("{BASE}/mappings/{id}/submit"), Some(&ana), None, &[]).await;
    record("DA-006-submit", "200 in_review", s == StatusCode::OK && m["status"] == "in_review", format!("{s} {m}"));

    let (s, _, _) = e.call(Method::POST, &format!("{BASE}/mapping-keys/sf_account/sync"), Some(&ana), None, &[]).await;
    record("DA-007-no-sync-before-approval", "sync of an unapproved mapping: 403", s == StatusCode::FORBIDDEN, format!("{s}"));

    let approve = json!({"decision": "approve", "note": "checked"});
    let (s1, _, _) = e.call(Method::POST, &format!("{BASE}/mappings/{id}/decision"), Some(&ana), Some(approve.clone()), &[]).await;
    let (s2, _, _) = e.call(Method::POST, &format!("{BASE}/mappings/{id}/decision"), Some(&sid_nomfa), Some(approve.clone()), &[]).await;
    let (s3, _, _) = e.call(Method::POST, &format!("{BASE}/mappings/{id}/decision"), Some(&svc), Some(approve.clone()), &[]).await;
    let (s4, m, _) = e.call(Method::POST, &format!("{BASE}/mappings/{id}/decision"), Some(&sid), Some(approve), &[]).await;
    record(
        "DA-008-approval",
        "author 403, steward without MFA 403, machine 403, MFA steward 200 approved",
        s1 == StatusCode::FORBIDDEN
            && s2 == StatusCode::FORBIDDEN
            && s3 == StatusCode::FORBIDDEN
            && s4 == StatusCode::OK
            && m["status"] == "approved"
            && m["decided_by"] == "sid",
        format!("{s1} {s2} {s3} {s4} {m}"),
    );
    let denials: i64 =
        sqlx::query_scalar("SELECT count(*) FROM axiom.audit_events WHERE resource_type = 'data_mapping' AND decision = 'deny'")
            .fetch_one(&e.db.admin)
            .await
            .unwrap_or(-1);
    record("DA-009-denials-audited", "denied approvals are in the audit trail", denials >= 2, format!("{denials}"));

    let (s, b, _) =
        e.call(Method::POST, &format!("{BASE}/mapping-keys/sf_account/sync"), Some(&ana), Some(json!({"page_size": 2})), &[]).await;
    record(
        "DA-010-sync",
        "finished, 3 created over 2 pages",
        s == StatusCode::OK && b["state"] == "finished" && b["summary"]["counts"]["created"] == 3 && b["summary"]["counts"]["pages"] == 2,
        format!("{s} {b}"),
    );

    let ent: Uuid = sqlx::query_scalar(
        "SELECT entity_id FROM axiom.di_record_ledger WHERE mapping_key = 'sf_account' AND record_id = '001SYN0000000001'",
    )
    .fetch_one(&e.db.admin)
    .await
    .unwrap();
    let (s, b, _) = e.call(Method::GET, &format!("{BASE}/entities/{ent}/provenance"), Some(&ana), None, &[]).await;
    let (s_eve, _, _) = e.call(Method::GET, &format!("{BASE}/entities/{ent}/provenance"), Some(&eve), None, &[]).await;
    record(
        "DA-011-provenance",
        "author sees field-level provenance; another tenant gets 404",
        s == StatusCode::OK
            && b["items"].as_array().is_some_and(|a| a.iter().any(|p| p["field"] == "Name" && p["record_id"] == "001SYN0000000001"))
            && s_eve == StatusCode::NOT_FOUND,
        format!("{s} {s_eve} {b}"),
    );

    let (s1, _, _) = e.call(Method::GET, &format!("{BASE}/mappings/{id}"), Some(&eve), None, &[]).await;
    let (s2, l, _) = e.call(Method::GET, &format!("{BASE}/mappings"), Some(&eve), None, &[]).await;
    let (s3, _, _) = e.call(Method::GET, &format!("{BASE}/mappings"), Some(&ana), None, &[("x-axiom-tenant", e.beta.to_string())]).await;
    record(
        "DA-012-tenant-isolation",
        "beta: alpha mapping 404, list empty; tenant header naming another tenant 403",
        s1 == StatusCode::NOT_FOUND && s2 == StatusCode::OK && l["items"] == json!([]) && s3 == StatusCode::FORBIDDEN,
        format!("{s1} {s2} {l} {s3}"),
    );

    let (s, t, _) = e.call(Method::POST, &format!("{BASE}/connections/salesforce/prod/test"), Some(&ana), None, &[]).await;
    let (s_b, _, _) = e.call(Method::POST, &format!("{BASE}/connections/salesforce/prod/test"), Some(&eve), None, &[]).await;
    let (s_h, h, _) = e.call(Method::GET, &format!("{BASE}/connections/salesforce/prod/health"), Some(&ana), None, &[]).await;
    record(
        "DA-013-connection-test-and-health",
        "test ok; no connector for beta => 503; health healthy",
        s == StatusCode::OK
            && t["ok"] == true
            && s_b == StatusCode::SERVICE_UNAVAILABLE
            && s_h == StatusCode::OK
            && h["state"] == "healthy",
        format!("{s} {t} {s_b} {s_h} {h}"),
    );

    let (s1, _, _) = e
        .call(
            Method::POST,
            &format!("{BASE}/connections/salesforce/prod/credentials"),
            Some(&ana),
            Some(json!({"secret_ref": "Bearer synthetic.token=="})),
            &[],
        )
        .await;
    let (s2, c, _) = e
        .call(
            Method::POST,
            &format!("{BASE}/connections/salesforce/prod/credentials"),
            Some(&ana),
            Some(json!({"secret_ref": "connectors-salesforce-prod-v2"})),
            &[],
        )
        .await;
    let (s3, g, _) = e.call(Method::GET, &format!("{BASE}/connections/salesforce/prod/credentials"), Some(&ana), None, &[]).await;
    record(
        "DA-014-credential-rotation",
        "plaintext refused 422; existing secret reference 201 v1; read shows the reference only",
        s1 == StatusCode::UNPROCESSABLE_ENTITY
            && s2 == StatusCode::CREATED
            && c["version"] == 1
            && s3 == StatusCode::OK
            && g["secret_ref"] == "connectors-salesforce-prod-v2"
            && !g.to_string().contains("synthetic-secret"),
        format!("{s1} {s2} {c} {s3} {g}"),
    );

    let ana_nomfa = e.tok("ana", e.alpha, &["axiom-ontology-admin"], false, false);
    let body = Some(json!({"secret_ref": "connectors-salesforce-prod-v2"}));
    let (s1, _, _) =
        e.call(Method::POST, &format!("{BASE}/connections/salesforce/prod/credentials"), Some(&ana_nomfa), body.clone(), &[]).await;
    let (s2, _, _) = e.call(Method::POST, &format!("{BASE}/connections/salesforce/prod/credentials"), Some(&eve), body, &[]).await;
    let (s3, g, _) = e.call(Method::GET, &format!("{BASE}/connections/salesforce/prod/credentials"), Some(&eve), None, &[]).await;
    let (s4, a, _) = e.call(Method::GET, &format!("{BASE}/connections/salesforce/prod/credentials"), Some(&ana), None, &[]).await;
    record(
        "DA-017-credential-namespace",
        "author without MFA 403; another tenant cannot record this tenant's secret name (422, its own namespace) and sees no reference; alpha still at v1",
        s1 == StatusCode::FORBIDDEN
            && s2 == StatusCode::UNPROCESSABLE_ENTITY
            && s3 == StatusCode::OK
            && g["secret_ref"].is_null()
            && s4 == StatusCode::OK
            && a["version"] == 1,
        format!("{s1} {s2} {s3} {g} {s4} {a}"),
    );

    let (s1, r, _) = e.call(Method::POST, &format!("{BASE}/mapping-keys/sf_account/reconciliations"), Some(&ana), None, &[]).await;
    let (s2, q, _) = e.call(Method::POST, &format!("{BASE}/mapping-keys/sf_account/quality"), Some(&ana), None, &[]).await;
    let (s3, f, _) = e.call(Method::GET, &format!("{BASE}/feed"), Some(&ana), None, &[]).await;
    let (s4, _, _) = e.call(Method::GET, &format!("{BASE}/feed"), Some(&viewer), None, &[]).await;
    record(
        "DA-015-reconcile-quality-feed",
        "reconciliation in sync; DQ measured; feed readable by the author, 403 for a viewer",
        s1 == StatusCode::OK
            && r["in_sync"] == true
            && s2 == StatusCode::OK
            && q["items"].as_array().is_some_and(|a| !a.is_empty())
            && s3 == StatusCode::OK
            && f["items"].is_array()
            && s4 == StatusCode::FORBIDDEN,
        format!("{s1} {r} {s2} {s3} {s4}"),
    );

    let (s, b, ct) =
        e.call(Method::POST, &format!("{BASE}/mappings"), Some(&ana), Some(json!({"key": "x; drop table", "spec": spec})), &[]).await;
    record(
        "DA-016-injection-refused",
        "422 problem+json for a hostile key",
        s == StatusCode::UNPROCESSABLE_ENTITY && ct.starts_with("application/problem+json"),
        format!("{s} {b}"),
    );
}
