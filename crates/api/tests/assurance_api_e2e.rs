//! M9 assurance API against REAL Keycloak (CI test realm, synthetic users) and real PostgreSQL:
//! only the MFA administrator reads readiness data today (fail closed until WS A adds assurance
//! grants), denials and reads are audited, every error is problem+json, the report served is the
//! verified one, and an instance without a report answers 503.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use std::sync::Arc;

use axiom_api::{AppState, RateLimits, serve};
use axiom_assurance::ingest::{Ingested, ingest_text};
use axiom_assurance::report::{Inputs, Report};
use axiom_assurance::{REPORT_TITLE, SigningKey};
use axiom_authorization::Enforcer;
use axiom_evidence::Evidence;
use axiom_identity::{InMemoryRevocations, RemoteJwks, TokenValidator, ValidatorConfig};
use axiom_testkit::TestDb;
use reqwest::{Client, StatusCode};
use serde_json::Value;
use support::{create_test_realm_with_mfa, user_token_mfa};

const SUITE: &str = "assurance-api-e2e";
const CONTROLS: &[&str] = &["DIRECTIVE-M9", "SOC2-CC6.1", "ISO27001-A.5.15", "OWASP-A01"];
const REALM: &str = "axiom-assurancetest";
const T_ALPHA: &str = "0193f5a0-0000-7000-8000-0000000a11a0";
const T_BETA: &str = "0193f5a0-0000-7000-8000-0000000be7a0";

fn record(id: &str, expected: &str, ok: bool, actual: String) {
    Evidence::new(SUITE, id).controls(CONTROLS).expected(expected).outcome(ok, actual.clone());
    assert!(ok, "{id}: expected {expected}; actual {actual}");
}

fn validator(kc: &str) -> TokenValidator {
    let jwks = RemoteJwks::new(&format!("{kc}/realms/{REALM}/protocol/openid-connect/certs")).unwrap();
    TokenValidator::new(
        ValidatorConfig::new(&format!("{kc}/realms/{REALM}"), "axiom-api"),
        Arc::new(jwks),
        Arc::new(InMemoryRevocations::default()),
    )
}

/// A verified report built from the committed inputs and synthetic evidence.
fn verified_report() -> Report {
    let rec = |suite: &str, id: &str, status: &str| {
        format!(
            r#"{{"test_id":"{id}","suite":"{suite}","controls":[],"environment":"ci","provider":"local","target":"local","component_version":"0","git_commit":"c1","timestamp":"2026-12-31T00:00:00.000Z","expected":"e","actual":"a","status":"{status}","artifact":null,"limitations":null}}"#
        )
    };
    let mut ing = Ingested::default();
    let text =
        [rec("tenant-isolation", "TI-001", "pass"), rec("schema-conformance", "SC-001-rls", "pass"), rec("api-e2e", "E2E-008", "fail")]
            .join("\n");
    ingest_text("synthetic.jsonl", &text, &mut ing);
    let key = SigningKey::new(b"ci-test-ledger-key-0123456789abcdef-not-a-secret").unwrap();
    let (ledger, report) = Report::generate(Inputs {
        matrix: include_str!("../../../compliance/control_matrix.csv"),
        overlay: include_str!("../../../compliance/assurance/control_overlay.csv"),
        evidence_map: include_str!("../../../compliance/assurance/evidence_map.csv"),
        ai_register: include_str!("../../../compliance/assurance/ai_register.json"),
        ingested: ing,
        run_id: "e2e".into(),
        git_commit: "c1".into(),
        now: "2026-12-31T00:00:00.000Z".into(),
        ledger_file: "evidence-ledger.jsonl".into(),
        key: Some(&key),
    })
    .unwrap();
    let (verified, _) = Report::load_verified(&serde_json::to_string(&report).unwrap(), &ledger.to_jsonl().unwrap(), Some(&key)).unwrap();
    verified
}

struct Resp {
    status: StatusCode,
    content_type: String,
    body: Value,
}

async fn get(http: &Client, url: &str, token: Option<&str>, tenant: Option<&str>) -> Resp {
    let mut r = http.get(url);
    if let Some(t) = token {
        r = r.bearer_auth(t);
    }
    if let Some(t) = tenant {
        r = r.header("x-axiom-tenant", t);
    }
    let resp = r.send().await.unwrap();
    let status = resp.status();
    let content_type = resp.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
    Resp { status, content_type, body: resp.json().await.unwrap_or(Value::Null) }
}

fn problem(r: &Resp, code: &str) -> bool {
    r.content_type.starts_with("application/problem+json") && r.body["code"] == code && r.body["correlation_id"].is_string()
}

async fn spawn(state: AppState) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = serve(listener, state).await;
    });
    api
}

#[tokio::test]
async fn assurance_api_is_read_only_authorised_audited_and_honest() {
    let Ok(kc) = std::env::var("AXIOM_TEST_KEYCLOAK_URL") else {
        Evidence::new(SUITE, "AS-000-keycloak").controls(CONTROLS).dependency_missing("AXIOM_TEST_KEYCLOAK_URL not set");
        return;
    };
    if std::env::var("AXIOM_TEST_KEYCLOAK_ADMIN_PASSWORD").is_err() {
        Evidence::new(SUITE, "AS-000-keycloak-admin").controls(CONTROLS).dependency_missing("AXIOM_TEST_KEYCLOAK_ADMIN_PASSWORD not set");
        return;
    }
    let kc = kc.trim_end_matches('/').to_string();
    let http = Client::new();
    create_test_realm_with_mfa(&http, &kc, REALM, "Axiom M9 assurance e2e test realm (CI ONLY, synthetic users)").await;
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
    let limits = RateLimits { capacity: 10_000.0, refill_per_sec: 1_000.0 };
    let with_report =
        spawn(AppState::new(validator(&kc), Enforcer::new(), db.tdb.clone(), limits).with_assurance_report(verified_report())).await;
    let without_report = spawn(AppState::new(validator(&kc), Enforcer::new(), db.tdb.clone(), limits)).await;
    let bob = user_token_mfa(&http, &kc, REALM, "bob", "Bob-local-only-pass-1", true).await;
    let alice = user_token_mfa(&http, &kc, REALM, "alice", "Alice-local-only-pass-1", false).await;
    let base = format!("{with_report}/api/v1/assurance");

    // AS-001 unauthenticated
    let anon = get(&http, &format!("{base}/summary"), None, None).await;
    record(
        "AS-001-unauthenticated",
        "401 problem+json without a token",
        anon.status == StatusCode::UNAUTHORIZED && anon.content_type.starts_with("application/problem+json"),
        format!("{} {}", anon.status, anon.body),
    );

    // AS-002 an analyst holds no assurance grant: 403 on every route, audited as denials
    let mut denied = vec![];
    for path in ["summary", "controls", "controls/AX-TEN-002", "controls/AX-TEN-002/evidence", "ai-register"] {
        let r = get(&http, &format!("{base}/{path}"), Some(&alice), None).await;
        denied.push((path, r.status, problem(&r, "forbidden")));
    }
    let deny_audits: i64 =
        sqlx::query_scalar("SELECT count(*) FROM axiom.audit_events WHERE resource_type IN ('assurance_report', 'assurance_ai_register') AND decision = 'deny'")
            .fetch_one(&db.admin)
            .await
            .unwrap_or(0);
    record(
        "AS-002-analyst-denied-and-audited",
        "403 forbidden problem+json on all 5 routes; 5 deny audit events",
        denied.iter().all(|(_, s, p)| *s == StatusCode::FORBIDDEN && *p) && deny_audits >= 5,
        format!("{denied:?} deny_audits={deny_audits}"),
    );

    // AS-003 the MFA administrator reads the summary of the verified report
    let s = get(&http, &format!("{base}/summary"), Some(&bob), None).await;
    let total: u64 = s.body["data"]["status_summary"].as_object().map(|m| m.values().filter_map(Value::as_u64).sum()).unwrap_or(0);
    record(
        "AS-003-admin-summary",
        "200; title 'Readiness evidence — not a certification'; disclaimer; 201 controls; ledger head present",
        s.status == StatusCode::OK
            && s.body["title"] == REPORT_TITLE
            && s.body["disclaimer"].as_str().is_some_and(|d| d.contains("not a SOC 2 report"))
            && total == 201
            && s.body["ledger_head"].as_str().is_some_and(|h| h.len() == 64),
        format!("{} title={} total={total}", s.status, s.body["title"]),
    );

    // AS-004 status filter; unknown filter is a 400 problem
    let tested = get(&http, &format!("{base}/controls?status=implemented_tested"), Some(&bob), None).await;
    let items = tested.body["data"]["items"].as_array().cloned().unwrap_or_default();
    let bad = get(&http, &format!("{base}/controls?status=compliant"), Some(&bob), None).await;
    record(
        "AS-004-status-filter",
        "only implemented_tested items for that filter; 'compliant' is not a status (400)",
        tested.status == StatusCode::OK
            && !items.is_empty()
            && items.iter().all(|i| i["status"] == "implemented_tested")
            && bad.status == StatusCode::BAD_REQUEST
            && problem(&bad, "invalid_query"),
        format!("{} items={} bad={}", tested.status, items.len(), bad.status),
    );

    // AS-005 one control, its ledger evidence, unknown and malformed ids
    let c = get(&http, &format!("{base}/controls/AX-TEN-002"), Some(&bob), None).await;
    let ev = get(&http, &format!("{base}/controls/AX-NET-004/evidence"), Some(&bob), None).await;
    let unknown = get(&http, &format!("{base}/controls/AX-ZZZ-999"), Some(&bob), None).await;
    let malformed = get(&http, &format!("{base}/controls/not-a-control"), Some(&bob), None).await;
    let ev_items = ev.body["data"]["evidence"].as_array().cloned().unwrap_or_default();
    record(
        "AS-005-control-and-evidence",
        "AX-TEN-002 implemented_tested; AX-NET-004 test_failing with its ledger entry hash; 404 unknown; 400 malformed",
        c.status == StatusCode::OK
            && c.body["data"]["status"] == "implemented_tested"
            && ev.body["data"]["status"] == "test_failing"
            && ev_items.iter().any(|e| e["entry_hash"].as_str().is_some_and(|h| h.len() == 64) && e["status"] == "fail")
            && unknown.status == StatusCode::NOT_FOUND
            && problem(&unknown, "not_found")
            && malformed.status == StatusCode::BAD_REQUEST
            && problem(&malformed, "invalid_id"),
        format!("{} {} {} {}", c.status, ev.status, unknown.status, malformed.status),
    );

    // AS-006 AI register
    let ai = get(&http, &format!("{base}/ai-register"), Some(&bob), None).await;
    let systems = ai.body["data"]["systems"].as_array().cloned().unwrap_or_default();
    record(
        "AS-006-ai-register",
        "register lists the agent runtime with human-oversight controls and built-in tools",
        ai.status == StatusCode::OK
            && systems
                .iter()
                .any(|s| s["system"]["id"] == "agent-runtime" && s["system"]["human_oversight"].as_array().is_some_and(|a| !a.is_empty()))
            && ai.body["data"]["tools"].as_array().is_some_and(|t| t.len() >= 3),
        format!("{} systems={}", ai.status, systems.len()),
    );

    // AS-007 an instance without a verified report: 503 problem (after authorisation)
    let none = get(&http, &format!("{without_report}/api/v1/assurance/summary"), Some(&bob), None).await;
    let none_alice = get(&http, &format!("{without_report}/api/v1/assurance/summary"), Some(&alice), None).await;
    record(
        "AS-007-no-report-503",
        "503 assurance_report_unavailable for the admin; still 403 for the analyst (no oracle)",
        none.status == StatusCode::SERVICE_UNAVAILABLE
            && problem(&none, "assurance_report_unavailable")
            && none_alice.status == StatusCode::FORBIDDEN,
        format!("{} {}", none.status, none_alice.status),
    );

    // AS-008 a tenant header naming another tenant is refused
    let other = get(&http, &format!("{base}/summary"), Some(&bob), Some(T_BETA)).await;
    record(
        "AS-008-tenant-mismatch",
        "403 tenant_mismatch",
        other.status == StatusCode::FORBIDDEN && problem(&other, "tenant_mismatch"),
        format!("{}", other.status),
    );

    // AS-009 successful reads are audited as allows in the tenant's chain
    let mut allow_audits: i64 = 0;
    for resource_type in ["assurance_report", "assurance_ai_register"] {
        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM axiom.audit_events WHERE resource_type = $1 AND decision = 'allow'")
            .bind(resource_type)
            .fetch_one(&db.admin)
            .await
            .unwrap_or(0);
        allow_audits += n;
    }
    record(
        "AS-009-reads-audited",
        "every authorised read appends an allow audit event (6 reads; the AI register is its own resource type)",
        allow_audits >= 6,
        format!("allow_audits={allow_audits}"),
    );
}
