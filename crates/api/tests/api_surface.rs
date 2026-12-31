//! API surface without external dependencies (no PostgreSQL, no Keycloak): RFC 9457 problem+json
//! for every error path, the stable `/api/v1` prefix with `/v1` aliases, API version negotiation
//! and the absence of CORS headers. Tokens come from an ephemeral in-process ES256 issuer.
//! The database pool is lazy and never connected: none of these routes touches the database.

// Integration-test helpers outside #[test] fns: panicking on setup failure is the intent.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use axiom_api::{AppState, RateLimits, router};
use axiom_authorization::Enforcer;
use axiom_evidence::Evidence;
use axiom_identity::testing::TestIssuer;
use axiom_identity::{InMemoryRevocations, StaticJwks, TokenValidator, ValidatorConfig};
use axiom_tenancy::{BindingScope, Isolation, TenantBinder, TenantDb};
use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use serde_json::Value;
use tower::ServiceExt;

const SUITE: &str = "api-surface";
const CONTROLS: &[&str] = &["DIRECTIVE-M0.2-API", "RFC9457", "OWASP-A05", "SOC2-CC6.1"];
const ISS: &str = "https://id.test.invalid/realms/axiom";
const AUD: &str = "axiom-api";
const TENANT: &str = "0193f5a2-0000-7000-8000-00000000000a";

fn record(id: &str, expected: &str, ok: bool, actual: String) {
    Evidence::new(SUITE, id).controls(CONTROLS).expected(expected).outcome(ok, actual.clone());
    assert!(ok, "{id}: expected {expected}; actual {actual}");
}

fn app() -> (TestIssuer, Router) {
    let issuer = TestIssuer::new(ISS, AUD);
    let validator =
        TokenValidator::new(ValidatorConfig::new(ISS, AUD), Arc::new(StaticJwks(issuer.jwks())), Arc::new(InMemoryRevocations::default()));
    let scope = BindingScope::new("surface-test", Isolation::Pooled, "axiom_surface", "axiom_app").unwrap();
    let binder = TenantBinder::new("surface-key", vec![7u8; 32], scope).unwrap();
    let pool = sqlx::postgres::PgPoolOptions::new()
        .acquire_timeout(std::time::Duration::from_secs(1))
        .connect_lazy("postgres://axiom_app@127.0.0.1:1/axiom_surface")
        .unwrap();
    let st = AppState::new(validator, Enforcer::new(), TenantDb::pooled(pool, binder), RateLimits::default());
    (issuer, router(st))
}

struct Resp {
    status: StatusCode,
    content_type: String,
    headers: axum::http::HeaderMap,
    body: Value,
}

async fn call(app: &Router, method: Method, path: &str, token: Option<&str>, extra: &[(&str, &str)]) -> Resp {
    let mut b = Request::builder().method(method).uri(path).header("x-request-id", "surface-test-0001");
    if let Some(t) = token {
        b = b.header("authorization", format!("Bearer {t}"));
    }
    for (k, v) in extra {
        b = b.header(*k, *v);
    }
    let resp = app.clone().oneshot(b.body(Body::empty()).unwrap()).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let content_type = headers.get("content-type").and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    Resp { status, content_type, headers, body }
}

/// RFC 9457 shape with Axiom's extension members.
fn is_problem(r: &Resp, status: u16, code: &str) -> bool {
    r.status.as_u16() == status
        && r.content_type == "application/problem+json"
        && r.body["status"] == status
        && r.body["code"] == code
        && r.body["title"].is_string()
        && r.body["type"] == "about:blank"
        && r.body["correlation_id"] == "surface-test-0001"
        && r.body.get("error").is_none()
}

#[tokio::test]
async fn every_error_is_problem_json() {
    let (issuer, app) = app();
    let tok = issuer.token("alice-surface", TENANT, &["axiom-analyst"]);

    let unauth = call(&app, Method::GET, "/api/v1/me", None, &[]).await;
    let bad_tok = call(&app, Method::GET, "/api/v1/me", Some("not.a.jwt"), &[]).await;
    let unknown = call(&app, Method::GET, "/api/v1/does-not-exist", Some(&tok), &[]).await;
    let unknown_root = call(&app, Method::GET, "/nothing-here", None, &[]).await;
    let wrong_method = call(&app, Method::DELETE, "/api/v1/me", Some(&tok), &[]).await;
    let bad_version = call(&app, Method::GET, "/api/v1/me", Some(&tok), &[("x-axiom-api-version", "2")]).await;
    let mismatch =
        call(&app, Method::PUT, "/api/v1/policy", Some(&tok), &[("x-axiom-tenant", "0193f5a2-0000-7000-8000-00000000000b")]).await;
    let ok = is_problem(&unauth, 401, "unauthenticated")
        && unauth.headers.get("www-authenticate").is_some()
        && is_problem(&bad_tok, 401, "unauthenticated")
        && is_problem(&unknown, 404, "not_found")
        && is_problem(&unknown_root, 404, "not_found")
        && is_problem(&wrong_method, 405, "method_not_allowed")
        && wrong_method.headers.get("allow").is_some()
        && is_problem(&bad_version, 400, "unsupported_api_version")
        && is_problem(&mismatch, 403, "tenant_mismatch");
    record(
        "SURF-001-problem-json-everywhere",
        "401/404 (route)/405/400 (version)/403 (tenant) all application/problem+json with code + correlation_id; no legacy {error:{}} body",
        ok,
        format!(
            "401={} {} | 404={} {} | 404root={} | 405={} {} | 400={} {} | 403={} {}",
            unauth.status,
            unauth.body,
            unknown.status,
            unknown.body,
            unknown_root.status,
            wrong_method.status,
            wrong_method.body,
            bad_version.status,
            bad_version.body,
            mismatch.status,
            mismatch.body
        ),
    );
}

#[tokio::test]
async fn me_is_served_on_the_stable_prefix_and_the_alias() {
    let (issuer, app) = app();
    let tok = issuer.token("alice-surface", TENANT, &["axiom-analyst"]);
    let stable = call(&app, Method::GET, "/api/v1/me", Some(&tok), &[("x-axiom-api-version", "1")]).await;
    let alias = call(&app, Method::GET, "/v1/me", Some(&tok), &[]).await;
    let ok = stable.status == StatusCode::OK
        && alias.status == StatusCode::OK
        && stable.body == alias.body
        && stable.body["subject"] == "alice-surface"
        && stable.body["tenant_id"] == TENANT
        && stable.body["roles"].as_array().is_some_and(|r| r.iter().any(|x| x == "axiom-analyst"))
        && stable.headers.get("x-axiom-api-version").is_some_and(|v| v == "1")
        && stable.headers.get("link").is_none()
        && alias
            .headers
            .get("link")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("</api/v1/me>") && v.contains("successor-version"));
    record(
        "SURF-002-me-stable-and-alias",
        "GET /api/v1/me == GET /v1/me (200); version echoed; alias carries Link rel=successor-version",
        ok,
        format!("stable={} {} alias={} {}", stable.status, stable.body, alias.status, alias.body),
    );
}

#[tokio::test]
async fn no_cors_headers_by_default() {
    let (issuer, app) = app();
    let tok = issuer.token("alice-surface", TENANT, &["axiom-analyst"]);
    let origin = [("origin", "https://attacker.invalid")];
    let get = call(&app, Method::GET, "/api/v1/me", Some(&tok), &origin).await;
    let preflight = call(
        &app,
        Method::OPTIONS,
        "/api/v1/me",
        None,
        &[("origin", "https://attacker.invalid"), ("access-control-request-method", "GET")],
    )
    .await;
    let no_acao = |r: &Resp| r.headers.keys().all(|k| !k.as_str().starts_with("access-control-"));
    let ok =
        no_acao(&get) && no_acao(&preflight) && preflight.status != StatusCode::OK && preflight.content_type == "application/problem+json";
    record(
        "SURF-003-no-cors",
        "no Access-Control-* headers on simple or preflight requests (same-origin deployment); preflight is a problem+json error",
        ok,
        format!(
            "get_headers={:?} preflight={} {:?}",
            get.headers.keys().collect::<Vec<_>>(),
            preflight.status,
            preflight.headers.keys().collect::<Vec<_>>()
        ),
    );
}
