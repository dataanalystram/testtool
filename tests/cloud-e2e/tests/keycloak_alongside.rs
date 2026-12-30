//! Keycloak 26 runs in the same Stage B job as the emulators and PostgreSQL 18: obtain a real
//! client-credentials token and check it carries the tenant claim the API binds to. (Full token
//! validation and attack tests live in crates/identity/tests/keycloak_live.rs.)

#![allow(clippy::unwrap_used, clippy::expect_used)]

use axiom_evidence::Evidence;
use base64::Engine as _;

#[tokio::test]
async fn keycloak_token_alongside_emulators() {
    let Ok(base) = std::env::var("AXIOM_TEST_KEYCLOAK_URL") else {
        assert!(std::env::var("AXIOM_REQUIRE_EMULATORS").as_deref() != Ok("1"), "AXIOM_TEST_KEYCLOAK_URL not set in Stage B");
        Evidence::new("cloud-e2e-identity", "E2E-KC-01").skipped("AXIOM_TEST_KEYCLOAK_URL not set");
        return;
    };
    let resp = reqwest::Client::new()
        .post(format!("{base}/realms/axiom/protocol/openid-connect/token"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body("grant_type=client_credentials&client_id=axiom-ci&client_secret=axiom-ci-local-only")
        .send()
        .await
        .expect("keycloak reachable");
    let status = resp.status();
    let v: serde_json::Value = resp.json().await.unwrap_or_default();
    let token = v["access_token"].as_str().unwrap_or_default();
    let claims = token
        .split('.')
        .nth(1)
        .and_then(|p| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(p).ok())
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .unwrap_or_default();
    let ok =
        status.is_success() && claims["iss"].as_str().is_some_and(|i| i.ends_with("/realms/axiom")) && !claims["axiom_tenant"].is_null();
    Evidence::new("cloud-e2e-identity", "E2E-KC-01-keycloak-token-with-tenant-claim")
        .expected("Keycloak issues a client-credentials token with iss=.../realms/axiom and an axiom_tenant claim")
        .outcome(ok, format!("status={status} iss={} tenant_claim_present={}", claims["iss"], !claims["axiom_tenant"].is_null()));
    assert!(ok);
}
