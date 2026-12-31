//! Shared CI-only Keycloak helpers for API e2e suites (`mod support;` in a test file).
//!
//! MFA-capable CI login (M0.3): the shared test realm (`crates/identity/tests/fixtures/
//! idtest-realm.json`) has OTP-configured synthetic users (`bob`: admin, `fran`: finance approver;
//! `fay` is a finance approver WITHOUT OTP, `sid` a data steward;
//! TOTP secret [`TOTP_SECRET`], HmacSHA256, 6 digits, 30 s). A plain Keycloak direct grant never
//! states MFA, so [`bind_mfa_direct_grant`] gives the harness client a copy of the direct-grant flow
//! whose password / OTP executions carry authentication references (`pwd`, `otp`) plus an `amr`
//! mapper: a password + TOTP token then carries `amr=[pwd, otp]` and Axiom's validator sets
//! `mfa=true` (same pattern as identity KCM-003b and the agents e2e). An OTP-enrolled user gets no
//! token at all without the code. Synthetic data only.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use reqwest::{Client, Method, StatusCode, Url};
use serde_json::{Value, json};
use sha2::Sha256;

/// TOTP secret of the OTP-configured users in the shared CI test realm (synthetic, CI only).
pub const TOTP_SECRET: &[u8] = b"axiomcitotpsecret0123456789abcdef";
/// Confidential direct-grant client of the shared CI test realm.
pub const HARNESS: (&str, &str) = ("axiom-test-harness", "axiom-harness-local-only");
/// Name of the MFA-referencing direct-grant flow created by [`bind_mfa_direct_grant`].
pub const MFA_FLOW: &str = "axiom-direct-grant-mfa";

/// The current RFC 6238 TOTP code (HmacSHA256, 6 digits, 30 s), as the realm's OTP policy.
pub fn totp(secret: &[u8]) -> String {
    let t = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() / 30;
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(secret).unwrap();
    m.update(&t.to_be_bytes());
    let h = m.finalize().into_bytes();
    let o = (h[h.len() - 1] & 0x0f) as usize;
    let bin = ((u32::from(h[o]) & 0x7f) << 24) | (u32::from(h[o + 1]) << 16) | (u32::from(h[o + 2]) << 8) | u32::from(h[o + 3]);
    format!("{:06}", bin % 1_000_000)
}

fn form(pairs: &[(&str, &str)]) -> String {
    Url::parse_with_params("http://x/", pairs).unwrap().query().unwrap_or_default().to_string()
}

/// POST a token request; returns (status, body).
pub async fn token_request(http: &Client, base: &str, realm: &str, pairs: &[(&str, &str)]) -> (StatusCode, Value) {
    let r = http
        .post(format!("{base}/realms/{realm}/protocol/openid-connect/token"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form(pairs))
        .send()
        .await
        .unwrap();
    let s = r.status();
    (s, r.json().await.unwrap_or(Value::Null))
}

/// A master-realm admin token from the CI env (`AXIOM_TEST_KEYCLOAK_ADMIN_USER/_PASSWORD`).
pub async fn admin_token(http: &Client, base: &str) -> String {
    let user = std::env::var("AXIOM_TEST_KEYCLOAK_ADMIN_USER").unwrap();
    let pw = std::env::var("AXIOM_TEST_KEYCLOAK_ADMIN_PASSWORD").unwrap();
    let (s, v) = token_request(
        http,
        base,
        "master",
        &[("grant_type", "password"), ("client_id", "admin-cli"), ("username", &user), ("password", &pw)],
    )
    .await;
    assert!(s.is_success(), "admin token: {s} {v}");
    v["access_token"].as_str().unwrap().to_string()
}

/// A user's access token through the harness client; `otp` adds the current TOTP code.
pub async fn user_token_mfa(http: &Client, base: &str, realm: &str, user: &str, pw: &str, otp: bool) -> String {
    let code = totp(TOTP_SECRET);
    let mut p =
        vec![("grant_type", "password"), ("client_id", HARNESS.0), ("client_secret", HARNESS.1), ("username", user), ("password", pw)];
    if otp {
        // Keycloak's direct-grant OTP authenticator reads "otp" (older releases: "totp").
        p.push(("otp", code.as_str()));
        p.push(("totp", code.as_str()));
    }
    let (s, v) = token_request(http, base, realm, &p).await;
    assert!(s.is_success(), "token for {user}: {s} {v}");
    v["access_token"].as_str().unwrap().to_string()
}

async fn kc_admin(
    http: &Client,
    base: &str,
    admin: &str,
    realm: &str,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut req = http.request(method, format!("{base}/admin/realms/{realm}{path}")).bearer_auth(admin);
    if let Some(b) = body {
        req = req.header("content-type", "application/json").body(b.to_string());
    }
    let resp = req.send().await.unwrap();
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    (status, serde_json::from_str(&text).unwrap_or(Value::String(text)))
}

/// Make password + TOTP direct grants on `client_id` in `realm` carry `amr=[pwd, otp]`.
pub async fn bind_mfa_direct_grant(http: &Client, base: &str, admin: &str, realm: &str, client_id: &str) {
    let (_, v) = kc_admin(http, base, admin, realm, Method::GET, &format!("/clients?clientId={client_id}"), None).await;
    let cid = v[0]["id"].as_str().unwrap_or_default().to_string();
    let (s, _) =
        kc_admin(http, base, admin, realm, Method::POST, "/authentication/flows/direct%20grant/copy", Some(json!({"newName": MFA_FLOW})))
            .await;
    assert!(s.is_success(), "copy direct grant flow: {s}");
    let (_, execs) = kc_admin(http, base, admin, realm, Method::GET, &format!("/authentication/flows/{MFA_FLOW}/executions"), None).await;
    // `default.reference.maxAge` must be set: Keycloak's AmrUtils.isAmrValid keeps a reference only
    // while `authTime + maxAge >= now` (default maxAge 0), so without it `amr` silently loses `otp`
    // whenever the token is minted in a later second than the OTP step (flaky mfa=false).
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
            realm,
            Method::POST,
            &format!("/authentication/executions/{id}/config"),
            Some(json!({"alias": format!("axiom-ref-{reference}"), "config": {"default.reference.value": reference, "default.reference.maxAge": "300"}})),
        )
        .await;
        assert!(s.is_success(), "execution reference {reference}: {s}");
    }
    let (_, flows) = kc_admin(http, base, admin, realm, Method::GET, "/authentication/flows", None).await;
    let flow_id = flows
        .as_array()
        .and_then(|a| a.iter().find(|f| f["alias"] == MFA_FLOW))
        .and_then(|f| f["id"].as_str())
        .unwrap_or_default()
        .to_string();
    let (_, mut rep) = kc_admin(http, base, admin, realm, Method::GET, &format!("/clients/{cid}"), None).await;
    rep["authenticationFlowBindingOverrides"] = json!({"direct_grant": flow_id});
    let (s, _) = kc_admin(http, base, admin, realm, Method::PUT, &format!("/clients/{cid}"), Some(rep)).await;
    assert!(s.is_success(), "bind flow: {s}");
    let (s, _) = kc_admin(
        http,
        base,
        admin,
        realm,
        Method::POST,
        &format!("/clients/{cid}/protocol-mappers/models"),
        Some(json!({"name": "amr", "protocol": "openid-connect", "protocolMapper": "oidc-amr-mapper", "config": {"access.token.claim": "true", "introspection.token.claim": "true"}})),
    )
    .await;
    assert!(s.is_success(), "amr mapper: {s}");
}

/// (Re)create `realm` from the shared CI test realm (identity providers removed), with the
/// MFA-referencing direct grant bound to the harness client. Returns the admin token.
pub async fn create_test_realm_with_mfa(http: &Client, base: &str, realm: &str, display: &str) -> String {
    let admin = admin_token(http, base).await;
    let _ = http.delete(format!("{base}/admin/realms/{realm}")).bearer_auth(&admin).send().await;
    let mut rep: Value = serde_json::from_str(include_str!("../../../identity/tests/fixtures/idtest-realm.json")).unwrap();
    rep["realm"] = json!(realm);
    rep["displayName"] = json!(display);
    if let Some(o) = rep.as_object_mut() {
        o.remove("identityProviders");
        o.remove("identityProviderMappers");
    }
    let r = http
        .post(format!("{base}/admin/realms"))
        .bearer_auth(&admin)
        .header("content-type", "application/json")
        .body(rep.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED, "create realm: {}", r.text().await.unwrap_or_default());
    bind_mfa_direct_grant(http, base, &admin, realm, HARNESS.0).await;
    admin
}
