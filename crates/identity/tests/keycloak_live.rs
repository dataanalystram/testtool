//! Live Keycloak test (CI Stage A runs Keycloak 26.8.4 with deployment/keycloak/axiom-realm.json).
//!
//! Set AXIOM_TEST_KEYCLOAK_URL (e.g. http://127.0.0.1:8080). When unset the test records a SKIP
//! in the evidence log and returns; CI always sets it, so CI cannot pass without a real Keycloak.

// Integration-test helpers outside #[test] fns: panicking on setup failure is the intent.
#![allow(clippy::unwrap_used)]

use std::sync::Arc;

use axiom_evidence::Evidence;
use axiom_identity::{AuthError, InMemoryRevocations, PrincipalKind, RemoteJwks, TokenValidator, ValidatorConfig};

const SUITE: &str = "identity-keycloak-live";
const CONTROLS: &[&str] = &["DIRECTIVE-6.2", "SOC2-CC6.1", "ISO27001-A.8.5"];
/// Synthetic tenant hard-coded on the CI client in the realm export.
const CI_TENANT: &str = "0193f5a0-0000-7000-8000-00000000c1c1";

async fn client_credentials_token(base: &str) -> String {
    let body = "grant_type=client_credentials&client_id=axiom-ci&client_secret=axiom-ci-local-only";
    let resp = reqwest::Client::new()
        .post(format!("{base}/realms/axiom/protocol/openid-connect/token"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .await
        .expect("keycloak token endpoint reachable");
    assert!(resp.status().is_success(), "token request failed: {}", resp.status());
    let v: serde_json::Value = resp.json().await.expect("token json");
    v["access_token"].as_str().expect("access_token").to_string()
}

fn validator(base: &str, iss: &str, aud: &str) -> TokenValidator {
    let jwks = RemoteJwks::new(&format!("{base}/realms/axiom/protocol/openid-connect/certs")).expect("jwks client");
    TokenValidator::new(ValidatorConfig::new(iss, aud), Arc::new(jwks), Arc::new(InMemoryRevocations::default()))
}

#[tokio::test]
async fn keycloak_issued_tokens_validate_and_attacks_fail() {
    let Ok(base) = std::env::var("AXIOM_TEST_KEYCLOAK_URL") else {
        Evidence::new(SUITE, "KC-000-live-keycloak").controls(CONTROLS).dependency_missing("AXIOM_TEST_KEYCLOAK_URL not set");
        eprintln!("SKIP: AXIOM_TEST_KEYCLOAK_URL not set");
        return;
    };
    let base = base.trim_end_matches('/').to_string();
    let iss = format!("{base}/realms/axiom");
    let token = client_credentials_token(&base).await;

    // KC-001 a real Keycloak token validates against the real JWKS; tenant comes from the claim.
    let p = validator(&base, &iss, "axiom-api").validate(&token).await;
    let ok = p.as_ref().is_ok_and(|p| p.tenant_id.to_string() == CI_TENANT && p.kind == PrincipalKind::Service && !p.mfa);
    Evidence::new(SUITE, "KC-001-valid-keycloak-token")
        .controls(CONTROLS)
        .expected("service principal for the CI tenant, mfa=false")
        .outcome(ok, format!("{p:?}"));
    assert!(ok, "{p:?}");

    // KC-002 wrong audience / wrong issuer configured on the validator are rejected.
    let wrong_aud = validator(&base, &iss, "some-other-api").validate(&token).await;
    let wrong_iss = validator(&base, "http://evil.invalid/realms/axiom", "axiom-api").validate(&token).await;
    let ok = wrong_aud.as_ref().err() == Some(&AuthError::InvalidAudience) && wrong_iss.as_ref().err() == Some(&AuthError::InvalidIssuer);
    Evidence::new(SUITE, "KC-002-audience-and-issuer-enforced")
        .controls(CONTROLS)
        .expected("InvalidAudience, InvalidIssuer")
        .outcome(ok, format!("{wrong_aud:?} {wrong_iss:?}"));
    assert!(ok);

    // KC-003 payload tampering (swap the tenant claim) breaks the signature.
    let parts: Vec<&str> = token.split('.').collect();
    let payload = base64_url_decode(parts[1]);
    let forged_payload = String::from_utf8(payload).unwrap().replace(CI_TENANT, "0193f5a0-0000-7000-8000-0000000evil0");
    let forged = format!("{}.{}.{}", parts[0], base64_url_encode(forged_payload.as_bytes()), parts[2]);
    let r = validator(&base, &iss, "axiom-api").validate(&forged).await;
    let ok = matches!(r, Err(AuthError::InvalidSignature) | Err(AuthError::Malformed));
    Evidence::new(SUITE, "KC-003-tampered-tenant-claim").controls(CONTROLS).expected("InvalidSignature").outcome(ok, format!("{r:?}"));
    assert!(ok, "{r:?}");
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn base64_url_decode(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = 0u32;
    let mut bits = 0;
    for c in s.bytes() {
        let Some(v) = B64.iter().position(|b| *b == c) else { continue };
        buf = (buf << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    out
}

fn base64_url_encode(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let n = chunk.iter().enumerate().fold(0u32, |acc, (i, b)| acc | (u32::from(*b) << (16 - 8 * i)));
        let chars = chunk.len() + 1;
        for i in 0..chars {
            out.push(B64[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    out
}
