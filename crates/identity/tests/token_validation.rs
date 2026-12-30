//! Token validation attack tests against a locally generated JWKS shaped like Keycloak's.
//! (Live Keycloak is exercised separately by `keycloak_live.rs` when AXIOM_TEST_KEYCLOAK_URL is set.)

// Integration-test helpers outside #[test] fns: panicking on setup failure is the intent.
#![allow(clippy::unwrap_used)]

use std::sync::Arc;

use axiom_evidence::Evidence;
use axiom_identity::testing::{TestIssuer, alg_none_token, now};
use axiom_identity::{AuthError, InMemoryRevocations, PrincipalKind, StaticJwks, TokenValidator, ValidatorConfig};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::json;

const SUITE: &str = "identity-token-validation";
const CONTROLS: &[&str] = &["DIRECTIVE-6.2", "SOC2-CC6.1", "ISO27001-A.8.5", "OWASP-A07"];
const ISS: &str = "https://id.test.invalid/realms/axiom";
const AUD: &str = "axiom-api";
const TENANT: &str = "0193f5a2-0000-7000-8000-00000000000a";

fn setup() -> (TestIssuer, TokenValidator, Arc<InMemoryRevocations>) {
    let issuer = TestIssuer::new(ISS, AUD);
    let rev = Arc::new(InMemoryRevocations::default());
    let v = TokenValidator::new(ValidatorConfig::new(ISS, AUD), Arc::new(StaticJwks(issuer.jwks())), rev.clone());
    (issuer, v, rev)
}

async fn expect_err(id: &str, v: &TokenValidator, token: &str, want: AuthError) {
    let got = v.validate(token).await;
    let ok = got.as_ref().err() == Some(&want);
    Evidence::new(SUITE, id).controls(CONTROLS).expected(format!("rejected: {want:?}")).outcome(ok, format!("{got:?}"));
    assert!(ok, "{id}: expected {want:?}, got {got:?}");
}

#[tokio::test]
async fn valid_token_yields_principal_with_tenant_from_claim() {
    let (iss, v, _) = setup();
    let p = v.validate(&iss.token("user-1", TENANT, &["analyst"])).await.unwrap();
    let ok = p.tenant_id.to_string() == TENANT && p.kind == PrincipalKind::Human && p.roles.contains("analyst") && p.mfa;
    Evidence::new(SUITE, "ID-001-valid-token")
        .controls(CONTROLS)
        .expected("principal with tenant from claim, MFA detected")
        .outcome(ok, format!("{p:?}"));
    assert!(ok);
}

#[tokio::test]
async fn rejects_expired_and_not_yet_valid() {
    let (iss, v, _) = setup();
    let mut c = iss.claims("u", TENANT, &[]);
    c["exp"] = json!(now() - 120);
    expect_err("ID-002-expired", &v, &iss.sign(&c), AuthError::Expired).await;
    let mut c = iss.claims("u", TENANT, &[]);
    c["nbf"] = json!(now() + 600);
    expect_err("ID-003-not-yet-valid", &v, &iss.sign(&c), AuthError::NotYetValid).await;
}

#[tokio::test]
async fn rejects_wrong_issuer_and_audience() {
    let (iss, v, _) = setup();
    let mut c = iss.claims("u", TENANT, &[]);
    c["iss"] = json!("https://evil.example/realms/axiom");
    expect_err("ID-004-wrong-issuer", &v, &iss.sign(&c), AuthError::InvalidIssuer).await;
    let mut c = iss.claims("u", TENANT, &[]);
    c["aud"] = json!("account");
    expect_err("ID-005-wrong-audience", &v, &iss.sign(&c), AuthError::InvalidAudience).await;
}

#[tokio::test]
async fn rejects_alg_none_and_hmac_key_confusion() {
    let (iss, v, _) = setup();
    let c = iss.claims("u", TENANT, &["axiom_admin"]);
    expect_err("ID-006-alg-none", &v, &alg_none_token(&c), AuthError::Malformed).await;
    // HS256 signed with the public JWK as the shared secret (classic RS/HS confusion).
    let secret = serde_json::to_vec(&iss.jwks()).unwrap();
    let mut h = Header::new(Algorithm::HS256);
    h.kid = Some(iss.kid.clone());
    let forged = jsonwebtoken::encode(&h, &c, &EncodingKey::from_secret(&secret).unwrap()).unwrap();
    expect_err("ID-007-hs256-key-confusion", &v, &forged, AuthError::AlgorithmNotAllowed).await;
}

#[tokio::test]
async fn rejects_tampered_payload_and_foreign_key() {
    let (iss, v, _) = setup();
    let token = iss.token("u", TENANT, &["viewer"]);
    let parts: Vec<&str> = token.split('.').collect();
    let mut c = iss.claims("u", TENANT, &["axiom_admin"]);
    c["exp"] = json!(now() + 300);
    use base64::Engine;
    let forged_payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(c.to_string());
    let tampered = format!("{}.{}.{}", parts[0], forged_payload, parts[2]);
    expect_err("ID-008-tampered-payload", &v, &tampered, AuthError::InvalidSignature).await;
    // Token signed by a different key that claims the trusted kid.
    let other = TestIssuer::new(ISS, AUD);
    let mut h = Header::new(Algorithm::ES256);
    h.kid = Some(iss.kid.clone());
    let foreign = other.sign_with_header(h, &iss.claims("u", TENANT, &[]));
    expect_err("ID-009-foreign-signing-key", &v, &foreign, AuthError::InvalidSignature).await;
    // Unknown kid.
    expect_err("ID-010-unknown-kid", &v, &other.token("u", TENANT, &[]), AuthError::UnknownKey).await;
}

#[tokio::test]
async fn rejects_missing_or_invalid_tenant_and_wrong_token_type() {
    let (iss, v, _) = setup();
    let mut c = iss.claims("u", TENANT, &[]);
    c.as_object_mut().unwrap().remove("axiom_tenant");
    expect_err("ID-011-missing-tenant", &v, &iss.sign(&c), AuthError::InvalidTenant).await;
    let mut c = iss.claims("u", TENANT, &[]);
    c["axiom_tenant"] = json!("acme' OR 1=1 --");
    expect_err("ID-012-non-uuid-tenant", &v, &iss.sign(&c), AuthError::InvalidTenant).await;
    let mut c = iss.claims("u", TENANT, &[]);
    c["typ"] = json!("ID");
    expect_err("ID-013-id-token-as-access-token", &v, &iss.sign(&c), AuthError::WrongTokenType).await;
    let mut c = iss.claims("u", TENANT, &[]);
    c.as_object_mut().unwrap().remove("sub");
    expect_err("ID-014-missing-sub", &v, &iss.sign(&c), AuthError::MissingClaim("sub")).await;
}

#[tokio::test]
async fn revoked_session_is_rejected() {
    let (iss, v, rev) = setup();
    let token = iss.token("user-9", TENANT, &[]);
    assert!(v.validate(&token).await.is_ok());
    rev.revoke("sid-user-9");
    expect_err("ID-015-revoked-session", &v, &token, AuthError::Revoked).await;
}

#[tokio::test]
async fn service_agent_and_workload_principals_are_classified() {
    let (iss, v, _) = setup();
    let mut svc = iss.claims("svc-uuid", TENANT, &["connector_runner"]);
    svc["client_id"] = json!("axiom-connector");
    svc["preferred_username"] = json!("service-account-axiom-connector");
    let mut agent = iss.claims("agent-sa", TENANT, &[]);
    agent["axiom_agent_id"] = json!("agent.revenue-analyst.v1");
    agent["axiom_delegated_by"] = json!("user-1");
    let mut wl = iss.claims("system:serviceaccount:axiom:worker", TENANT, &[]);
    wl["axiom_workload"] = json!("gke:axiom/worker");
    let s = v.validate(&iss.sign(&svc)).await.unwrap();
    let a = v.validate(&iss.sign(&agent)).await.unwrap();
    let w = v.validate(&iss.sign(&wl)).await.unwrap();
    let ok = s.kind == PrincipalKind::Service
        && a.kind == PrincipalKind::Agent
        && a.agent_id.as_deref() == Some("agent.revenue-analyst.v1")
        && a.delegated_by.as_deref() == Some("user-1")
        && w.kind == PrincipalKind::Workload;
    Evidence::new(SUITE, "ID-016-principal-kinds")
        .controls(CONTROLS)
        .expected("service, agent (with delegation) and workload classified")
        .outcome(ok, format!("{:?} {:?} {:?}", s.kind, a.kind, w.kind));
    assert!(ok);
}

#[tokio::test]
async fn oversized_token_rejected_before_parsing() {
    let (_, v, _) = setup();
    let huge = "a".repeat(20_000);
    expect_err("ID-017-oversized-token", &v, &huge, AuthError::Malformed).await;
}

#[tokio::test]
async fn tenant_from_request_body_is_never_trusted() {
    let (iss, v, _) = setup();
    let p = v.validate(&iss.token("user-1", TENANT, &["analyst"])).await.unwrap();
    let other = "0193f5a2-0000-7000-8000-00000000000b";
    let cases = [
        (None, Ok(TENANT.to_string())),
        (Some(TENANT), Ok(TENANT.to_string())),
        (Some(other), Err(AuthError::TenantMismatch)),
        (Some("acme' OR 1=1 --"), Err(AuthError::TenantMismatch)),
        (Some(""), Err(AuthError::TenantMismatch)),
    ];
    let mut bad = Vec::new();
    for (input, want) in cases {
        let got = p.resolve_tenant(input).map(|t| t.to_string());
        if got != want {
            bad.push(format!("{input:?}: got {got:?} want {want:?}"));
        }
    }
    Evidence::new(SUITE, "ID-020-tenant-claim-from-body-rejected")
        .controls(CONTROLS)
        .expected("tenant always from token; a different client-supplied tenant is rejected")
        .outcome(bad.is_empty(), format!("{bad:?}"));
    assert!(bad.is_empty(), "{bad:?}");
}
