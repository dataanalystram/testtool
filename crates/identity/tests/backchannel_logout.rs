//! M0.2 Keycloak session revocation: OIDC Back-Channel Logout 1.0 logout-token validation
//! (<https://openid.net/specs/openid-connect-backchannel-1_0.html> §2.4, §2.6) and the effect of a
//! verified logout on access tokens. Ephemeral in-process ES256 issuer; synthetic subjects.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use axiom_evidence::Evidence;
use axiom_identity::testing::{TestIssuer, now};
use axiom_identity::{AuthError, BACKCHANNEL_LOGOUT_EVENT, RevocationSet, StaticJwks, TokenValidator, ValidatorConfig};
use serde_json::{Value, json};

const SUITE: &str = "identity-backchannel-logout";
const CONTROLS: &[&str] = &["DIRECTIVE-6.2", "SOC2-CC6.1", "SOC2-CC6.2", "ISO27001-A.5.18", "ISO27001-A.8.5", "OWASP-A07"];
const ISS: &str = "https://id.test.invalid/realms/axiom";
const AUD: &str = "axiom-api";
const WEB: &str = "axiom-web";
const TENANT: &str = "0193f5a2-0000-7000-8000-00000000000a";

fn setup() -> (TestIssuer, TokenValidator, Arc<RevocationSet>) {
    let issuer = TestIssuer::new(ISS, AUD);
    let set = Arc::new(RevocationSet::new());
    let v = TokenValidator::new(ValidatorConfig::new(ISS, AUD), Arc::new(StaticJwks(issuer.jwks())), set.clone());
    (issuer, v, set)
}

fn logout_claims(sid: Option<&str>, sub: Option<&str>) -> Value {
    let n = now();
    let mut c = json!({
        "iss": ISS, "aud": WEB, "iat": n, "exp": n + 120, "jti": uuid::Uuid::new_v4().to_string(),
        "events": { BACKCHANNEL_LOGOUT_EVENT: {} },
    });
    if let Some(s) = sid {
        c["sid"] = json!(s);
    }
    if let Some(s) = sub {
        c["sub"] = json!(s);
    }
    c
}

fn record(id: &str, expected: &str, ok: bool, actual: String) {
    Evidence::new(SUITE, id).controls(CONTROLS).expected(expected).outcome(ok, actual.clone());
    assert!(ok, "{id}: expected {expected}; actual {actual}");
}

#[tokio::test]
async fn logout_by_sid_revokes_that_session_only() {
    let (iss, v, set) = setup();
    let aud = vec![WEB.to_string()];
    // TestIssuer access tokens carry sid = "sid-<sub>".
    let alice = iss.token("alice", TENANT, &["axiom-analyst"]);
    let alice_other_session = {
        let mut c = iss.claims("alice", TENANT, &["axiom-analyst"]);
        c["sid"] = json!("sid-alice-laptop");
        iss.sign(&c)
    };
    let before = v.validate(&alice).await.is_ok();
    let ev = v.validate_logout_token(&iss.sign(&logout_claims(Some("sid-alice"), Some("alice"))), &aud).await.unwrap();
    set.apply(&ev, 900);
    let after = v.validate(&alice).await;
    let other = v.validate(&alice_other_session).await;
    let ok = before && after.as_ref().err() == Some(&AuthError::Revoked) && other.is_ok() && ev.session_id.as_deref() == Some("sid-alice");
    record(
        "BCL-001-sid-logout",
        "logout token with sid revokes that session's access tokens (401 Revoked); another session of the same user still works",
        ok,
        format!("before={before} after={after:?} other_ok={} ev={ev:?}", other.is_ok()),
    );
}

#[tokio::test]
async fn logout_by_sub_revokes_every_earlier_token() {
    let (iss, v, set) = setup();
    let aud = vec![WEB.to_string()];
    let mut old = iss.claims("bob", TENANT, &[]);
    old["iat"] = json!(now() - 30);
    old["sid"] = json!("sid-bob-a");
    let old = iss.sign(&old);
    let ev = v.validate_logout_token(&iss.sign(&logout_claims(None, Some("bob"))), &aud).await.unwrap();
    set.apply(&ev, 900);
    let mut newer = iss.claims("bob", TENANT, &[]);
    newer["iat"] = json!(now() + 2);
    newer["sid"] = json!("sid-bob-b");
    let r_old = v.validate(&old).await;
    let r_new = v.validate(&iss.sign(&newer)).await;
    let ok = r_old.as_ref().err() == Some(&AuthError::Revoked) && r_new.is_ok();
    record(
        "BCL-002-sub-logout",
        "sub-only logout revokes every token of that subject issued at or before the logout; later logins work",
        ok,
        format!("old={r_old:?} new_ok={}", r_new.is_ok()),
    );
}

#[tokio::test]
async fn invalid_logout_tokens_are_rejected() {
    let (iss, v, _) = setup();
    let aud = vec![WEB.to_string()];
    let check = |c: Value| iss.sign(&c);
    let mut no_events = logout_claims(Some("s1"), None);
    no_events.as_object_mut().unwrap().remove("events");
    let mut wrong_event = logout_claims(Some("s1"), None);
    wrong_event["events"] = json!({"http://schemas.openid.net/event/other": {}});
    let mut nonce = logout_claims(Some("s1"), None);
    nonce["nonce"] = json!("n-1");
    let neither = logout_claims(None, None);
    let mut wrong_aud = logout_claims(Some("s1"), None);
    wrong_aud["aud"] = json!("someone-else");
    let mut wrong_iss = logout_claims(Some("s1"), None);
    wrong_iss["iss"] = json!("https://evil.invalid/realms/axiom");
    let mut expired = logout_claims(Some("s1"), None);
    expired["exp"] = json!(now() - 600);
    let mut no_jti = logout_claims(Some("s1"), None);
    no_jti.as_object_mut().unwrap().remove("jti");
    let mut no_iat = logout_claims(Some("s1"), None);
    no_iat.as_object_mut().unwrap().remove("iat");
    let forged = TestIssuer::new(ISS, AUD).sign(&logout_claims(Some("s1"), None)); // unknown key
    let access_token = iss.token("alice", TENANT, &[]); // an access token is not a logout token
    let cases: Vec<(&str, String, AuthError)> = vec![
        ("no-events", check(no_events), AuthError::MissingClaim("events")),
        ("wrong-event", check(wrong_event), AuthError::MissingClaim("events")),
        ("nonce", check(nonce), AuthError::Malformed),
        ("no-sid-no-sub", check(neither), AuthError::MissingClaim("sid or sub")),
        ("wrong-aud", check(wrong_aud), AuthError::InvalidAudience),
        ("wrong-iss", check(wrong_iss), AuthError::InvalidIssuer),
        ("expired", check(expired), AuthError::Expired),
        ("no-jti", check(no_jti), AuthError::MissingClaim("jti")),
        ("no-iat", check(no_iat), AuthError::MissingClaim("iat")),
        ("unknown-key", forged, AuthError::UnknownKey),
        ("access-token", access_token, AuthError::InvalidAudience),
    ];
    let mut bad = Vec::new();
    for (name, tok, want) in cases {
        let got = v.validate_logout_token(&tok, &aud).await;
        if got.as_ref().err() != Some(&want) {
            bad.push(format!("{name}: want {want:?} got {got:?}"));
        }
    }
    record(
        "BCL-003-logout-token-validation",
        "missing/wrong events, nonce, no sid+sub, wrong aud/iss, expired, no jti/iat, unknown key, access token: all rejected (§2.6)",
        bad.is_empty(),
        format!("mismatches={bad:?}"),
    );
}
