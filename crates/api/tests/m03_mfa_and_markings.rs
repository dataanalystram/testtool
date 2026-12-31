//! M0.3 identity-to-policy proofs against REAL Keycloak (shared CI test realm) and the real API:
//!
//! * MFA-capable CI login: `fran` (finance approver) and `bob` (admin) sign in with password +
//!   TOTP; their tokens carry `amr` with `otp`, `/api/v1/me` reports `mfa=true`, and the central
//!   policy then lets fran approve outcome contracts / certify the value ledger and bob approve
//!   agent drafts. Without the OTP code an OTP-enrolled user gets no token at all; `fay`, a
//!   finance approver who never enrolled OTP, gets a token with `mfa=false` and is refused.
//! * OD-10: markings come from the groups claim. `fiona` (group `/axiom-markings/finance`) holds
//!   `finance` through [`axiom_api::markings_from_principal`] and `subject_for`; `alice` holds none.
//!
//! Synthetic users only (CI realm); no business routes of other workstreams are exercised here.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axiom_api::{AppState, RateLimits, markings_from_principal, serve, subject_for};
use axiom_authorization::{
    Action, Channel, Classification, Enforcer, RequestContext, Resource, Verb, authorize, default_policy, resource_types as rt,
};
use axiom_evidence::Evidence;
use axiom_identity::{InMemoryRevocations, Principal, RemoteJwks, TokenValidator, ValidatorConfig};
use axiom_testkit::TestDb;
use chrono::Utc;
use reqwest::Client;
use serde_json::Value;
use support::{HARNESS, create_test_realm_with_mfa, token_request, user_token_mfa};

const SUITE: &str = "api-m03-mfa-markings";
const CONTROLS: &[&str] = &["DIRECTIVE-M0.3-AUTHZ", "SOC2-CC6.1", "SOC2-CC6.6", "ISO27001-A.5.17", "ISO27001-A.8.5", "OWASP-A07", "OD-10"];
const REALM: &str = "axiom-m03mfatest";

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

fn approve(p: &Principal, t: &str) -> bool {
    let s = subject_for(p);
    let r = Resource {
        tenant_id: p.tenant_id.as_uuid(),
        resource_type: t.into(),
        id: Some("r1".into()),
        owner: None,
        classification: Classification::Confidential,
        attributes: BTreeMap::new(),
        fields: BTreeSet::new(),
    };
    let ctx = RequestContext { now: Utc::now(), channel: Channel::Rest, approval_ref: None };
    authorize(&default_policy(p.tenant_id.as_uuid()), &s, &Action::new(Verb::Approve, t), &r, &ctx).allowed
}

async fn me(http: &Client, api: &str, token: &str) -> Value {
    http.get(format!("{api}/api/v1/me")).bearer_auth(token).send().await.unwrap().json().await.unwrap_or(Value::Null)
}

#[tokio::test]
async fn mfa_login_and_group_markings_reach_the_policy() {
    let Ok(kc) = std::env::var("AXIOM_TEST_KEYCLOAK_URL") else {
        Evidence::new(SUITE, "M03K-000-keycloak").controls(CONTROLS).dependency_missing("AXIOM_TEST_KEYCLOAK_URL not set");
        return;
    };
    if std::env::var("AXIOM_TEST_KEYCLOAK_ADMIN_PASSWORD").is_err() {
        Evidence::new(SUITE, "M03K-000-keycloak-admin").controls(CONTROLS).dependency_missing("AXIOM_TEST_KEYCLOAK_ADMIN_PASSWORD not set");
        return;
    }
    let kc = kc.trim_end_matches('/').to_string();
    let http = Client::new();
    create_test_realm_with_mfa(&http, &kc, REALM, "Axiom M0.3 MFA/markings e2e test realm (CI ONLY, synthetic users)").await;
    let db = TestDb::create().await;
    let state = AppState::new(validator(&kc), Enforcer::new(), db.tdb.clone(), RateLimits { capacity: 10_000.0, refill_per_sec: 1_000.0 });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = serve(listener, state).await;
    });
    let v = validator(&kc);

    // M03K-001: finance approver with password + TOTP -> MFA over HTTP and in the policy; the same
    // user without the OTP step gets no token; an approver without OTP enrolment is refused.
    let fran_mfa = user_token_mfa(&http, &kc, REALM, "fran", "Fran-local-only-pass-1", true).await;
    let pwd_only = |user: &'static str, pw: &'static str| {
        let (http, kc) = (&http, &kc);
        async move {
            token_request(
                http,
                kc,
                REALM,
                &[("grant_type", "password"), ("client_id", HARNESS.0), ("client_secret", HARNESS.1), ("username", user), ("password", pw)],
            )
            .await
            .0
        }
    };
    let fran_no_otp = pwd_only("fran", "Fran-local-only-pass-1").await;
    let fay_pwd = user_token_mfa(&http, &kc, REALM, "fay", "Fay-local-only-pass-1", false).await;
    let me_mfa = me(&http, &api, &fran_mfa).await;
    let me_pwd = me(&http, &api, &fay_pwd).await;
    let p_mfa = v.validate(&fran_mfa).await.unwrap();
    let p_pwd = v.validate(&fay_pwd).await.unwrap();
    let with = approve(&p_mfa, rt::OUTCOME_CONTRACT) && approve(&p_mfa, rt::VALUE_LEDGER);
    let without = approve(&p_pwd, rt::OUTCOME_CONTRACT) || approve(&p_pwd, rt::VALUE_LEDGER);
    let not_agents = approve(&p_mfa, rt::AGENT_DRAFT);
    let ok = me_mfa["mfa"] == Value::Bool(true)
        && me_pwd["mfa"] == Value::Bool(false)
        && me_mfa["roles"].as_array().is_some_and(|r| r.iter().any(|x| x == "axiom-finance-approver"))
        && !fran_no_otp.is_success()
        && with
        && !without
        && !not_agents;
    record(
        "M03K-001-finance-approver-mfa-login",
        "fran password+TOTP: /api/v1/me mfa=true, may approve outcome_contract and certify value_ledger, never agent drafts; fran without OTP: no token; fay (approver, no OTP enrolled): mfa=false, refused",
        ok,
        format!("me_mfa={me_mfa} me_fay={me_pwd} fran_no_otp={fran_no_otp} with={with} without={without} agent_draft={not_agents}"),
    );

    // M03K-002: MFA admin approves agent drafts; without the OTP step bob gets no token.
    let bob_mfa = v.validate(&user_token_mfa(&http, &kc, REALM, "bob", "Bob-local-only-pass-1", true).await).await.unwrap();
    let bob_no_otp = pwd_only("bob", "Bob-local-only-pass-1").await;
    let ok = bob_mfa.mfa && approve(&bob_mfa, rt::AGENT_DRAFT) && !bob_no_otp.is_success();
    record(
        "M03K-002-admin-mfa-approves-agent-drafts",
        "bob password+TOTP (mfa=true) approves agent_draft; password only refused at the token endpoint",
        ok,
        format!("mfa={} no_otp={bob_no_otp}", bob_mfa.mfa),
    );

    // M03K-003: OD-10 markings from the groups claim of a real token.
    let fiona_tok = user_token_mfa(&http, &kc, REALM, "fiona", "Fiona-local-only-pass-1", false).await;
    let fiona_me = me(&http, &api, &fiona_tok).await;
    let fiona = v.validate(&fiona_tok).await.unwrap();
    let alice = v.validate(&user_token_mfa(&http, &kc, REALM, "alice", "Alice-local-only-pass-1", false).await).await.unwrap();
    let finance: BTreeSet<String> = ["finance".to_string()].into_iter().collect();
    let ok = fiona.groups.contains("/axiom-markings/finance")
        && markings_from_principal(&fiona) == finance
        && subject_for(&fiona).markings() == finance
        && !fiona.roles.iter().any(|r| r.starts_with("axiom-marking-"))
        && markings_from_principal(&alice).is_empty()
        && fiona_me["markings"] == serde_json::json!(["finance"]);
    record(
        "M03K-003-od10-group-markings",
        "fiona's token carries /axiom-markings/finance (group mapper, full path) -> markings {finance} on every surface and in /api/v1/me; no role-form marking; alice none",
        ok,
        format!(
            "fiona groups={:?} roles={:?} markings={:?} me={fiona_me}; alice markings={:?}",
            fiona.groups,
            fiona.roles,
            markings_from_principal(&fiona),
            markings_from_principal(&alice)
        ),
    );
}
