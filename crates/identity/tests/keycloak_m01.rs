//! M0.1 identity tests against a REAL Keycloak 26.8.4 (CI Stage A).
//!
//! Creates two throwaway realms from fixtures through the admin API: `customer-idp-test` (acts as
//! the customer's identity provider) and `axiom-idtest` (synthetic users, groups = tenant
//! membership, test clients). Covers human login (direct grant and authorisation code + PKCE),
//! MFA enforcement (TOTP with a test secret), customer IdP federation, session revocation,
//! membership change, offboarding, service-account restrictions and signing-key rotation.
//! All users, secrets and tenants are synthetic and CI-only.

// Integration-test helpers outside #[test] fns: panicking on setup failure is the intent.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axiom_evidence::Evidence;
use axiom_identity::{AuthError, InMemoryRevocations, PrincipalKind, RemoteJwks, TokenValidator, ValidatorConfig};
use hmac::{Hmac, Mac};
use reqwest::header::{CONTENT_TYPE, COOKIE, LOCATION, SET_COOKIE};
use reqwest::{Client, Method, StatusCode, Url};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

const SUITE: &str = "identity-keycloak-m01";
const CONTROLS: &[&str] = &[
    "DIRECTIVE-M0.1-IDENTITY",
    "SOC2-CC6.1",
    "SOC2-CC6.2",
    "SOC2-CC6.3",
    "ISO27001-A.5.16",
    "ISO27001-A.5.17",
    "ISO27001-A.5.18",
    "ISO27001-A.8.5",
];
const REALM: &str = "axiom-idtest";
const CUSTOMER_REALM: &str = "customer-idp-test";
const T_ALPHA: &str = "0193f5a0-0000-7000-8000-0000000a11a0";
const T_BETA: &str = "0193f5a0-0000-7000-8000-0000000be7a0";
const T_CUST: &str = "0193f5a0-0000-7000-8000-0000000c0570";
const HARNESS: (&str, &str) = ("axiom-test-harness", "axiom-harness-local-only");
const SVC: (&str, &str) = ("axiom-test-svc", "axiom-svc-local-only");
/// The resource server introspects (KC >= 26.6.2 answers active=false unless the introspecting
/// client is in the token's aud; tokens are issued for aud axiom-api). No login flows enabled.
const API_CLIENT: (&str, &str) = ("axiom-api", "axiom-api-local-only");
const BOB_TOTP_SECRET: &[u8] = b"axiomcitotpsecret0123456789abcdef";
const REDIRECT: &str = "http://127.0.0.1:9999/callback";

fn record(id: &str, expected: &str, ok: bool, actual: String) {
    Evidence::new(SUITE, id).controls(CONTROLS).version("keycloak-26.8.4").expected(expected).outcome(ok, actual.clone());
    assert!(ok, "{id}: expected {expected}; actual {actual}");
}

fn form_body(pairs: &[(&str, &str)]) -> String {
    let u = Url::parse_with_params("http://x/", pairs).unwrap();
    u.query().unwrap_or_default().to_string()
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
fn b64url(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let n = chunk.iter().enumerate().fold(0u32, |acc, (i, b)| acc | (u32::from(*b) << (16 - 8 * i)));
        for i in 0..chunk.len() + 1 {
            out.push(B64[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    out
}
fn b64url_decode(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut buf, mut bits) = (0u32, 0);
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
fn jwt_header_kid(token: &str) -> String {
    let h: Value = serde_json::from_slice(&b64url_decode(token.split('.').next().unwrap())).unwrap();
    h["kid"].as_str().unwrap_or_default().to_string()
}
fn jwt_claims(token: &str) -> Value {
    serde_json::from_slice(&b64url_decode(token.split('.').nth(1).unwrap())).unwrap()
}

/// RFC 6238 TOTP, HMAC-SHA256, 6 digits, 30 s (the realm's OTP policy).
fn totp(secret: &[u8]) -> String {
    let t = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() / 30;
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(secret).unwrap();
    m.update(&t.to_be_bytes());
    let h = m.finalize().into_bytes();
    let o = (h[h.len() - 1] & 0x0f) as usize;
    let bin = ((u32::from(h[o]) & 0x7f) << 24) | (u32::from(h[o + 1]) << 16) | (u32::from(h[o + 2]) << 8) | u32::from(h[o + 3]);
    format!("{:06}", bin % 1_000_000)
}

struct Kc {
    base: String,
    http: Client,
    admin_token: String,
}

impl Kc {
    async fn connect(base: &str, user: &str, pw: &str) -> Kc {
        let http = Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap();
        let resp = http
            .post(format!("{base}/realms/master/protocol/openid-connect/token"))
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(form_body(&[("grant_type", "password"), ("client_id", "admin-cli"), ("username", user), ("password", pw)]))
            .send()
            .await
            .expect("keycloak reachable");
        assert!(resp.status().is_success(), "admin token: {}", resp.status());
        let v: Value = resp.json().await.unwrap();
        Kc { base: base.to_string(), http, admin_token: v["access_token"].as_str().unwrap().to_string() }
    }

    async fn admin(&self, method: Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        let mut req = self.http.request(method, format!("{}/admin/realms{path}", self.base)).bearer_auth(&self.admin_token);
        if let Some(b) = body {
            req = req.header(CONTENT_TYPE, "application/json").body(b.to_string());
        }
        let resp = req.send().await.unwrap();
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        (status, serde_json::from_str(&text).unwrap_or(Value::String(text)))
    }

    async fn token(&self, realm: &str, pairs: &[(&str, &str)]) -> (StatusCode, Value) {
        let resp = self
            .http
            .post(format!("{}/realms/{realm}/protocol/openid-connect/token", self.base))
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(form_body(pairs))
            .send()
            .await
            .unwrap();
        let s = resp.status();
        (s, resp.json().await.unwrap_or(Value::Null))
    }

    async fn password(&self, client: (&str, &str), user: &str, pw: &str, otp: Option<&str>) -> (StatusCode, Value) {
        let mut p = vec![
            ("grant_type", "password"),
            ("client_id", client.0),
            ("client_secret", client.1),
            ("username", user),
            ("password", pw),
            ("scope", "openid"),
        ];
        if let Some(o) = otp {
            // Keycloak's direct-grant OTP authenticator reads "otp" (older releases: "totp").
            p.push(("otp", o));
            p.push(("totp", o));
        }
        self.token(REALM, &p).await
    }

    async fn refresh(&self, client: (&str, &str), rt: &str) -> (StatusCode, Value) {
        self.token(REALM, &[("grant_type", "refresh_token"), ("client_id", client.0), ("client_secret", client.1), ("refresh_token", rt)])
            .await
    }

    async fn introspect_active(&self, token: &str) -> bool {
        let resp = self
            .http
            .post(format!("{}/realms/{REALM}/protocol/openid-connect/token/introspect", self.base))
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(form_body(&[("client_id", API_CLIENT.0), ("client_secret", API_CLIENT.1), ("token", token)]))
            .send()
            .await
            .unwrap();
        let v: Value = resp.json().await.unwrap_or(Value::Null);
        v["active"].as_bool().unwrap_or(false)
    }

    async fn user_id(&self, realm: &str, username: &str) -> String {
        let (_, v) = self.admin(Method::GET, &format!("/{realm}/users?exact=true&username={username}"), None).await;
        v[0]["id"].as_str().unwrap_or_default().to_string()
    }

    async fn group_id(&self, name: &str) -> String {
        let (_, v) = self.admin(Method::GET, &format!("/{REALM}/groups?search={name}"), None).await;
        v.as_array().and_then(|a| a.iter().find(|g| g["name"] == name)).and_then(|g| g["id"].as_str()).unwrap_or_default().to_string()
    }

    fn validator(&self) -> (TokenValidator, Arc<InMemoryRevocations>) {
        let jwks = RemoteJwks::new(&format!("{}/realms/{REALM}/protocol/openid-connect/certs", self.base)).unwrap();
        let rev = Arc::new(InMemoryRevocations::default());
        (TokenValidator::new(ValidatorConfig::new(&format!("{}/realms/{REALM}", self.base), "axiom-api"), Arc::new(jwks), rev.clone()), rev)
    }
}

/// Minimal browser: manual redirects and a path-aware cookie jar (realms use distinct cookie paths).
struct Browser {
    http: Client,
    jar: Vec<(String, String, String)>,
}

impl Browser {
    fn new() -> Self {
        Self { http: Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap(), jar: Vec::new() }
    }

    fn cookies_for(&self, url: &Url) -> String {
        self.jar
            .iter()
            .filter(|(_, p, _)| url.path().starts_with(p.as_str()))
            .map(|(n, _, v)| format!("{n}={v}"))
            .collect::<Vec<_>>()
            .join("; ")
    }

    fn store(&mut self, resp: &reqwest::Response) {
        for h in resp.headers().get_all(SET_COOKIE) {
            let Ok(s) = h.to_str() else { continue };
            let mut parts = s.split(';');
            let Some((name, value)) = parts.next().and_then(|nv| nv.split_once('=')) else { continue };
            let mut path = "/".to_string();
            let mut expired = value.is_empty();
            for a in parts {
                let a = a.trim();
                if let Some(p) = a.strip_prefix("Path=").or_else(|| a.strip_prefix("path=")) {
                    path = p.to_string();
                }
                if a.eq_ignore_ascii_case("Max-Age=0") {
                    expired = true;
                }
            }
            self.jar.retain(|(n, p, _)| !(n == name.trim() && *p == path));
            if !expired {
                self.jar.push((name.trim().to_string(), path, value.to_string()));
            }
        }
    }

    async fn send(&mut self, method: Method, url: &Url, body: Option<String>) -> (StatusCode, Option<Url>, String) {
        let mut req = self.http.request(method, url.clone());
        let c = self.cookies_for(url);
        if !c.is_empty() {
            req = req.header(COOKIE, c);
        }
        if let Some(b) = body {
            req = req.header(CONTENT_TYPE, "application/x-www-form-urlencoded").body(b);
        }
        let resp = req.send().await.unwrap();
        self.store(&resp);
        let status = resp.status();
        let loc = resp.headers().get(LOCATION).and_then(|l| l.to_str().ok()).and_then(|l| url.join(l).ok());
        (status, loc, resp.text().await.unwrap_or_default())
    }

    /// Drive an authorisation-code login until the redirect to REDIRECT; return the code.
    async fn login(&mut self, start: Url, username: &str, password: &str) -> Result<String, String> {
        let mut next: (Method, Url, Option<String>) = (Method::GET, start, None);
        for _ in 0..20 {
            let (status, loc, body) = self.send(next.0.clone(), &next.1, next.2.clone()).await;
            if let Some(l) = loc {
                if l.as_str().starts_with(REDIRECT) {
                    return l.query_pairs().find(|(k, _)| k == "code").map(|(_, v)| v.to_string()).ok_or_else(|| format!("no code in {l}"));
                }
                next = (Method::GET, l, None);
                continue;
            }
            if status != StatusCode::OK {
                return Err(format!("unexpected {status} at {}: {:.300}", next.1, body));
            }
            let action = body
                .split("<form")
                .skip(1)
                .find_map(|f| f.split("action=\"").nth(1).and_then(|a| a.split('"').next()))
                .map(|a| a.replace("&amp;", "&"))
                .ok_or_else(|| format!("no form on page {}: {:.300}", next.1, body))?;
            let url = next.1.join(&action).map_err(|e| e.to_string())?;
            let fields: Vec<(&str, &str)> = if body.contains("name=\"password\"") {
                vec![("username", username), ("password", password), ("credentialId", "")]
            } else {
                // review-profile style page after a first broker login
                vec![("username", username), ("email", "carol@customer.test"), ("firstName", "Carol"), ("lastName", "Customer")]
            };
            next = (Method::POST, url, Some(form_body(&fields)));
        }
        Err("too many steps".into())
    }
}

fn auth_url(base: &str, challenge: &str, idp_hint: Option<&str>) -> Url {
    let mut u = Url::parse(&format!("{base}/realms/{REALM}/protocol/openid-connect/auth")).unwrap();
    {
        let mut q = u.query_pairs_mut();
        q.append_pair("client_id", "axiom-test-web")
            .append_pair("response_type", "code")
            .append_pair("scope", "openid")
            .append_pair("redirect_uri", REDIRECT)
            .append_pair("state", &Uuid::new_v4().simple().to_string())
            .append_pair("code_challenge", challenge)
            .append_pair("code_challenge_method", "S256");
        if let Some(h) = idp_hint {
            q.append_pair("kc_idp_hint", h);
        }
    }
    u
}

fn pkce() -> (String, String) {
    let verifier = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let challenge = b64url(&Sha256::digest(verifier.as_bytes()));
    (verifier, challenge)
}

#[tokio::test]
async fn keycloak_identity_lifecycle() {
    let (Ok(base), Ok(admin_user), Ok(admin_pw)) = (
        std::env::var("AXIOM_TEST_KEYCLOAK_URL"),
        std::env::var("AXIOM_TEST_KEYCLOAK_ADMIN_USER"),
        std::env::var("AXIOM_TEST_KEYCLOAK_ADMIN_PASSWORD"),
    ) else {
        Evidence::new(SUITE, "KCM-000-live-keycloak-admin")
            .controls(CONTROLS)
            .dependency_missing("AXIOM_TEST_KEYCLOAK_URL / _ADMIN_USER / _ADMIN_PASSWORD not set");
        return;
    };
    let base = base.trim_end_matches('/').to_string();
    let kc = Kc::connect(&base, &admin_user, &admin_pw).await;
    for r in [REALM, CUSTOMER_REALM] {
        let _ = kc.admin(Method::DELETE, &format!("/{r}"), None).await;
    }
    let cust: Value = serde_json::from_str(include_str!("fixtures/customer-idp-realm.json")).unwrap();
    let idt: Value = serde_json::from_str(include_str!("fixtures/idtest-realm.json")).unwrap();
    let c1 = kc.admin(Method::POST, "", Some(cust)).await;
    let c2 = kc.admin(Method::POST, "", Some(idt)).await;
    assert!(c1.0 == StatusCode::CREATED && c2.0 == StatusCode::CREATED, "realm import: {c1:?} {c2:?}");
    let (validator, _) = kc.validator();

    // KCM-001 human login (direct grant, CI test client only): validated human principal.
    let (s, t) = kc.password(HARNESS, "alice", "Alice-local-only-pass-1", None).await;
    let p = validator.validate(t["access_token"].as_str().unwrap_or_default()).await;
    let ok = s == StatusCode::OK
        && p.as_ref().is_ok_and(|p| {
            p.kind == PrincipalKind::Human && p.tenant_id.to_string() == T_ALPHA && p.roles.contains("axiom-analyst") && !p.mfa
        });
    record(
        "KCM-001-human-direct-grant",
        "human principal, tenant alpha (group membership), analyst role, mfa=false",
        ok,
        format!("status={s} principal={p:?}"),
    );
    let wrong_pw = kc.password(HARNESS, "alice", "wrong-password-xxxxxxxx", None).await.0;
    record(
        "KCM-001b-wrong-password",
        "400/401",
        wrong_pw == StatusCode::UNAUTHORIZED || wrong_pw == StatusCode::BAD_REQUEST,
        format!("{wrong_pw}"),
    );

    // KCM-002 human login through the authorisation-code flow with PKCE (login form driven over HTTP).
    let mut browser = Browser::new();
    let (verifier, challenge) = pkce();
    let code = browser.login(auth_url(&base, &challenge, None), "alice", "Alice-local-only-pass-1").await;
    let no_verifier = match &code {
        Ok(c) => {
            kc.token(
                REALM,
                &[("grant_type", "authorization_code"), ("client_id", "axiom-test-web"), ("code", c), ("redirect_uri", REDIRECT)],
            )
            .await
            .0
        }
        Err(_) => StatusCode::IM_A_TEAPOT,
    };
    // Second authorisation (SSO session cookie: no form) exchanged WITH the verifier.
    let (verifier2, challenge2) = pkce();
    let code2 = browser.login(auth_url(&base, &challenge2, None), "alice", "Alice-local-only-pass-1").await;
    let (s2, t2) = match &code2 {
        Ok(c) => {
            kc.token(
                REALM,
                &[
                    ("grant_type", "authorization_code"),
                    ("client_id", "axiom-test-web"),
                    ("code", c),
                    ("redirect_uri", REDIRECT),
                    ("code_verifier", &verifier2),
                ],
            )
            .await
        }
        Err(e) => (StatusCode::IM_A_TEAPOT, Value::String(e.clone())),
    };
    let _ = verifier;
    let p2 = validator.validate(t2["access_token"].as_str().unwrap_or_default()).await;
    let ok = code.is_ok()
        && no_verifier == StatusCode::BAD_REQUEST
        && s2 == StatusCode::OK
        && p2.as_ref().is_ok_and(|p| p.kind == PrincipalKind::Human && p.tenant_id.to_string() == T_ALPHA);
    record(
        "KCM-002-human-auth-code-pkce",
        "login form -> code; exchange without code_verifier refused (400); with verifier -> validated human principal",
        ok,
        format!("code={:?} no_verifier={no_verifier} with_verifier={s2} principal={p2:?}", code.as_ref().map(|_| "ok")),
    );

    // KCM-003 MFA enforcement with TOTP: Keycloak itself refuses bob (OTP configured) without a
    // valid TOTP and accepts password + TOTP. (Asserting an `amr=otp` claim via a copied
    // direct-grant flow with authentication references failed twice in CI and is tracked as an
    // open item in docs/M0_1_ACCEPTANCE.md; Axiom-side MFA requirements are proven in api_e2e.)
    // Valid login first: back-to-back failures trip Keycloak's quick-login brute-force lockout.
    let (with_otp, tb) = kc.password(HARNESS, "bob", "Bob-local-only-pass-1", Some(&totp(BOB_TOTP_SECRET))).await;
    let no_otp = kc.password(HARNESS, "bob", "Bob-local-only-pass-1", None).await.0;
    tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
    let bad_otp = kc.password(HARNESS, "bob", "Bob-local-only-pass-1", Some("000000")).await.0;
    let bob_token = tb["access_token"].as_str().unwrap_or_default().to_string();
    let pb = validator.validate(&bob_token).await;
    let ok = no_otp != StatusCode::OK
        && bad_otp != StatusCode::OK
        && with_otp == StatusCode::OK
        && pb.as_ref().is_ok_and(|p| p.roles.contains("axiom-admin"));
    record(
        "KCM-003-mfa-totp-enforced",
        "password-only and wrong-TOTP logins refused by Keycloak; password + valid TOTP accepted and the token validates",
        ok,
        format!(
            "no_otp={no_otp} bad_otp={bad_otp} with_otp={with_otp} body={} principal={pb:?}",
            tb.get("error_description").cloned().unwrap_or_default()
        ),
    );

    // KCM-003b Axiom-visible MFA: a client-bound copy of the direct-grant flow carries
    // authentication references (pwd, otp) so the token's amr claim states the methods used.
    let harness_id = {
        let (_, v) = kc.admin(Method::GET, &format!("/{REALM}/clients?clientId={}", HARNESS.0), None).await;
        v[0]["id"].as_str().unwrap_or_default().to_string()
    };
    let copy = kc
        .admin(
            Method::POST,
            &format!("/{REALM}/authentication/flows/direct%20grant/copy"),
            Some(json!({"newName": "axiom-direct-grant-mfa"})),
        )
        .await
        .0;
    let (_, execs) = kc.admin(Method::GET, &format!("/{REALM}/authentication/flows/axiom-direct-grant-mfa/executions"), None).await;
    let mut refs = Vec::new();
    for e in execs.as_array().cloned().unwrap_or_default() {
        let reference = match e["providerId"].as_str() {
            Some("direct-grant-validate-password") => "pwd",
            Some("direct-grant-validate-otp") => "otp",
            _ => continue,
        };
        let id = e["id"].as_str().unwrap_or_default().to_string();
        let st = kc
            .admin(
                Method::POST,
                &format!("/{REALM}/authentication/executions/{id}/config"),
                Some(json!({"alias": format!("axiom-ref-{reference}"), "config": {"default.reference.value": reference, "default.reference.maxAge": "300"}})),
            )
            .await
            .0;
        refs.push(format!("{reference}:{st}"));
    }
    let (_, flows) = kc.admin(Method::GET, &format!("/{REALM}/authentication/flows"), None).await;
    let flow_id = flows
        .as_array()
        .and_then(|a| a.iter().find(|f| f["alias"] == "axiom-direct-grant-mfa"))
        .and_then(|f| f["id"].as_str())
        .unwrap_or_default()
        .to_string();
    let (_, mut client_rep) = kc.admin(Method::GET, &format!("/{REALM}/clients/{harness_id}"), None).await;
    client_rep["authenticationFlowBindingOverrides"] = json!({"direct_grant": flow_id});
    let bind = kc.admin(Method::PUT, &format!("/{REALM}/clients/{harness_id}"), Some(client_rep)).await.0;
    let mapper = kc
        .admin(
            Method::POST,
            &format!("/{REALM}/clients/{harness_id}/protocol-mappers/models"),
            Some(json!({"name": "amr", "protocol": "openid-connect", "protocolMapper": "oidc-amr-mapper", "config": {"access.token.claim": "true", "introspection.token.claim": "true"}})),
        )
        .await
        .0;
    tokio::time::sleep(std::time::Duration::from_secs(61)).await; // let the quick-login lockout from KCM-003 expire
    // The master-realm admin token lives 60 s: sign in again.
    let kc = Kc::connect(&base, &admin_user, &admin_pw).await;
    let (s_mfa, t_mfa) = kc.password(HARNESS, "bob", "Bob-local-only-pass-1", Some(&totp(BOB_TOTP_SECRET))).await;
    let mfa_token = t_mfa["access_token"].as_str().unwrap_or_default().to_string();
    let amr = if mfa_token.is_empty() { Value::Null } else { jwt_claims(&mfa_token)["amr"].clone() };
    let p_mfa = validator.validate(&mfa_token).await;
    let (s_pw, t_pw) = kc.password(HARNESS, "alice", "Alice-local-only-pass-1", None).await;
    let p_pw = validator.validate(t_pw["access_token"].as_str().unwrap_or_default()).await;
    let ok =
        s_mfa == StatusCode::OK && p_mfa.as_ref().is_ok_and(|p| p.mfa) && s_pw == StatusCode::OK && p_pw.as_ref().is_ok_and(|p| !p.mfa);
    record(
        "KCM-003b-mfa-claim-visible-to-axiom",
        "bob (password+TOTP) token carries amr with otp -> principal.mfa=true; alice (password only) -> mfa=false",
        ok,
        format!(
            "copy={copy} refs={refs:?} bind={bind} mapper={mapper} bob={s_mfa} amr={amr} err={} alice={s_pw} p_mfa={:?}",
            t_mfa.get("error_description").cloned().unwrap_or_default(),
            p_mfa.as_ref().map(|p| p.mfa)
        ),
    );

    // KCM-004 customer identity federation: carol signs in at the customer IdP (second realm) and
    // arrives in Axiom as a brokered human whose tenant comes from the IdP mapping, not from input.
    let mut cb = Browser::new();
    let (v3, ch3) = pkce();
    let code3 = cb.login(auth_url(&base, &ch3, Some("customer-idp")), "carol", "Carol-local-only-pass-1").await;
    let (s3, t3) = match &code3 {
        Ok(c) => {
            kc.token(
                REALM,
                &[
                    ("grant_type", "authorization_code"),
                    ("client_id", "axiom-test-web"),
                    ("code", c),
                    ("redirect_uri", REDIRECT),
                    ("code_verifier", &v3),
                ],
            )
            .await
        }
        Err(e) => (StatusCode::IM_A_TEAPOT, Value::String(e.clone())),
    };
    let p3 = validator.validate(t3["access_token"].as_str().unwrap_or_default()).await;
    let carol_id = kc.user_id(REALM, "carol").await;
    let (_, links) = kc.admin(Method::GET, &format!("/{REALM}/users/{carol_id}/federated-identity"), None).await;
    let linked = links.as_array().is_some_and(|a| a.iter().any(|l| l["identityProvider"] == "customer-idp"));
    let local_pw = kc.password(HARNESS, "carol", "Carol-local-only-pass-1", None).await.0;
    let ok = s3 == StatusCode::OK
        && p3.as_ref().is_ok_and(|p| p.kind == PrincipalKind::Human && p.tenant_id.to_string() == T_CUST)
        && linked
        && local_pw != StatusCode::OK;
    record(
        "KCM-004-customer-idp-federation",
        "brokered login via customer realm; tenant = customer (IdP group mapping); federated link exists; upstream password not usable locally",
        ok,
        format!("code={code3:?} token={s3} principal={p3:?} linked={linked} local_pw={local_pw}"),
    );

    // KCM-005 session revocation: admin logout ends the session; refresh and introspection fail;
    // Axiom's revocation list (fed by back-channel logout in production) rejects the session id.
    let (_, ta) = kc.password(HARNESS, "alice", "Alice-local-only-pass-1", None).await;
    let (at, rt) =
        (ta["access_token"].as_str().unwrap_or_default().to_string(), ta["refresh_token"].as_str().unwrap_or_default().to_string());
    let active_before = kc.introspect_active(&at).await;
    let alice_id = kc.user_id(REALM, "alice").await;
    let logout = kc.admin(Method::POST, &format!("/{REALM}/users/{alice_id}/logout"), None).await.0;
    let refresh_after = kc.refresh(HARNESS, &rt).await.0;
    let active_after = kc.introspect_active(&at).await;
    let (v_rev, rev) = kc.validator();
    let sid = jwt_claims(&at)["sid"].as_str().unwrap_or_default().to_string();
    rev.revoke(&sid);
    let axiom_side = v_rev.validate(&at).await;
    // OI-M01-2 resolved (M0.2): introspection-before was false because Keycloak >= 26.6.2 requires
    // the introspecting client in the token's aud and the harness client was not; the resource
    // server (aud axiom-api) now introspects, so active-before is gated too.
    let ok = active_before
        && logout == StatusCode::NO_CONTENT
        && refresh_after == StatusCode::BAD_REQUEST
        && !active_after
        && axiom_side == Err(AuthError::Revoked);
    record(
        "KCM-005-session-revocation",
        "introspection active before; admin logout (204) -> refresh 400, introspection inactive, Axiom validator Revoked",
        ok,
        format!(
            "active_before={active_before} logout={logout} refresh={refresh_after} active_after={active_after} axiom={axiom_side:?} sid_present={}",
            !sid.is_empty()
        ),
    );

    // KCM-006 tenant membership change: erin moves from tenant-alpha to tenant-beta and loses the
    // analyst role. A refreshed token carries the new membership; the old access token keeps its
    // claims until it expires (accessTokenLifespan 300 s) - bounded staleness, documented.
    let (_, te) = kc.password(HARNESS, "erin", "Erin-local-only-pass-1", None).await;
    let (eat, ert) =
        (te["access_token"].as_str().unwrap_or_default().to_string(), te["refresh_token"].as_str().unwrap_or_default().to_string());
    let erin_id = kc.user_id(REALM, "erin").await;
    let (alpha, beta) = (kc.group_id("tenant-alpha").await, kc.group_id("tenant-beta").await);
    let g1 = kc.admin(Method::DELETE, &format!("/{REALM}/users/{erin_id}/groups/{alpha}"), None).await.0;
    let g2 = kc.admin(Method::PUT, &format!("/{REALM}/users/{erin_id}/groups/{beta}"), None).await.0;
    let (_, role) = kc.admin(Method::GET, &format!("/{REALM}/roles/axiom-analyst"), None).await;
    let r1 = kc.admin(Method::DELETE, &format!("/{REALM}/users/{erin_id}/role-mappings/realm"), Some(json!([role]))).await.0;
    let (rs, rt2) = kc.refresh(HARNESS, &ert).await;
    let new_p = validator.validate(rt2["access_token"].as_str().unwrap_or_default()).await;
    let old_p = validator.validate(&eat).await;
    let ok = rs == StatusCode::OK
        && new_p.as_ref().is_ok_and(|p| p.tenant_id.to_string() == T_BETA && !p.roles.contains("axiom-analyst"))
        && old_p.as_ref().is_ok_and(|p| p.tenant_id.to_string() == T_ALPHA);
    record(
        "KCM-006-membership-change",
        "refreshed token: tenant beta, no analyst role; old access token still alpha until expiry (bounded by 300 s lifespan)",
        ok,
        format!(
            "group_del={g1} group_add={g2} role_del={r1} refresh={rs} new={new_p:?} old_tenant={:?}",
            old_p.as_ref().map(|p| p.tenant_id.to_string())
        ),
    );

    // KCM-007 offboarding: disabling the account stops login, refresh and introspection.
    let (_, td) = kc.password(HARNESS, "dave", "Dave-local-only-pass-1", None).await;
    let (dat, drt) =
        (td["access_token"].as_str().unwrap_or_default().to_string(), td["refresh_token"].as_str().unwrap_or_default().to_string());
    let dave_id = kc.user_id(REALM, "dave").await;
    let (_, mut dave) = kc.admin(Method::GET, &format!("/{REALM}/users/{dave_id}"), None).await;
    dave["enabled"] = json!(false);
    let disable = kc.admin(Method::PUT, &format!("/{REALM}/users/{dave_id}"), Some(dave)).await.0;
    let login_after = kc.password(HARNESS, "dave", "Dave-local-only-pass-1", None).await.0;
    let refresh_after = kc.refresh(HARNESS, &drt).await.0;
    let active_after = kc.introspect_active(&dat).await;
    let ok = disable == StatusCode::NO_CONTENT && login_after != StatusCode::OK && refresh_after != StatusCode::OK && !active_after;
    record(
        "KCM-007-offboarding",
        "disable (204) -> password login, refresh and introspection all fail",
        ok,
        format!("disable={disable} login={login_after} refresh={refresh_after} active={active_after}"),
    );

    // KCM-008 service-account restrictions.
    let (ss, ts) = kc.token(REALM, &[("grant_type", "client_credentials"), ("client_id", SVC.0), ("client_secret", SVC.1)]).await;
    let svc_token = ts["access_token"].as_str().unwrap_or_default().to_string();
    let ps = validator.validate(&svc_token).await;
    let no_refresh = ts.get("refresh_token").is_none();
    let pw_grant = kc.password(SVC, "alice", "Alice-local-only-pass-1", None).await.0;
    let admin_api = kc.http.get(format!("{base}/admin/realms/{REALM}/users")).bearer_auth(&svc_token).send().await.unwrap().status();
    let ok = ss == StatusCode::OK
        && ps.as_ref().is_ok_and(|p| p.kind == PrincipalKind::Service && !p.mfa)
        && no_refresh
        && pw_grant != StatusCode::OK
        && (admin_api == StatusCode::FORBIDDEN || admin_api == StatusCode::UNAUTHORIZED);
    record(
        "KCM-008-service-account-restrictions",
        "service principal (mfa=false), no refresh token, cannot use the password grant, no admin API access",
        ok,
        format!("token={ss} principal={ps:?} no_refresh={no_refresh} password_grant={pw_grant} admin_api={admin_api}"),
    );

    // KCM-009 signing-key rotation: new key signs new tokens; old tokens verify while the old key is
    // published; after the old key is disabled, old tokens fail and new ones still verify.
    let kid1 = jwt_header_kid(&svc_token);
    let (_, realm_rep) = kc.admin(Method::GET, &format!("/{REALM}"), None).await;
    let realm_id = realm_rep["id"].as_str().unwrap_or_default().to_string();
    let add = kc
        .admin(
            Method::POST,
            &format!("/{REALM}/components"),
            Some(json!({"name": "rsa-rotated", "providerId": "rsa-generated", "providerType": "org.keycloak.keys.KeyProvider", "parentId": realm_id,
                         "config": {"priority": ["1000"], "enabled": ["true"], "active": ["true"], "keySize": ["2048"], "algorithm": ["RS256"]}})),
        )
        .await
        .0;
    let (_, t_new) = kc.token(REALM, &[("grant_type", "client_credentials"), ("client_id", SVC.0), ("client_secret", SVC.1)]).await;
    let new_token = t_new["access_token"].as_str().unwrap_or_default().to_string();
    let kid2 = jwt_header_kid(&new_token);
    let (fresh, _) = kc.validator();
    let both = (fresh.validate(&svc_token).await.is_ok(), fresh.validate(&new_token).await.is_ok());
    let (_, keys) = kc.admin(Method::GET, &format!("/{REALM}/keys"), None).await;
    let old_provider = keys["keys"]
        .as_array()
        .and_then(|a| a.iter().find(|k| k["kid"] == kid1.as_str()))
        .and_then(|k| k["providerId"].as_str())
        .unwrap_or_default()
        .to_string();
    let (_, mut comp) = kc.admin(Method::GET, &format!("/{REALM}/components/{old_provider}"), None).await;
    comp["config"]["enabled"] = json!(["false"]);
    let disable_old = kc.admin(Method::PUT, &format!("/{REALM}/components/{old_provider}"), Some(comp)).await.0;
    let (after, _) = kc.validator();
    let old_after = after.validate(&svc_token).await;
    let new_after = after.validate(&new_token).await;
    let ok = add == StatusCode::CREATED
        && kid1 != kid2
        && both == (true, true)
        && disable_old == StatusCode::NO_CONTENT
        && old_after == Err(AuthError::UnknownKey)
        && new_after.is_ok();
    record(
        "KCM-009-signing-key-rotation",
        "new key (priority 1000) signs new tokens; both verify during overlap; old key disabled -> old token UnknownKey, new token valid",
        ok,
        format!(
            "add={add} kid_changed={} both={both:?} disable_old={disable_old} old_after={old_after:?} new_after_ok={}",
            kid1 != kid2,
            new_after.is_ok()
        ),
    );
}
