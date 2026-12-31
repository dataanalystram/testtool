//! Egress (SSRF) guard end to end against a local mock server: refused destinations never
//! receive a request, including host names that resolve to loopback at connect time (DNS
//! rebinding), OAuth token URLs aimed at metadata / plain http, and redirects from a token
//! endpoint. Synthetic data only; no vendor system is called.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axiom_cloud_local::MemorySecretStore;
use axiom_connector_sdk::ConnectorError;
use axiom_connector_sdk::auth::{AuthConfig, Authenticator};
use axiom_connector_sdk::egress::{EgressPolicy, GuardedClient, HostLookup, Profile};
use axiom_connector_sdk::http::{HttpClient, HttpClientConfig, HttpRequest};
use axiom_connector_sdk::ratelimit::TokenBucket;
use axiom_connector_sdk::retry::RetryPolicy;
use axiom_contracts::cloud::{SecretProvider, SecretValue};
use serde_json::json;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// Resolves every name to one fixed address (models an attacker-controlled DNS answer).
#[derive(Debug)]
struct Fixed(IpAddr);

#[async_trait]
impl HostLookup for Fixed {
    async fn lookup(&self, _host: &str) -> std::io::Result<Vec<IpAddr>> {
        Ok(vec![self.0])
    }
}

async fn secrets(pairs: &[(&str, &str)]) -> Arc<MemorySecretStore> {
    let s = MemorySecretStore::default();
    for (k, v) in pairs {
        s.put_secret(k, &SecretValue::new(v.as_bytes().to_vec())).await.unwrap();
    }
    Arc::new(s)
}

fn build(http: GuardedClient, base: &str, auth: AuthConfig, store: Arc<MemorySecretStore>) -> Result<HttpClient, ConnectorError> {
    let mut cfg = HttpClientConfig::new(url::Url::parse(base).unwrap());
    cfg.retry = RetryPolicy::immediate(1);
    let auth = Arc::new(Authenticator::new(auth, store, http.clone()));
    HttpClient::new(cfg, http, auth, Arc::new(TokenBucket::unlimited()))
}

async fn mock_ok(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/v1/x"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"ok": true})))
        .mount(server)
        .await;
}

#[tokio::test]
async fn host_name_resolving_to_loopback_is_refused_at_connect_time() {
    let server = MockServer::start().await;
    mock_ok(&server).await;
    let port = server.address().port();
    let base = format!("http://rebind.example.invalid:{port}");
    let loopback: IpAddr = "127.0.0.1".parse().unwrap();

    // Plain http allowed (local profile) but loopback NOT allowed: the name passes the URL check,
    // then the guarded resolver refuses the loopback answer before any connection is made.
    let policy = EgressPolicy::new(Profile::LocalCore, "t").allow_insecure_http().unwrap();
    let http = GuardedClient::build_with_lookup(Duration::from_secs(5), policy, Arc::new(Fixed(loopback))).unwrap();
    let c = build(http, &base, AuthConfig::None, secrets(&[]).await).unwrap();
    let err = c.send_json(&HttpRequest::get(c.url("/v1/x").unwrap())).await.unwrap_err();
    assert!(matches!(err, ConnectorError::Transport(_) | ConnectorError::Egress(_)), "{err:?}");
    assert!(server.received_requests().await.unwrap().is_empty(), "no request may reach a refused address");

    // Control: the same setup with loopback permitted reaches the server, so the refusal above
    // came from the resolver and not from a broken fixture.
    let policy = EgressPolicy::new(Profile::LocalCore, "t").allow_insecure_http().unwrap().allow_loopback().unwrap();
    let http = GuardedClient::build_with_lookup(Duration::from_secs(5), policy, Arc::new(Fixed(loopback))).unwrap();
    let c = build(http, &base, AuthConfig::None, secrets(&[]).await).unwrap();
    assert_eq!(c.send_json(&HttpRequest::get(c.url("/v1/x").unwrap())).await.unwrap(), json!({"ok": true}));
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn internal_base_urls_are_refused_before_any_request() {
    let prod = || GuardedClient::build(Duration::from_secs(1), EgressPolicy::new(Profile::ProductionGcp, "t")).unwrap();
    for base in [
        "https://127.0.0.1",
        "https://10.0.0.1",
        "https://172.20.0.1",
        "https://192.168.1.1",
        "https://100.64.0.1",
        "https://169.254.169.254",
        "https://[fd00:ec2::254]",
        "https://[::ffff:169.254.169.254]",
        "https://[fe80::1]",
        "https://[::1]",
        "https://0.0.0.0",
        "https://localhost",
        "https://metadata.google.internal",
        "http://vendor.example.invalid",
    ] {
        let r = build(prod(), base, AuthConfig::None, secrets(&[]).await);
        assert!(matches!(r, Err(ConnectorError::Egress(_))), "{base}: {r:?}");
    }
    // BYOC also refuses private ranges unless explicitly allowlisted.
    let byoc = GuardedClient::build(Duration::from_secs(1), EgressPolicy::new(Profile::ByocAws, "t")).unwrap();
    assert!(matches!(build(byoc, "https://10.1.2.3", AuthConfig::None, secrets(&[]).await), Err(ConnectorError::Egress(_))));
}

#[tokio::test]
async fn token_url_must_pass_the_egress_policy() {
    let server = MockServer::start().await;
    mock_ok(&server).await;
    let local = || {
        let p = EgressPolicy::new(Profile::LocalCore, "t").allow_insecure_http().unwrap().allow_loopback().unwrap();
        GuardedClient::build(Duration::from_secs(5), p).unwrap()
    };
    let store = secrets(&[("id", "cid"), ("sec", "csecret")]).await;
    for token_url in ["http://169.254.169.254/latest/api/token", "http://10.0.0.5/token", "http://metadata.google.internal/token"] {
        let auth = AuthConfig::Oauth2ClientCredentials {
            token_url: token_url.into(),
            client_id_secret: "id".into(),
            client_secret_secret: "sec".into(),
            scope: None,
        };
        let c = build(local(), &server.uri(), auth, store.clone()).unwrap();
        let err = c.send_json(&HttpRequest::get(c.url("/v1/x").unwrap())).await.unwrap_err();
        assert!(matches!(err, ConnectorError::Egress(_)), "{token_url}: {err:?}");
    }
    assert!(server.received_requests().await.unwrap().is_empty(), "the data request must not be sent without a token");

    // Production: a plain-http token URL is refused before resolution or connection.
    let prod = GuardedClient::build(Duration::from_secs(1), EgressPolicy::new(Profile::ProductionGcp, "t")).unwrap();
    let auth = AuthConfig::Oauth2ClientCredentials {
        token_url: "http://login.example.invalid/services/oauth2/token".into(),
        client_id_secret: "id".into(),
        client_secret_secret: "sec".into(),
        scope: None,
    };
    let c = build(prod, "https://vendor.example.invalid", auth, store).unwrap();
    let err = c.send_json(&HttpRequest::get(c.url("/v1/x").unwrap())).await.unwrap_err();
    assert!(matches!(err, ConnectorError::Egress(_)), "{err:?}");
}

#[tokio::test]
async fn token_endpoint_redirects_are_not_followed() {
    let server = MockServer::start().await;
    let elsewhere = format!("{}/collect", server.uri());
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(ResponseTemplate::new(307).insert_header("Location", elsewhere.as_str()))
        .mount(&server)
        .await;
    Mock::given(method("POST")).and(path("/collect")).respond_with(ResponseTemplate::new(200)).expect(0).mount(&server).await;
    let p = EgressPolicy::new(Profile::LocalCore, "t").allow_insecure_http().unwrap().allow_loopback().unwrap();
    let http = GuardedClient::build(Duration::from_secs(5), p).unwrap();
    let auth = AuthConfig::Oauth2ClientCredentials {
        token_url: format!("{}/oauth/token", server.uri()),
        client_id_secret: "id".into(),
        client_secret_secret: "sec".into(),
        scope: None,
    };
    let c = build(http, &server.uri(), auth, secrets(&[("id", "cid"), ("sec", "csecret")]).await).unwrap();
    let err = c.send_json(&HttpRequest::get(c.url("/v1/x").unwrap())).await.unwrap_err();
    assert!(matches!(err, ConnectorError::Auth(ref m) if m.contains("307")), "{err:?}");
    let reqs = server.received_requests().await.unwrap();
    assert_eq!(reqs.len(), 1, "only the token request itself; the redirect target is never contacted");
    assert_eq!(reqs[0].url.path(), "/oauth/token");
}

#[tokio::test]
async fn next_links_are_checked_against_the_policy() {
    let server = MockServer::start().await;
    let p = EgressPolicy::new(Profile::LocalCore, "t").allow_insecure_http().unwrap().allow_loopback().unwrap();
    let http = GuardedClient::build(Duration::from_secs(5), p).unwrap();
    let c = build(http, &server.uri(), AuthConfig::None, secrets(&[]).await).unwrap();
    assert!(c.follow("/v1/x?page=2").is_ok());
    for bad in ["http://169.254.169.254/latest/meta-data/", "http://10.0.0.1/x", "https://elsewhere.example.invalid/x"] {
        assert!(c.follow(bad).is_err(), "{bad}");
    }
}
