//! HTTP client behaviour against a local mock server (wiremock). No vendor system is called.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::Duration;

use axiom_cloud_local::MemorySecretStore;
use axiom_connector_sdk::ConnectorError;
use axiom_connector_sdk::auth::{AuthConfig, Authenticator, JwtClaims, JwtSigner};
use axiom_connector_sdk::egress::{EgressPolicy, GuardedClient, Profile};
use axiom_connector_sdk::http::{HttpClient, HttpClientConfig, HttpRequest};
use axiom_connector_sdk::ratelimit::TokenBucket;
use axiom_connector_sdk::retry::RetryPolicy;
use axiom_connector_sdk::write_gate::Access;
use axiom_contracts::cloud::{SecretProvider, SecretValue};
use serde_json::json;
use wiremock::matchers::{body_string_contains, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

async fn secrets(pairs: &[(&str, &str)]) -> Arc<MemorySecretStore> {
    let s = MemorySecretStore::default();
    for (k, v) in pairs {
        s.put_secret(k, &SecretValue::new(v.as_bytes().to_vec())).await.unwrap();
    }
    Arc::new(s)
}

/// Local fixture policy: plain http and loopback are only accepted under a local profile.
fn local_http() -> GuardedClient {
    let policy = EgressPolicy::new(Profile::LocalCore, "tenant-synthetic").allow_insecure_http().unwrap().allow_loopback().unwrap();
    GuardedClient::build(Duration::from_secs(10), policy).unwrap()
}

async fn client(server: &MockServer, auth: AuthConfig, store: Arc<MemorySecretStore>, attempts: u32) -> HttpClient {
    let http = local_http();
    let mut cfg = HttpClientConfig::new(url::Url::parse(&server.uri()).unwrap());
    cfg.retry = RetryPolicy::immediate(attempts);
    cfg.quota_markers = vec!["REQUEST_LIMIT_EXCEEDED".into()];
    let auth = Arc::new(Authenticator::new(auth, store, http.clone()));
    HttpClient::new(cfg, http, auth, Arc::new(TokenBucket::unlimited())).unwrap()
}

#[tokio::test]
async fn api_key_header_is_sent_and_5xx_is_retried() {
    let server = MockServer::start().await;
    Mock::given(method("GET")).and(path("/v1/x")).respond_with(ResponseTemplate::new(503)).up_to_n_times(2).mount(&server).await;
    Mock::given(method("GET"))
        .and(path("/v1/x"))
        .and(header("Accesskey", "fixture-key"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"ok": true})))
        .expect(1)
        .mount(&server)
        .await;
    let auth = AuthConfig::ApiKeyHeader { header: "Accesskey".into(), secret: "gs-key".into() };
    let c = client(&server, auth, secrets(&[("gs-key", "fixture-key\n")]).await, 5).await;
    let v = c.send_json(&HttpRequest::get(c.url("/v1/x").unwrap())).await.unwrap();
    assert_eq!(v, json!({"ok": true}));
}

#[tokio::test]
async fn retry_after_is_honoured_and_long_waits_abort() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/short"))
        .respond_with(ResponseTemplate::new(429).insert_header("Retry-After", "0"))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("GET")).and(path("/short")).respond_with(ResponseTemplate::new(200).set_body_json(json!([]))).mount(&server).await;
    Mock::given(method("GET"))
        .and(path("/long"))
        .respond_with(ResponseTemplate::new(429).insert_header("Retry-After", "3600"))
        .mount(&server)
        .await;
    let c = client(&server, AuthConfig::None, secrets(&[]).await, 3).await;
    assert_eq!(c.send_json(&HttpRequest::get(c.url("/short").unwrap())).await.unwrap(), json!([]));
    let err = c.send_json(&HttpRequest::get(c.url("/long").unwrap())).await.unwrap_err();
    assert!(matches!(err, ConnectorError::RateLimited { retry_after: Some(d) } if d == Duration::from_secs(3600)), "{err:?}");
}

#[tokio::test]
async fn quota_marker_stops_without_retrying() {
    let server = MockServer::start().await;
    // Salesforce answers 403 + REQUEST_LIMIT_EXCEEDED when the org's API allocation is used up.
    Mock::given(method("GET"))
        .and(path("/q"))
        .respond_with(
            ResponseTemplate::new(403)
                .set_body_json(json!([{"message": "TotalRequests Limit exceeded.", "errorCode": "REQUEST_LIMIT_EXCEEDED"}])),
        )
        .expect(1)
        .mount(&server)
        .await;
    let c = client(&server, AuthConfig::None, secrets(&[]).await, 5).await;
    let err = c.send_json(&HttpRequest::get(c.url("/q").unwrap())).await.unwrap_err();
    assert!(matches!(err, ConnectorError::RateLimited { .. }));
    assert_eq!(err.to_error_response().status, 429);
}

#[tokio::test]
async fn client_credentials_token_is_cached_and_refreshed_once_on_401() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/services/oauth2/token"))
        .and(body_string_contains("grant_type=client_credentials"))
        .and(body_string_contains("client_id=cid"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"access_token": "tok-1", "instance_url": "https://example.invalid", "token_type": "Bearer"})),
        )
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("GET")).and(path("/data")).respond_with(ResponseTemplate::new(401)).up_to_n_times(1).mount(&server).await;
    Mock::given(method("GET"))
        .and(path("/data"))
        .and(header("Authorization", "Bearer tok-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"n": 1})))
        .mount(&server)
        .await;
    let auth = AuthConfig::Oauth2ClientCredentials {
        token_url: format!("{}/services/oauth2/token", server.uri()),
        client_id_secret: "sf-id".into(),
        client_secret_secret: "sf-secret".into(),
        scope: None,
    };
    let c = client(&server, auth, secrets(&[("sf-id", "cid"), ("sf-secret", "csecret")]).await, 3).await;
    assert_eq!(c.send_json(&HttpRequest::get(c.url("/data").unwrap())).await.unwrap(), json!({"n": 1}));
    assert_eq!(c.send_json(&HttpRequest::get(c.url("/data").unwrap())).await.unwrap(), json!({"n": 1}));
    assert_eq!(c.auth().instance_url().await.unwrap().as_deref(), Some("https://example.invalid"));
}

/// HS256 signer defined here so the test holds no RSA private key (secret scanners).
#[derive(Debug)]
struct TestSigner;
impl JwtSigner for TestSigner {
    fn sign(&self, claims: &JwtClaims, key: &[u8]) -> Result<String, ConnectorError> {
        let key = jsonwebtoken::EncodingKey::from_secret(key).map_err(|e| ConnectorError::Auth(e.to_string()))?;
        jsonwebtoken::encode(&jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256), claims, &key)
            .map_err(|e| ConnectorError::Auth(e.to_string()))
    }
}

#[tokio::test]
async fn jwt_bearer_exchange_posts_rfc7523_assertion() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/services/oauth2/token"))
        .and(body_string_contains("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer"))
        .and(body_string_contains("assertion="))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"access_token": "jwt-tok", "instance_url": "https://org.example.invalid"})),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/x"))
        .and(header("Authorization", "Bearer jwt-tok"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&server)
        .await;
    let auth = AuthConfig::Oauth2JwtBearer {
        token_url: format!("{}/services/oauth2/token", server.uri()),
        client_id: "consumer-key".into(),
        subject: "integration@example.invalid".into(),
        audience: "https://login.salesforce.com".into(),
        private_key_secret: "sf-key".into(),
    };
    let http = local_http();
    let cfg = HttpClientConfig::new(url::Url::parse(&server.uri()).unwrap());
    let store = secrets(&[("sf-key", "hs256-test-key-not-rsa")]).await;
    let a = Arc::new(Authenticator::new(auth, store, http.clone()).with_signer(Arc::new(TestSigner)));
    let c = HttpClient::new(cfg, http, a, Arc::new(TokenBucket::unlimited())).unwrap();
    c.send_json(&HttpRequest::get(c.url("/x").unwrap())).await.unwrap();

    let reqs = server.received_requests().await.unwrap();
    let token_req = reqs.iter().find(|r| r.url.path() == "/services/oauth2/token").unwrap();
    let assertion = url::form_urlencoded::parse(&token_req.body).find(|(k, _)| k == "assertion").map(|(_, v)| v.into_owned()).unwrap();
    let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::HS256);
    validation.set_audience(&["https://login.salesforce.com"]);
    let dkey = jsonwebtoken::DecodingKey::from_secret(b"hs256-test-key-not-rsa").unwrap();
    let data = jsonwebtoken::decode::<JwtClaims>(&assertion, &dkey, &validation).unwrap();
    assert_eq!(data.claims.iss, "consumer-key");
    assert_eq!(data.claims.sub, "integration@example.invalid");
    let ttl = data.claims.exp - chrono::Utc::now().timestamp();
    assert!((0..=180).contains(&ttl), "assertion must expire within 3 minutes, ttl={ttl}");
}

#[tokio::test]
async fn read_only_guard_and_same_origin_links() {
    let server = MockServer::start().await;
    let c = client(&server, AuthConfig::None, secrets(&[]).await, 1).await;
    let mut write = HttpRequest::get(c.url("/v1/data/objects/Company").unwrap());
    write.method = reqwest::Method::POST;
    write.access = Access::Write;
    assert!(matches!(c.send_json(&write).await, Err(ConnectorError::WriteDisabled(_))));
    assert!(server.received_requests().await.unwrap().is_empty(), "a refused write must not reach the network");
    assert!(c.follow("/services/data/v66.0/query/01gD0000002HU6KIAW-2000").is_ok());
    assert!(matches!(c.follow("https://attacker.example/steal"), Err(ConnectorError::Pagination(_))));
}

#[tokio::test]
async fn plain_http_base_is_refused_outside_local_profiles() {
    let http = GuardedClient::build(Duration::from_secs(1), EgressPolicy::new(Profile::ProductionGcp, "t")).unwrap();
    let auth = Arc::new(Authenticator::new(AuthConfig::None, secrets(&[]).await, http.clone()));
    let cfg = HttpClientConfig::new(url::Url::parse("http://vendor.example.invalid").unwrap());
    assert!(matches!(HttpClient::new(cfg, http, auth, Arc::new(TokenBucket::unlimited())), Err(ConnectorError::Egress(_))));
}
