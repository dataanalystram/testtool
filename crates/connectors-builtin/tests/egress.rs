//! The generic OpenAPI connector (and so every tenant-supplied base URL) under the egress guard:
//! internal destinations and plain http outside local profiles are refused before any request,
//! and a host name that resolves to loopback never receives one. Synthetic data only.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axiom_cloud_local::MemorySecretStore;
use axiom_connector_sdk::ConnectorError;
use axiom_connector_sdk::auth::{AuthConfig, Authenticator};
use axiom_connector_sdk::connector::{Connector, ReadRequest};
use axiom_connector_sdk::egress::{EgressPolicy, GuardedClient, HostLookup, Profile};
use axiom_connector_sdk::http::{HttpClient, HttpClientConfig};
use axiom_connector_sdk::ratelimit::TokenBucket;
use axiom_connector_sdk::retry::RetryPolicy;
use axiom_connectors_builtin::skilljar;
use common::fixture;
use serde_json::json;
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, ResponseTemplate};

#[derive(Debug)]
struct Fixed(IpAddr);

#[async_trait]
impl HostLookup for Fixed {
    async fn lookup(&self, _host: &str) -> std::io::Result<Vec<IpAddr>> {
        Ok(vec![self.0])
    }
}

fn client(http: GuardedClient, base: &str) -> Result<HttpClient, ConnectorError> {
    let mut cfg = HttpClientConfig::new(url::Url::parse(base).unwrap());
    cfg.retry = RetryPolicy::immediate(1);
    let auth = Arc::new(Authenticator::new(AuthConfig::None, Arc::new(MemorySecretStore::default()), http.clone()));
    HttpClient::new(cfg, http, auth, Arc::new(TokenBucket::unlimited()))
}

#[tokio::test]
async fn openapi_connector_refuses_internal_bases_under_production() {
    for base in [
        "https://127.0.0.1",
        "https://10.0.0.1",
        "https://169.254.169.254",
        "https://[fd00:ec2::254]",
        "https://100.64.0.1",
        "https://localhost",
        "http://api.example.invalid",
    ] {
        let http = GuardedClient::build(Duration::from_secs(1), EgressPolicy::new(Profile::ProductionGcp, "t")).unwrap();
        assert!(matches!(client(http, base), Err(ConnectorError::Egress(_))), "{base}");
    }
}

#[tokio::test]
async fn openapi_connector_host_resolving_to_loopback_never_reaches_it() {
    let server = MockServer::start().await;
    Mock::given(method("GET")).respond_with(ResponseTemplate::new(200).set_body_json(json!([]))).mount(&server).await;
    let base = format!("http://rebind.example.invalid:{}", server.address().port());
    let policy = EgressPolicy::new(Profile::LocalCore, "t").allow_insecure_http().unwrap();
    let http = GuardedClient::build_with_lookup(Duration::from_secs(5), policy, Arc::new(Fixed("127.0.0.1".parse().unwrap()))).unwrap();
    let sj = skilljar::connector(client(http, &base).unwrap(), &fixture("skilljar/openapi-subset.yaml"), Some(&["/v1/users"])).unwrap();
    let r = sj.read_page(&ReadRequest { object: "/v1/users".into(), watermark: None, page: None, page_size: 10 }).await;
    assert!(r.is_err());
    assert!(server.received_requests().await.unwrap().is_empty());
}
