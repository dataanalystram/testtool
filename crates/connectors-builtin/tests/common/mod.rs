//! Shared test helpers: an HTTP client pointed at a local mock server, and in-memory event sink
//! / sync-state store doubles with the outbox's de-duplication semantics. Synthetic data only.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axiom_cloud_local::MemorySecretStore;
use axiom_connector_sdk::ConnectorError;
use axiom_connector_sdk::auth::{AuthConfig, Authenticator};
use axiom_connector_sdk::egress::{EgressPolicy, GuardedClient, Profile};
use axiom_connector_sdk::http::{HttpClient, HttpClientConfig};
use axiom_connector_sdk::incremental::{SyncState, SyncStateStore};
use axiom_connector_sdk::ratelimit::TokenBucket;
use axiom_connector_sdk::retry::RetryPolicy;
use axiom_connector_sdk::runner::EventSink;
use axiom_contracts::cloud::{SecretProvider, SecretValue};
use axiom_events::NewEvent;
use wiremock::MockServer;

pub fn fixture(rel: &str) -> String {
    let p = format!("{}/../../fixtures/connectors/{rel}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("fixture {p}: {e}"))
}

pub fn fixture_json(rel: &str) -> serde_json::Value {
    serde_json::from_str(&fixture(rel)).unwrap()
}

pub async fn http(server: &MockServer, auth: AuthConfig, secrets: &[(&str, &str)]) -> HttpClient {
    let store = MemorySecretStore::default();
    for (k, v) in secrets {
        store.put_secret(k, &SecretValue::new(v.as_bytes().to_vec())).await.unwrap();
    }
    // Plain http and loopback (the mock server) are only accepted under a local profile.
    let policy = EgressPolicy::new(Profile::LocalCore, "tenant-synthetic").allow_insecure_http().unwrap().allow_loopback().unwrap();
    let reqwest = GuardedClient::build(Duration::from_secs(10), policy).unwrap();
    let mut cfg = HttpClientConfig::new(url::Url::parse(&server.uri()).unwrap());
    cfg.retry = RetryPolicy::immediate(2);
    cfg.quota_markers = vec!["REQUEST_LIMIT_EXCEEDED".into()];
    let auth = Arc::new(Authenticator::new(auth, Arc::new(store), reqwest.clone()));
    HttpClient::new(cfg, reqwest, auth, Arc::new(TokenBucket::unlimited())).unwrap()
}

/// In-memory sink: a repeated idempotency key is ignored, like the outbox's unique constraint.
#[derive(Debug, Default)]
pub struct Sink(pub Mutex<Vec<NewEvent>>);

impl Sink {
    pub fn of_type(&self, t: &str) -> Vec<NewEvent> {
        self.0.lock().unwrap().iter().filter(|e| e.event_type == t).cloned().collect()
    }
}

#[async_trait]
impl EventSink for Sink {
    async fn emit_batch(&self, events: &[NewEvent]) -> Result<(), ConnectorError> {
        let mut all = self.0.lock().unwrap();
        for e in events {
            if !all.iter().any(|x| x.idempotency_key == e.idempotency_key) {
                all.push(e.clone());
            }
        }
        Ok(())
    }
}

#[derive(Debug, Default)]
pub struct Store(pub Mutex<HashMap<(String, String, String), SyncState>>);

#[async_trait]
impl SyncStateStore for Store {
    async fn load(&self, c: &str, n: &str, o: &str) -> Result<Option<SyncState>, ConnectorError> {
        Ok(self.0.lock().unwrap().get(&(c.into(), n.into(), o.into())).cloned())
    }
    async fn save(&self, s: &SyncState) -> Result<(), ConnectorError> {
        self.0.lock().unwrap().insert((s.connector.clone(), s.connection.clone(), s.object.clone()), s.clone());
        Ok(())
    }
}
