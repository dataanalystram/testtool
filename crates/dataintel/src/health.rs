//! Connection testing, connector health and capability versioning.
//!
//! * [`test_connection`] makes ONE read-only call (`discover_objects`) and reports reachability,
//!   latency and an error class - never the credential or the raw vendor body.
//! * [`HealthState`] folds recent outcomes (tests, discoveries, syncs) into healthy / degraded /
//!   failing, with data freshness per mapping (age of the last successful sync).
//! * [`Capabilities`] is the versioned capability descriptor of a connector taken from its
//!   validated manifest (manifest version, API versions, incremental / deletion support,
//!   pagination and rate-limit declarations); its fingerprint changes when capabilities change,
//!   which the store records as a new capability version.

use std::time::Instant;

use axiom_connector_sdk::connector::Connector;
use axiom_connector_sdk::{ConnectorError, ConnectorManifest};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Error classes shown for a failed call (no vendor text, no secrets).
pub fn error_class(e: &ConnectorError) -> &'static str {
    match e {
        ConnectorError::Config(_) | ConnectorError::Manifest(_) => "configuration",
        ConnectorError::Secret(_) | ConnectorError::Auth(_) => "authentication",
        ConnectorError::RateLimited { .. } => "rate_limited",
        ConnectorError::Http { status, .. } if *status == 401 || *status == 403 => "authentication",
        ConnectorError::Http { status, .. } if *status >= 500 => "vendor_unavailable",
        ConnectorError::Http { .. } => "vendor_rejected",
        ConnectorError::Transport(_) => "network",
        ConnectorError::Decode(_) | ConnectorError::Pagination(_) => "unexpected_response",
        ConnectorError::WriteDisabled(_) => "write_disabled",
        ConnectorError::Unsupported(_) => "unsupported",
        _ => "other",
    }
}

/// Result of a connection test.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConnectionTest {
    pub ok: bool,
    pub latency_ms: u64,
    pub objects_visible: Option<usize>,
    pub error_class: Option<String>,
    /// Seconds the vendor asked us to wait (rate limit), when it said.
    pub retry_after_seconds: Option<u64>,
    pub tested_at: DateTime<Utc>,
}

/// One read-only probe.
pub async fn test_connection(c: &dyn Connector) -> ConnectionTest {
    let started = Instant::now();
    let r = c.discover_objects().await;
    let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    match r {
        Ok(objs) => ConnectionTest {
            ok: true,
            latency_ms,
            objects_visible: Some(objs.len()),
            error_class: None,
            retry_after_seconds: None,
            tested_at: Utc::now(),
        },
        Err(e) => ConnectionTest {
            ok: false,
            latency_ms,
            objects_visible: None,
            error_class: Some(error_class(&e).to_string()),
            retry_after_seconds: match &e {
                ConnectorError::RateLimited { retry_after } => retry_after.map(|d| d.as_secs()),
                _ => None,
            },
            tested_at: Utc::now(),
        },
    }
}

/// Folded health of a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthState {
    Healthy,
    Degraded,
    Failing,
    Unknown,
}

impl HealthState {
    pub fn as_str(self) -> &'static str {
        match self {
            HealthState::Healthy => "healthy",
            HealthState::Degraded => "degraded",
            HealthState::Failing => "failing",
            HealthState::Unknown => "unknown",
        }
    }
}

/// Health from outcomes, newest first (`true` = success): the newest failing with 3+
/// consecutive failures is failing, any failure among the last 5 is degraded.
pub fn fold_health(newest_first: &[bool]) -> HealthState {
    let Some(first) = newest_first.first() else { return HealthState::Unknown };
    let consecutive_failures = newest_first.iter().take_while(|ok| !**ok).count();
    if !first && consecutive_failures >= 3 {
        HealthState::Failing
    } else if newest_first.iter().take(5).any(|ok| !ok) {
        HealthState::Degraded
    } else {
        HealthState::Healthy
    }
}

/// Versioned capability descriptor of a connector.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Capabilities {
    pub connector: String,
    pub manifest_version: String,
    pub api_versions: Vec<String>,
    pub incremental_sync: Value,
    pub deletion_handling: Value,
    pub pagination: Value,
    pub rate_limits: Value,
    pub default_mode: Value,
    /// Always false in M10: external writes are compiled out.
    pub writes_enabled: bool,
    pub fingerprint: String,
}

impl Capabilities {
    pub fn of(m: &ConnectorManifest) -> Self {
        let j = |v: Result<Value, serde_json::Error>| v.unwrap_or(Value::Null);
        let mut c = Capabilities {
            connector: m.connector.clone(),
            manifest_version: m.manifest_version.clone(),
            api_versions: m.api_versions.iter().map(|a| a.version.clone()).collect(),
            incremental_sync: j(serde_json::to_value(&m.incremental_sync)),
            deletion_handling: j(serde_json::to_value(&m.deletion_handling)),
            pagination: j(serde_json::to_value(&m.pagination)),
            rate_limits: j(serde_json::to_value(&m.rate_limits)),
            default_mode: j(serde_json::to_value(&m.default_mode)),
            writes_enabled: false,
            fingerprint: String::new(),
        };
        c.fingerprint = crate::sha256_json(&serde_json::to_value(&c).unwrap_or(Value::Null));
        c
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::FixtureConnector;

    #[tokio::test]
    async fn connection_test_is_one_read_only_call() {
        let c = FixtureConnector::hubspot();
        let t = test_connection(&c).await;
        assert!(t.ok && t.objects_visible == Some(2) && t.error_class.is_none());
        assert_eq!(c.call_log(), vec!["discover_objects".to_string()]);
    }

    #[test]
    fn health_folding_and_error_classes() {
        assert_eq!(fold_health(&[]), HealthState::Unknown);
        assert_eq!(fold_health(&[true, true, true]), HealthState::Healthy);
        assert_eq!(fold_health(&[true, false, true]), HealthState::Degraded);
        assert_eq!(fold_health(&[false, false, false, true]), HealthState::Failing);
        assert_eq!(error_class(&ConnectorError::Http { status: 401, message: "secret-ish".into() }), "authentication");
        assert_eq!(error_class(&ConnectorError::RateLimited { retry_after: None }), "rate_limited");
        assert_eq!(error_class(&ConnectorError::Http { status: 503, message: String::new() }), "vendor_unavailable");
    }

    #[test]
    fn capabilities_are_versioned_by_fingerprint() {
        let a = Capabilities::of(FixtureConnector::salesforce().manifest());
        let b = Capabilities::of(FixtureConnector::salesforce().manifest());
        assert_eq!(a.fingerprint, b.fingerprint);
        assert!(!a.writes_enabled && !a.api_versions.is_empty());
        let mut m = FixtureConnector::salesforce().manifest().clone();
        m.manifest_version = "9.9.9".into();
        assert_ne!(Capabilities::of(&m).fingerprint, a.fingerprint);
    }
}
