//! BYOC control-plane / data-plane separation (docs/BYOC_ARCHITECTURE.md).
//!
//! In a BYOC deployment the **data plane** (database, object storage, secrets, keys, queues)
//! runs in the customer's cloud account and the **control plane** (fleet management, upgrades,
//! health) runs outside it. The only thing that may cross from data plane to control plane is a
//! [`ControlPlaneReport`]: a flat JSON object whose keys come from a fixed allowlist and whose
//! values have fixed, narrow types. Anything else (unknown keys, nested objects, arrays, long or
//! free-form strings, anything that could carry business data, secret values or key material) is
//! refused, so the boundary fails closed.
//!
//! The control plane never receives cloud credentials either: data-plane workloads use
//! platform-issued, short-lived workload identity ([`CredentialKind`]), and token lifetimes are
//! capped by [`check_token_lifetime`].

use std::time::Duration;

use serde_json::{Map, Value};

use crate::{CloudError, CloudResult};

/// Where a component runs in a BYOC deployment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Plane {
    /// Outside the customer account: fleet management, upgrades, health dashboards.
    Control,
    /// Inside the customer account: tenant data, keys, secrets, queues, database.
    Data,
}

/// Typed shape of one allowed control-plane field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldKind {
    /// Lowercase identifier / slug: `[a-z0-9][a-z0-9._:-]{0,63}` (ids, regions, component names).
    Slug,
    /// Semantic version or image tag: `[0-9A-Za-z.+-]{1,64}`.
    Version,
    /// One of `pass`, `fail`, `skipped`, `healthy`, `degraded`, `down`.
    Status,
    /// Non-negative integer below 2^53.
    Count,
    /// Lowercase SHA-256 hex digest (64 chars): evidence or manifest digests, never key material.
    Sha256,
    /// RFC 3339 UTC timestamp, e.g. `2026-12-31T01:15:00Z`.
    Timestamp,
}

/// The complete allowlist of fields that may leave the data plane. Adding a field is a reviewed
/// code change (security review in the PR), never configuration.
pub const CONTROL_PLANE_FIELDS: &[(&str, FieldKind)] = &[
    ("deployment_id", FieldKind::Slug),
    ("tenant_id", FieldKind::Slug),
    ("provider", FieldKind::Slug),
    ("region", FieldKind::Slug),
    ("component", FieldKind::Slug),
    ("check_id", FieldKind::Slug),
    ("version", FieldKind::Version),
    ("schema_version", FieldKind::Count),
    ("status", FieldKind::Status),
    ("object_count", FieldKind::Count),
    ("queue_depth", FieldKind::Count),
    ("error_count", FieldKind::Count),
    ("latency_ms", FieldKind::Count),
    ("evidence_sha256", FieldKind::Sha256),
    ("manifest_sha256", FieldKind::Sha256),
    ("observed_at", FieldKind::Timestamp),
];

/// Upper bound on the serialized size of one report.
pub const MAX_REPORT_BYTES: usize = 4096;

/// A validated data-plane -> control-plane message.
#[derive(Debug, Clone, PartialEq)]
pub struct ControlPlaneReport(Map<String, Value>);

impl ControlPlaneReport {
    /// Validate `value` against the allowlist. Deny by default: every key must be allowlisted and
    /// every value must match its kind.
    pub fn new(value: Value) -> CloudResult<Self> {
        let Value::Object(map) = value else {
            return Err(refuse("report must be a flat JSON object"));
        };
        for (k, v) in &map {
            let Some((_, kind)) = CONTROL_PLANE_FIELDS.iter().find(|(name, _)| name == k) else {
                return Err(refuse(&format!("field '{}' is not allowlisted", truncate(k))));
            };
            if !value_matches(*kind, v) {
                return Err(refuse(&format!("field '{k}' does not match its declared kind {kind:?}")));
            }
        }
        let report = Self(map);
        if report.to_json().len() > MAX_REPORT_BYTES {
            return Err(refuse("report exceeds MAX_REPORT_BYTES"));
        }
        Ok(report)
    }

    pub fn get(&self, field: &str) -> Option<&Value> {
        self.0.get(field)
    }

    pub fn to_json(&self) -> String {
        Value::Object(self.0.clone()).to_string()
    }
}

fn refuse(msg: &str) -> CloudError {
    CloudError::PermissionDenied(format!("control-plane boundary: {msg}"))
}

fn truncate(s: &str) -> String {
    s.chars().take(40).collect()
}

fn value_matches(kind: FieldKind, v: &Value) -> bool {
    match kind {
        FieldKind::Count => v.as_u64().is_some_and(|n| n < (1u64 << 53)),
        FieldKind::Slug => v.as_str().is_some_and(|s| {
            (1..=64).contains(&s.len())
                && s.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
                && s.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | ':' | '-'))
        }),
        FieldKind::Version => v
            .as_str()
            .is_some_and(|s| (1..=64).contains(&s.len()) && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '-'))),
        FieldKind::Status => v.as_str().is_some_and(|s| matches!(s, "pass" | "fail" | "skipped" | "healthy" | "degraded" | "down")),
        FieldKind::Sha256 => v.as_str().is_some_and(|s| s.len() == 64 && s.chars().all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))),
        FieldKind::Timestamp => {
            v.as_str().is_some_and(|s| s.len() <= 35 && s.ends_with('Z') && chrono::DateTime::parse_from_rfc3339(s).is_ok())
        }
    }
}

/// How a data-plane workload authenticates to its cloud. Only platform-issued, short-lived
/// credentials are acceptable outside local emulator profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialKind {
    /// GKE Workload Identity / Cloud Run service identity (GCP), IRSA / EKS Pod Identity (AWS),
    /// AKS Workload Identity / managed identity (Azure): tokens minted by the platform.
    WorkloadIdentity,
    /// OIDC federation (e.g. CI -> Workload Identity Federation / STS AssumeRoleWithWebIdentity /
    /// Entra federated credential) exchanging a short-lived token.
    FederatedOidc,
    /// Long-lived static secret: service-account key file, IAM user access key, client secret,
    /// storage account key. Never accepted outside local emulator profiles.
    StaticKey,
    /// Fixed dummy credential for a loopback emulator (CI and local only).
    EmulatorDummy,
}

/// Longest token lifetime accepted for a data-plane credential.
pub const MAX_TOKEN_TTL: Duration = Duration::from_secs(3600);

/// Whether a credential kind is acceptable. `real_cloud` is true for staging, production and
/// BYOC profiles (`axiom_config::Profile::requires_real_cloud`).
pub fn check_credential_kind(kind: CredentialKind, real_cloud: bool) -> CloudResult<()> {
    match (kind, real_cloud) {
        (CredentialKind::WorkloadIdentity | CredentialKind::FederatedOidc, _) => Ok(()),
        (CredentialKind::EmulatorDummy, false) => Ok(()),
        (CredentialKind::EmulatorDummy, true) => {
            Err(CloudError::PermissionDenied("emulator dummy credential in a real-cloud profile".into()))
        }
        (CredentialKind::StaticKey, _) => {
            Err(CloudError::PermissionDenied("static long-lived cloud keys are refused; use workload identity or OIDC federation".into()))
        }
    }
}

/// Refuse a token whose lifetime exceeds [`MAX_TOKEN_TTL`] (or is non-positive).
pub fn check_token_lifetime(issued_at_unix: i64, expires_at_unix: i64) -> CloudResult<()> {
    let ttl = expires_at_unix.saturating_sub(issued_at_unix);
    let max = i64::try_from(MAX_TOKEN_TTL.as_secs()).unwrap_or(i64::MAX);
    if ttl <= 0 || ttl > max {
        return Err(CloudError::PermissionDenied(format!("token lifetime {ttl}s outside (0, {max}]s")));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use serde_json::json;

    #[test]
    fn allowlisted_metadata_passes() {
        let r = ControlPlaneReport::new(json!({
            "deployment_id": "byoc-gcp-sandbox-a", "tenant_id": "tenant-a", "provider": "gcp",
            "region": "europe-west1", "component": "api", "version": "0.1.0+abc", "status": "healthy",
            "object_count": 12, "observed_at": "2026-12-31T01:15:00Z",
            "evidence_sha256": "a".repeat(64),
        }))
        .unwrap();
        assert_eq!(r.get("status"), Some(&json!("healthy")));
    }

    #[test]
    fn data_and_key_fields_are_refused() {
        for bad in [
            json!({ "payload": "x" }),
            json!({ "body": "x" }),
            json!({ "secret": "x" }),
            json!({ "data_key": "x" }),
            json!({ "component": { "nested": 1 } }),
            json!({ "component": ["a"] }),
            json!({ "component": "has space" }),
            json!({ "component": "UPPER" }),
            json!({ "version": "dGVzdA==" }),
            json!({ "status": "ok" }),
            json!({ "object_count": -1 }),
            json!({ "object_count": 1.5 }),
            json!({ "evidence_sha256": "Z".repeat(64) }),
            json!({ "observed_at": "yesterday" }),
            json!(["component"]),
        ] {
            assert!(ControlPlaneReport::new(bad.clone()).is_err(), "accepted {bad}");
        }
    }

    #[test]
    fn credential_kinds() {
        assert!(check_credential_kind(CredentialKind::WorkloadIdentity, true).is_ok());
        assert!(check_credential_kind(CredentialKind::FederatedOidc, true).is_ok());
        assert!(check_credential_kind(CredentialKind::StaticKey, true).is_err());
        assert!(check_credential_kind(CredentialKind::StaticKey, false).is_err());
        assert!(check_credential_kind(CredentialKind::EmulatorDummy, true).is_err());
        assert!(check_credential_kind(CredentialKind::EmulatorDummy, false).is_ok());
    }

    #[test]
    fn token_lifetime_cap() {
        assert!(check_token_lifetime(1_000, 1_000 + 3600).is_ok());
        assert!(check_token_lifetime(1_000, 1_000 + 3601).is_err());
        assert!(check_token_lifetime(1_000, 1_000).is_err());
        assert!(check_token_lifetime(1_000, 900).is_err());
    }
}
