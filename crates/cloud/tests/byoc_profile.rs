//! BYOC profile tests (Stage A, no emulator needed).
//!
//! * BYOC-CP: the data-plane -> control-plane boundary is deny-by-default (property-based).
//! * BYOC-CRED: BYOC profiles refuse static long-lived cloud credentials at startup
//!   (`axiom_config::AppConfig`, owned by the security workstream, consumed here unchanged) and
//!   the credential policy refuses static keys and tokens living longer than one hour.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use axiom_cloud::byoc::{CONTROL_PLANE_FIELDS, ControlPlaneReport, CredentialKind, check_credential_kind, check_token_lifetime};
use axiom_config::{AppConfig, EnvSnapshot};
use proptest::prelude::*;
use serde_json::{Map, Value, json};

fn allowlisted(k: &str) -> bool {
    CONTROL_PLANE_FIELDS.iter().any(|(n, _)| *n == k)
}

proptest! {
    /// Any object with at least one key outside the allowlist is refused, whatever its value.
    #[test]
    fn unknown_keys_are_always_refused(key in "[a-zA-Z_][a-zA-Z0-9_]{0,30}", val in any::<u32>()) {
        prop_assume!(!allowlisted(&key));
        let mut m = Map::new();
        m.insert("component".into(), json!("api"));
        m.insert(key, json!(val));
        prop_assert!(ControlPlaneReport::new(Value::Object(m)).is_err());
    }

    /// Free-form text (spaces, padding, slashes, uppercase, >64 chars) never passes in any
    /// string-typed field, so data cannot be smuggled as prose or base64.
    #[test]
    fn free_text_is_refused_in_string_fields(s in ".{0,200}") {
        let slug_ok = (1..=64).contains(&s.len())
            && s.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
            && s.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | ':' | '-'));
        let r = ControlPlaneReport::new(json!({ "component": s }));
        prop_assert_eq!(r.is_ok(), slug_ok);
    }

    /// Nested values are refused for every allowlisted key.
    #[test]
    fn nested_values_are_refused(idx in 0..CONTROL_PLANE_FIELDS.len(), inner in "[a-z]{1,10}") {
        let (k, _) = CONTROL_PLANE_FIELDS[idx];
        let mut m = Map::new();
        m.insert(k.into(), json!({ "v": inner }));
        prop_assert!(ControlPlaneReport::new(Value::Object(m)).is_err());
    }
}

/// A BYOC-shaped base configuration (synthetic hosts) so the profile rules actually run; the
/// guard evaluates credential rules only once database, issuer and audience are present.
const BASE: &[(&str, &str)] = &[
    ("AXIOM_DATABASE_URL", "postgres://axiom_app@db.byoc.example.com:5432/axiom?sslmode=verify-full"),
    ("AXIOM_OIDC_ISSUER", "https://id.byoc.example.com/realms/axiom"),
    ("AXIOM_OIDC_AUDIENCE", "axiom-api"),
];

fn violations(pairs: &[(&str, &str)]) -> axiom_config::ConfigError {
    match AppConfig::from_env(&EnvSnapshot::from_pairs(BASE.iter().chain(pairs.iter()).copied())) {
        Ok(_) => panic!("config unexpectedly accepted"),
        Err(e) => e,
    }
}

#[test]
fn byoc_profiles_refuse_static_cloud_keys() {
    let gcp = violations(&[("AXIOM_PROFILE", "byoc-gcp"), ("GOOGLE_APPLICATION_CREDENTIALS", "/var/secrets/sa-key.json")]);
    assert!(gcp.has("static_credential"), "byoc-gcp must refuse a service-account key file");
    let aws = violations(&[("AXIOM_PROFILE", "byoc-aws"), ("AWS_ACCESS_KEY_ID", "AKIAAXIOMSYNTHETIC01")]);
    assert!(aws.has("static_credential"), "byoc-aws must refuse IAM user keys");
    let az = violations(&[("AXIOM_PROFILE", "byoc-azure"), ("AZURE_CLIENT_SECRET", "synthetic-not-a-secret")]);
    assert!(az.has("static_credential"), "byoc-azure must refuse client secrets");
    let az_key = violations(&[("AXIOM_PROFILE", "byoc-azure"), ("AZURE_STORAGE_KEY", "c3ludGhldGlj")]);
    assert!(az_key.has("static_credential"), "byoc-azure must refuse storage account keys");
}

#[test]
fn byoc_profiles_refuse_emulator_dummy_credentials() {
    let e = violations(&[("AXIOM_PROFILE", "byoc-aws"), ("AWS_ACCESS_KEY_ID", "test"), ("AWS_SECRET_ACCESS_KEY", "test")]);
    assert!(e.has("dummy_credential"));
}

#[test]
fn credential_policy_matches_short_lived_model() {
    assert!(check_credential_kind(CredentialKind::WorkloadIdentity, true).is_ok());
    assert!(check_credential_kind(CredentialKind::StaticKey, true).is_err());
    assert!(check_credential_kind(CredentialKind::EmulatorDummy, true).is_err());
    assert!(check_token_lifetime(0, 3600).is_ok());
    assert!(check_token_lifetime(0, 12 * 3600).is_err());
}
