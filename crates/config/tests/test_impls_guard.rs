//! SB-5: a binary that compiles in test/fake implementations (`test-impls`) must refuse to start
//! in staging, production and BYOC profiles. Cargo unifies features, so any crate whose own
//! `test-impls` feature forwards to `axiom-config/test-impls` turns this guard on for the whole
//! binary.

// Integration-test helpers: panicking on an unexpected result is the intent.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use axiom_config::{AppConfig, EnvSnapshot, Profile, TEST_IMPLS_COMPILED_IN, test_impls_violation};

#[test]
fn test_impls_refused_in_every_non_local_profile() {
    for p in Profile::ALL {
        let v = test_impls_violation(p, true);
        if p.is_local() {
            assert!(v.is_none(), "{p}: test-impls must stay allowed in local profiles");
        } else {
            let v = v.unwrap_or_else(|| panic!("{p}: test-impls must be refused"));
            assert_eq!(v.code, "test_impls_enabled");
        }
        assert!(test_impls_violation(p, false).is_none(), "{p}: no violation without test-impls");
    }
}

#[test]
fn compiled_in_flag_matches_the_feature() {
    assert_eq!(TEST_IMPLS_COMPILED_IN, cfg!(feature = "test-impls"));
}

fn prod_env(extra: &[(&str, &str)]) -> EnvSnapshot {
    let mut pairs: Vec<(String, String)> = vec![
        ("AXIOM_PROFILE".into(), "production-gcp".into()),
        ("AXIOM_DATABASE_URL".into(), "postgres://axiom_app:Q7v-long-random-value@10.20.0.5:5432/axiom?sslmode=verify-full".into()),
        ("AXIOM_OIDC_ISSUER".into(), "https://id.customer-idp.net/realms/axiom".into()),
        ("AXIOM_OIDC_AUDIENCE".into(), "axiom-api".into()),
        ("AXIOM_TELEMETRY_MODE".into(), "restricted".into()),
    ];
    pairs.extend(extra.iter().map(|(k, v)| (k.to_string(), v.to_string())));
    EnvSnapshot::from_pairs(pairs)
}

#[test]
fn test_harness_environment_refused_in_production() {
    let err = AppConfig::from_env(&prod_env(&[("AXIOM_TEST_DATABASE_URL", "postgres://x@127.0.0.1/t")])).unwrap_err();
    assert!(err.has("test_environment"), "{err}");
}

#[test]
fn production_config_follows_the_compiled_feature() {
    let r = AppConfig::from_env(&prod_env(&[]));
    if TEST_IMPLS_COMPILED_IN {
        assert!(r.as_ref().is_err_and(|e| e.has("test_impls_enabled")), "test-impls build must be refused in production");
    } else {
        assert!(r.as_ref().err().is_none_or(|e| !e.has("test_impls_enabled")), "no test-impls violation without the feature");
    }
}
