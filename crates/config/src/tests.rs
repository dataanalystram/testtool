use super::*;

type Vars = Vec<(String, String)>;

fn base(profile: &str) -> Vars {
    vec![
        ("AXIOM_PROFILE".into(), profile.into()),
        ("AXIOM_DATABASE_URL".into(), "postgres://axiom_app:synthetic-pw-0001@db.prod.example.net:5432/axiom?sslmode=verify-full".into()),
        ("AXIOM_OIDC_ISSUER".into(), "https://id.example.invalid/realms/axiom".into()),
        ("AXIOM_OIDC_AUDIENCE".into(), "axiom-api".into()),
    ]
}

fn with(mut v: Vars, k: &str, val: &str) -> Vars {
    v.retain(|(kk, _)| kk != k);
    v.push((k.into(), val.into()));
    v
}

fn load(v: Vars) -> Result<AppConfig, ConfigError> {
    AppConfig::from_env(&EnvSnapshot::from_pairs(v))
}

#[test]
fn production_clean_config_starts() {
    let cfg = load(base("production-gcp")).expect("clean production config must load");
    assert_eq!(cfg.profile, Profile::ProductionGcp);
    assert_eq!(cfg.oidc.jwks_url.as_str(), "https://id.example.invalid/realms/axiom/protocol/openid-connect/certs");
    assert!(!format!("{cfg:?}").contains("synthetic-pw-0001"), "Debug output must redact the DSN");
}

#[test]
fn missing_profile_is_refused() {
    assert!(load(vec![]).unwrap_err().has("missing_required"));
}

#[test]
fn unknown_profile_is_refused() {
    assert!(load(with(base("x"), "AXIOM_PROFILE", "prod")).unwrap_err().has("invalid_value"));
}

#[test]
fn production_refuses_emulator_cloud_endpoint() {
    for host in [
        "http://localhost:4588",
        "https://floci-gcp:4588",
        "https://127.0.0.1:4566",
        "https://azurite:10000",
        "https://host.docker.internal:4566",
        "https://[::1]:4577",
    ] {
        let err = load(with(base("production-gcp"), "AXIOM_CLOUD_ENDPOINT", host)).unwrap_err();
        assert!(err.has("emulator_endpoint"), "{host} must be refused: {err}");
    }
}

#[test]
fn production_allows_private_https_endpoint() {
    load(with(base("production-gcp"), "AXIOM_CLOUD_ENDPOINT", "https://storage.p.googleapis.com")).expect("private endpoint ok");
}

#[test]
fn production_refuses_emulator_env_vars() {
    for k in ["STORAGE_EMULATOR_HOST", "PUBSUB_EMULATOR_HOST", "FLOCI_HOST", "LOCALSTACK_HOST"] {
        let err = load(with(base("production-gcp"), k, "localhost:8085")).unwrap_err();
        assert!(err.has("emulator_endpoint"), "{k}");
    }
}

#[test]
fn production_refuses_aws_endpoint_url_pointing_to_floci() {
    assert!(load(with(base("byoc-aws"), "AWS_ENDPOINT_URL", "http://floci:4566")).unwrap_err().has("emulator_endpoint"));
}

#[test]
fn production_refuses_dummy_credentials() {
    for (k, v) in [("AWS_ACCESS_KEY_ID", "test"), ("AWS_SECRET_ACCESS_KEY", "test"), ("AZURE_STORAGE_ACCOUNT", "devstoreaccount1")] {
        assert!(load(with(base("byoc-aws"), k, v)).unwrap_err().has("dummy_credential"), "{k}");
    }
}

#[test]
fn documented_example_key_is_detected_by_fingerprint() {
    // Assembled at runtime so the literal never appears in source as one token.
    let example = format!("{}{}", "AKIAIOSFODNN7", "EXAMPLE");
    assert!(is_dummy_credential(&example));
    assert!(!is_dummy_credential("synthetic-non-dummy-value"));
}

#[test]
fn production_refuses_dummy_database_password() {
    let err =
        load(with(base("production-gcp"), "AXIOM_DATABASE_URL", "postgres://axiom_app:postgres@db.example.net/axiom?sslmode=require"))
            .unwrap_err();
    assert!(err.has("dummy_credential"));
}

#[test]
fn production_refuses_superuser_database_role() {
    let err = load(with(
        base("production-gcp"),
        "AXIOM_DATABASE_URL",
        "postgres://postgres:synthetic-pw-0002@db.example.net/axiom?sslmode=require",
    ))
    .unwrap_err();
    assert!(err.has("privileged_role"));
}

#[test]
fn production_requires_database_tls_except_loopback_proxy() {
    let err = load(with(
        base("production-gcp"),
        "AXIOM_DATABASE_URL",
        "postgres://axiom_app:synthetic-pw-0002@db.example.net/axiom?sslmode=disable",
    ))
    .unwrap_err();
    assert!(err.has("insecure_transport"));
    load(with(base("production-gcp"), "AXIOM_DATABASE_URL", "postgres://axiom_app:synthetic-pw-0002@127.0.0.1:5432/axiom"))
        .expect("loopback auth-proxy hop allowed");
}

#[test]
fn production_refuses_http_issuer() {
    assert!(
        load(with(base("production-gcp"), "AXIOM_OIDC_ISSUER", "http://id.example.invalid/realms/axiom"))
            .unwrap_err()
            .has("insecure_transport")
    );
}

#[test]
fn production_refuses_localhost_issuer() {
    assert!(
        load(with(base("production-gcp"), "AXIOM_OIDC_ISSUER", "https://localhost:8443/realms/axiom"))
            .unwrap_err()
            .has("emulator_endpoint")
    );
}

#[test]
fn production_refuses_static_keys() {
    let long_lived = format!("{}{}", "AKIA", "2Q7XJ4M5N6P7R8S9");
    assert!(load(with(base("byoc-aws"), "AWS_ACCESS_KEY_ID", &long_lived)).unwrap_err().has("static_credential"));
    assert!(load(with(base("byoc-azure"), "AZURE_CLIENT_SECRET", "not-a-real-client-value")).unwrap_err().has("static_credential"));
    assert!(load(with(base("production-gcp"), "GOOGLE_APPLICATION_CREDENTIALS", "/keys/sa.json")).unwrap_err().has("static_credential"));
}

#[test]
fn production_refuses_insecure_switches() {
    assert!(load(with(base("production-gcp"), "AXIOM_ALLOW_INSECURE", "true")).unwrap_err().has("insecure_setting"));
    assert!(load(with(base("production-gcp"), "AXIOM_OIDC_ALLOWED_ALGS", "RS256,HS256")).unwrap_err().has("insecure_setting"));
    assert!(load(with(base("production-gcp"), "AXIOM_OIDC_ALLOWED_ALGS", "none")).unwrap_err().has("insecure_setting"));
    assert!(load(with(base("production-gcp"), "AXIOM_OIDC_LEEWAY_SECS", "3600")).unwrap_err().has("insecure_setting"));
    assert!(load(with(base("byoc-aws"), "AWS_EC2_METADATA_DISABLED", "true")).unwrap_err().has("insecure_setting"));
}

#[test]
fn staging_also_refuses_emulators() {
    assert!(load(with(base("staging-aws"), "AXIOM_CLOUD_ENDPOINT", "http://localhost:4566")).unwrap_err().has("emulator_endpoint"));
}

#[test]
fn byoc_refuses_full_telemetry_and_data_export() {
    assert!(load(with(base("byoc-gcp"), "AXIOM_TELEMETRY_MODE", "full")).unwrap_err().has("byoc_telemetry"));
    assert!(load(with(base("byoc-gcp"), "AXIOM_CONTROL_PLANE_DATA_EXPORT", "true")).unwrap_err().has("byoc_data_export"));
    assert_eq!(load(base("byoc-gcp")).unwrap().telemetry, TelemetryMode::Restricted, "BYOC defaults to restricted telemetry");
}

fn local(profile: &str) -> Vars {
    vec![
        ("AXIOM_PROFILE".into(), profile.into()),
        ("AXIOM_DATABASE_URL".into(), "postgres://axiom_app:localdev@127.0.0.1:5432/axiom".into()),
        ("AXIOM_OIDC_ISSUER".into(), "http://127.0.0.1:8081/realms/axiom".into()),
        ("AXIOM_OIDC_AUDIENCE".into(), "axiom-api".into()),
    ]
}

#[test]
fn local_core_accepts_local_values() {
    load(local("local-core")).expect("local-core may use local settings");
}

#[test]
fn local_cloud_profile_requires_emulator_endpoint_and_no_metadata_probe() {
    let err = load(local("local-aws")).unwrap_err();
    assert!(err.has("real_cloud_from_local"));
    assert!(err.has("credential_discovery"));
    let ok = with(with(local("local-aws"), "AXIOM_CLOUD_ENDPOINT", "http://127.0.0.1:4566"), "AWS_EC2_METADATA_DISABLED", "true");
    load(ok).expect("local-aws with emulator endpoint");
}

#[test]
fn local_cloud_profile_refuses_real_cloud_endpoint() {
    assert!(
        load(with(local("local-gcp"), "AXIOM_CLOUD_ENDPOINT", "https://storage.googleapis.com")).unwrap_err().has("real_cloud_from_local")
    );
}

#[test]
fn every_profile_parses_and_round_trips() {
    for p in Profile::ALL {
        assert_eq!(p.as_str().parse::<Profile>().unwrap(), p);
    }
}

#[test]
fn staging_refuses_static_keys_too() {
    for profile in ["staging-aws", "staging-gcp", "staging-azure"] {
        let long_lived = format!("{}{}", "AKIA", "2Q7XJ4M5N6P7R8S9");
        assert!(load(with(base(profile), "AWS_ACCESS_KEY_ID", &long_lived)).unwrap_err().has("static_credential"), "{profile}");
        assert!(load(with(base(profile), "AZURE_CLIENT_SECRET", "not-a-real-client-value")).unwrap_err().has("static_credential"));
        assert!(load(with(base(profile), "GOOGLE_APPLICATION_CREDENTIALS", "/keys/sa.json")).unwrap_err().has("static_credential"));
    }
}

#[test]
fn azure_client_certificate_path_is_a_static_credential() {
    for profile in ["staging-azure", "byoc-azure"] {
        let err = load(with(base(profile), "AZURE_CLIENT_CERTIFICATE_PATH", "/certs/sp.pem")).unwrap_err();
        assert!(err.has("static_credential"), "{profile}: {err}");
    }
}

#[test]
fn azure_connection_string_with_account_key_is_refused() {
    // Synthetic values only; assembled so no real-looking key literal sits in source.
    let cs = format!(
        "DefaultEndpointsProtocol=https;AccountName=synthacct01;{}={};EndpointSuffix=core.windows.net",
        "AccountKey", "c3ludGhldGlj"
    );
    for profile in ["staging-azure", "byoc-azure"] {
        assert!(load(with(base(profile), "AZURE_STORAGE_CONNECTION_STRING", &cs)).unwrap_err().has("static_credential"), "{profile}");
    }
    let sas = format!("BlobEndpoint=https://synthacct01.blob.core.windows.net;{}=sv%3Dsynthetic", "SharedAccessSignature");
    assert!(load(with(base("byoc-azure"), "AZURE_STORAGE_CONNECTION_STRING", &sas)).unwrap_err().has("static_credential"));
    // Lower-case key names are matched too (Azure parses them case-insensitively).
    assert!(azure_connection_string_has_static_key("accountkey=c3ludGhldGlj;AccountName=synthacct01"));
    // A key-less connection string (managed identity + endpoint) is accepted.
    let mi = "BlobEndpoint=https://synthacct01.blob.core.windows.net";
    assert!(!azure_connection_string_has_static_key(mi));
    load(with(base("byoc-azure"), "AZURE_STORAGE_CONNECTION_STRING", mi)).expect("key-less connection string allowed");
}

#[test]
fn azure_connection_string_pointing_at_emulator_is_refused() {
    for cs in ["UseDevelopmentStorage=true", "BlobEndpoint=http://127.0.0.1:10000/synthacct01", "BlobEndpoint=https://azurite:10000/x"] {
        let err = load(with(base("staging-azure"), "AZURE_STORAGE_CONNECTION_STRING", cs)).unwrap_err();
        assert!(err.has("emulator_endpoint"), "{cs}: {err}");
    }
}

#[test]
fn local_profiles_still_accept_emulator_connection_strings() {
    let v = with(
        with(
            with(local("local-azure"), "AXIOM_CLOUD_ENDPOINT", "http://127.0.0.1:10000"),
            "AZURE_STORAGE_CONNECTION_STRING",
            "UseDevelopmentStorage=true",
        ),
        "AZURE_CLIENT_CERTIFICATE_PATH",
        "/tmp/synthetic.pem",
    );
    load(v).expect("local profiles are not subject to the static-credential rule");
}

#[test]
fn trusted_proxies_default_to_none_and_are_parsed() {
    let cfg = load(base("production-gcp")).unwrap();
    assert!(cfg.trusted_proxies.is_empty(), "no proxy is trusted by default");
    assert_eq!(cfg.rate_limit, RateLimitSettings::default());
    let cfg = load(with(
        with(base("production-gcp"), "AXIOM_TRUSTED_PROXY_CIDRS", "10.231.0.10/32, 10.8.0.0/14"),
        "AXIOM_RATE_LIMIT_BURST",
        "60",
    ))
    .unwrap();
    assert_eq!(cfg.trusted_proxies.networks().len(), 2);
    assert_eq!(cfg.trusted_proxies.header(), ForwardedHeader::XForwardedFor);
    assert_eq!(cfg.rate_limit.burst, 60);
    let fwd =
        load(with(with(base("local-core"), "AXIOM_TRUSTED_PROXY_CIDRS", "10.231.0.10"), "AXIOM_FORWARDED_HEADER", "forwarded")).unwrap();
    assert_eq!(fwd.trusted_proxies.header(), ForwardedHeader::Forwarded);
}

#[test]
fn trusted_proxy_misconfiguration_is_refused() {
    for (k, v, code) in [
        ("AXIOM_TRUSTED_PROXY_CIDRS", "0.0.0.0/0", "insecure_setting"),
        ("AXIOM_TRUSTED_PROXY_CIDRS", "10.0.0.0/8, ::/0", "insecure_setting"),
        ("AXIOM_TRUSTED_PROXY_CIDRS", "10.0.0.1/8", "invalid_value"),
        ("AXIOM_TRUSTED_PROXY_CIDRS", "proxy.example.com", "invalid_value"),
        ("AXIOM_FORWARDED_HEADER", "x-real-ip", "invalid_value"),
        ("AXIOM_RATE_LIMIT_BURST", "0", "invalid_value"),
        ("AXIOM_RATE_LIMIT_PER_SEC", "lots", "invalid_value"),
    ] {
        for profile in ["production-gcp", "local-core"] {
            let e = load(with(base(profile), k, v)).unwrap_err();
            assert!(e.has(code), "{profile} {k}={v}: {e}");
        }
    }
}

#[cfg(unix)]
#[test]
fn database_url_file_variant_feeds_the_production_guard() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("axiom-config-file-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let write = |name: &str, body: &str, mode: u32| {
        let p = dir.join(name);
        std::fs::write(&p, body).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        p.to_str().unwrap().to_string()
    };
    let good = write("good", "postgres://axiom_app:synthetic-pw-0001@db.prod.example.net:5432/axiom?sslmode=verify-full\n", 0o440);
    let mut v = base("production-gcp");
    v.retain(|(k, _)| k != "AXIOM_DATABASE_URL");
    let cfg = load(with(v.clone(), "AXIOM_DATABASE_URL_FILE", &good)).expect("file variant loads");
    assert!(cfg.database_url.expose().ends_with("sslmode=verify-full"), "trimmed");
    // The value read from the file is checked like an inline value: a dummy password is refused.
    let dummy = write("dummy", "postgres://axiom_app:postgres@db.prod.example.net:5432/axiom?sslmode=require", 0o400);
    assert!(load(with(v.clone(), "AXIOM_DATABASE_URL_FILE", &dummy)).unwrap_err().has("dummy_credential"));
    let open = write("open", "postgres://axiom_app:synthetic-pw-0001@db.prod.example.net:5432/axiom?sslmode=verify-full", 0o644);
    assert!(load(with(v.clone(), "AXIOM_DATABASE_URL_FILE", &open)).unwrap_err().has("secret_file_permissions"));
    assert!(load(with(base("production-gcp"), "AXIOM_DATABASE_URL_FILE", &good)).unwrap_err().has("ambiguous_secret"));
    let _ = std::fs::remove_dir_all(&dir);
}
