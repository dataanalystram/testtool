//! Environment-driven configuration for Axiom.
//!
//! * Configuration is read once at startup from environment variables (12-factor).
//! * Every value is validated before the process accepts traffic.
//! * Staging, production and BYOC profiles **refuse to start** when they detect
//!   emulator endpoints, well-known dummy credentials, static long-lived cloud keys
//!   or insecure settings. Local profiles refuse to start when they would talk to a
//!   real cloud endpoint (no accidental egress from test environments).
//!
//! The guard is deliberately conservative: a false positive costs an operator one
//! config change; a false negative could put an emulator or a dummy key in production.

use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use sha2::{Digest, Sha256};
use url::Url;

mod profile;
pub mod proxy;
pub mod secret_files;
pub use profile::{CloudProvider, Profile};
pub use proxy::{Cidr, ForwardedHeader, TrustedProxies};
pub use secret_files::{SECRET_FILE_KEYS, resolve_secret_files};

/// A string that must never be printed (credentials, DSNs with passwords).
#[derive(Clone, PartialEq, Eq)]
pub struct Redacted(String);

impl Redacted {
    pub fn new(v: impl Into<String>) -> Self {
        Self(v.into())
    }
    /// Explicit, greppable access to the secret value.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Redacted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Redacted(***)")
    }
}

/// Telemetry that may leave a deployment. BYOC deployments must not send full telemetry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TelemetryMode {
    Full,
    Restricted,
    Off,
}

impl FromStr for TelemetryMode {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "full" => Ok(Self::Full),
            "restricted" => Ok(Self::Restricted),
            "off" => Ok(Self::Off),
            other => Err(format!("unknown telemetry mode '{other}'")),
        }
    }
}

#[derive(Debug, Clone)]
pub struct OidcSettings {
    pub issuer: Url,
    pub audience: String,
    pub jwks_url: Url,
    pub allowed_algorithms: Vec<String>,
    pub tenant_claim: String,
    pub leeway_secs: u64,
}

#[derive(Debug, Clone)]
pub struct CloudSettings {
    pub provider: CloudProvider,
    /// Endpoint override (emulators in local profiles, private endpoints in production).
    pub endpoint: Option<Url>,
    pub region: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub profile: Profile,
    pub bind_addr: String,
    pub database_url: Redacted,
    pub oidc: OidcSettings,
    pub cloud: CloudSettings,
    pub telemetry: TelemetryMode,
    pub control_plane_url: Option<Url>,
    pub control_plane_data_export: bool,
    pub allow_insecure: bool,
    /// Reverse proxies whose forwarding header names the client (default none; M0.5).
    pub trusted_proxies: TrustedProxies,
    /// Per-client token bucket for the API (by client address before authentication, by
    /// principal after it).
    pub rate_limit: RateLimitSettings,
}

/// Token-bucket size and refill rate per client (`AXIOM_RATE_LIMIT_BURST`, default 120, and
/// `AXIOM_RATE_LIMIT_PER_SEC`, default 20).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitSettings {
    pub burst: u32,
    pub per_sec: u32,
}

impl Default for RateLimitSettings {
    fn default() -> Self {
        Self { burst: 120, per_sec: 20 }
    }
}

/// True when any crate in this build turned on `test-impls` (cargo unifies features, and every
/// crate's own `test-impls` feature forwards to `axiom-config/test-impls`).
pub const TEST_IMPLS_COMPILED_IN: bool = cfg!(feature = "test-impls");

/// SB-5: test/fake implementations are refused in staging, production and BYOC profiles.
pub fn test_impls_violation(profile: Profile, compiled_in: bool) -> Option<Violation> {
    (compiled_in && profile.requires_real_cloud()).then(|| Violation {
        code: "test_impls_enabled",
        key: "cargo feature test-impls".into(),
        message: format!("test/fake implementations are compiled into this binary; refused in profile {profile}"),
    })
}

/// One reason the configuration was refused. `code` is stable and used by tests and evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    pub code: &'static str,
    pub key: String,
    pub message: String,
}

#[derive(Debug, thiserror::Error)]
#[error("configuration refused ({} violation(s)): {}", .0.len(), summarize(.0))]
pub struct ConfigError(pub Vec<Violation>);

impl ConfigError {
    pub fn has(&self, code: &str) -> bool {
        self.0.iter().any(|v| v.code == code)
    }
}

fn summarize(v: &[Violation]) -> String {
    v.iter().map(|x| format!("[{}] {}: {}", x.code, x.key, x.message)).collect::<Vec<_>>().join("; ")
}

/// Hostname fragments that identify local emulators or developer machines.
const EMULATOR_HOST_MARKERS: &[&str] =
    &["floci", "azurite", "localstack", "fake-gcs", "gcs-emulator", "pubsub-emulator", "minio", "moto", "emulator", "host.docker.internal"];

/// Environment variables whose mere presence means an emulator is wired in.
const EMULATOR_ENV_VARS: &[&str] = &[
    "STORAGE_EMULATOR_HOST",
    "PUBSUB_EMULATOR_HOST",
    "FIRESTORE_EMULATOR_HOST",
    "DATASTORE_EMULATOR_HOST",
    "SPANNER_EMULATOR_HOST",
    "BIGTABLE_EMULATOR_HOST",
    "SECRET_MANAGER_EMULATOR_HOST",
    "AZURITE_ACCOUNTS",
];

/// Plain-text dummy values (compared case-insensitively).
const DUMMY_WORDS: &[&str] = &[
    "test",
    "testing",
    "dummy",
    "fake",
    "example",
    "changeme",
    "change-me",
    "password",
    "passw0rd",
    "secret",
    "admin",
    "postgres",
    "root",
    "minioadmin",
    "localstack",
    "floci",
    "devstoreaccount1",
    "local",
    "localdev",
    "xxx",
    "none",
    "axiom",
];

/// SHA-256 fingerprints of publicly documented example/emulator credentials
/// (stored as hashes so the literal values never appear in the repository).
const DUMMY_FINGERPRINTS: &[&str] = &[
    // AWS documentation example access key id
    "1a5d44a2dca19669d72edf4c4f1c27c4c1ca4b4408fbb17f6ce4ad452d78ddb3",
    // AWS documentation example secret access key
    "78314b11be2e581549ac1c4f616563fad3fdf0c3b71678f6e2299182080e0598",
    // Azurite well-known development account key
    "0011cc25eb4320717494d2703e8cba85743e71b500283c21c8b88147992f9059",
];

pub fn is_dummy_credential(value: &str) -> bool {
    let v = value.trim();
    if v.is_empty() {
        return true;
    }
    let lower = v.to_ascii_lowercase();
    if DUMMY_WORDS.contains(&lower.as_str()) {
        return true;
    }
    let fp = hex::encode(Sha256::digest(v.as_bytes()));
    DUMMY_FINGERPRINTS.contains(&fp.as_str())
}

pub fn is_loopback_host(host: &str) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    if h.eq_ignore_ascii_case("localhost") || h.to_ascii_lowercase().ends_with(".localhost") {
        return true;
    }
    match h.parse::<IpAddr>() {
        Ok(ip) => ip.is_loopback() || ip.is_unspecified(),
        Err(_) => false,
    }
}

/// True when the host points at an emulator, a loopback address or a developer-only name.
pub fn is_emulator_host(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    is_loopback_host(&lower)
        || lower.ends_with(".local")
        || (lower.ends_with(".internal") && lower != "metadata.google.internal")
        || EMULATOR_HOST_MARKERS.iter().any(|m| lower.contains(m))
}

/// A snapshot of environment variables. Tests pass maps; `from_process_env` reads the real env.
#[derive(Debug, Clone, Default)]
pub struct EnvSnapshot(BTreeMap<String, String>);

impl EnvSnapshot {
    pub fn from_process_env() -> Self {
        Self(std::env::vars().collect())
    }
    pub fn from_pairs<I, K, V>(pairs: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        Self(pairs.into_iter().map(|(k, v)| (k.into(), v.into())).collect())
    }
    pub fn get(&self, k: &str) -> Option<&str> {
        self.0.get(k).map(String::as_str).filter(|v| !v.is_empty())
    }
    fn keys(&self) -> impl Iterator<Item = &str> {
        self.0.keys().map(String::as_str)
    }
}

struct Collector(Vec<Violation>);

impl Collector {
    fn push(&mut self, code: &'static str, key: &str, message: impl Into<String>) {
        self.0.push(Violation { code, key: key.to_string(), message: message.into() });
    }
}

impl AppConfig {
    pub fn from_process_env() -> Result<Self, ConfigError> {
        Self::from_env(&EnvSnapshot::from_process_env())
    }

    /// Reads the environment after resolving `*_FILE` secret variants
    /// ([`secret_files::resolve_secret_files`]); a refused secret file refuses the configuration.
    pub fn from_env(env: &EnvSnapshot) -> Result<Self, ConfigError> {
        let resolved = resolve_secret_files(env)?;
        Self::from_resolved_env(&resolved)
    }

    fn from_resolved_env(env: &EnvSnapshot) -> Result<Self, ConfigError> {
        let mut c = Collector(Vec::new());

        let profile = match env.get("AXIOM_PROFILE").map(str::parse::<Profile>) {
            None => {
                c.push("missing_required", "AXIOM_PROFILE", "a deployment profile is required");
                return Err(ConfigError(c.0));
            }
            Some(Err(e)) => {
                c.push("invalid_value", "AXIOM_PROFILE", e);
                return Err(ConfigError(c.0));
            }
            Some(Ok(p)) => p,
        };
        if let Some(v) = test_impls_violation(profile, TEST_IMPLS_COMPILED_IN) {
            c.0.push(v);
        }

        let bind_addr = env.get("AXIOM_BIND_ADDR").unwrap_or("127.0.0.1:8080").to_string();
        let database_url = required(env, &mut c, "AXIOM_DATABASE_URL").map(Redacted::new);
        let issuer = required_url(env, &mut c, "AXIOM_OIDC_ISSUER");
        let audience = required(env, &mut c, "AXIOM_OIDC_AUDIENCE");
        let jwks_url = match env.get("AXIOM_OIDC_JWKS_URL") {
            Some(_) => required_url(env, &mut c, "AXIOM_OIDC_JWKS_URL"),
            None => issuer
                .as_ref()
                .and_then(|i| Url::parse(&format!("{}/protocol/openid-connect/certs", i.as_str().trim_end_matches('/'))).ok()),
        };
        let allowed_algorithms: Vec<String> = env
            .get("AXIOM_OIDC_ALLOWED_ALGS")
            .unwrap_or("RS256,PS256,ES256")
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        for alg in &allowed_algorithms {
            if !matches!(alg.as_str(), "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" | "ES256" | "ES384" | "EdDSA") {
                c.push(
                    "insecure_setting",
                    "AXIOM_OIDC_ALLOWED_ALGS",
                    format!("algorithm '{alg}' is not permitted (asymmetric only; never HS*/none)"),
                );
            }
        }
        let tenant_claim = env.get("AXIOM_OIDC_TENANT_CLAIM").unwrap_or("axiom_tenant").to_string();
        let leeway_secs = match env.get("AXIOM_OIDC_LEEWAY_SECS").map(str::parse::<u64>) {
            None => 30,
            Some(Ok(v)) if v <= 120 => v,
            Some(_) => {
                c.push("insecure_setting", "AXIOM_OIDC_LEEWAY_SECS", "must be an integer between 0 and 120");
                30
            }
        };

        let endpoint = env.get("AXIOM_CLOUD_ENDPOINT").and_then(|_| required_url(env, &mut c, "AXIOM_CLOUD_ENDPOINT"));
        let telemetry = match env.get("AXIOM_TELEMETRY_MODE").map(str::parse::<TelemetryMode>) {
            None if profile.is_byoc() => TelemetryMode::Restricted,
            None => TelemetryMode::Full,
            Some(Ok(m)) => m,
            Some(Err(e)) => {
                c.push("invalid_value", "AXIOM_TELEMETRY_MODE", e);
                TelemetryMode::Off
            }
        };
        let control_plane_url = env.get("AXIOM_CONTROL_PLANE_URL").and_then(|_| required_url(env, &mut c, "AXIOM_CONTROL_PLANE_URL"));
        let control_plane_data_export = parse_bool(env, &mut c, "AXIOM_CONTROL_PLANE_DATA_EXPORT");
        let allow_insecure = parse_bool(env, &mut c, "AXIOM_ALLOW_INSECURE");
        let forwarded_header = match env.get("AXIOM_FORWARDED_HEADER").map(str::parse::<ForwardedHeader>) {
            None => ForwardedHeader::default(),
            Some(Ok(h)) => h,
            Some(Err(e)) => {
                c.push("invalid_value", "AXIOM_FORWARDED_HEADER", e);
                ForwardedHeader::default()
            }
        };
        let trusted_proxies = match TrustedProxies::parse(env.get("AXIOM_TRUSTED_PROXY_CIDRS").unwrap_or(""), forwarded_header) {
            Ok(t) if t.trusts_everything() => {
                c.push(
                    "insecure_setting",
                    "AXIOM_TRUSTED_PROXY_CIDRS",
                    "a /0 network trusts every peer, so any client could choose its own address; list only the proxy networks",
                );
                TrustedProxies::default()
            }
            Ok(t) => t,
            Err(e) => {
                c.push("invalid_value", "AXIOM_TRUSTED_PROXY_CIDRS", e);
                TrustedProxies::default()
            }
        };
        let rate_limit = RateLimitSettings {
            burst: bounded_u32(env, &mut c, "AXIOM_RATE_LIMIT_BURST", 120, 1, 100_000),
            per_sec: bounded_u32(env, &mut c, "AXIOM_RATE_LIMIT_PER_SEC", 20, 1, 10_000),
        };
        let cloud =
            CloudSettings { provider: profile.cloud_provider(), endpoint, region: env.get("AXIOM_CLOUD_REGION").map(str::to_string) };

        if let (Some(db), Some(iss), Some(jwks)) = (&database_url, &issuer, &jwks_url) {
            let ctx = RuleInput {
                profile,
                env,
                db,
                issuer: iss,
                jwks,
                cloud: &cloud,
                telemetry,
                control_plane: control_plane_url.as_ref(),
                data_export: control_plane_data_export,
                allow_insecure,
            };
            check_profile_rules(&ctx, &mut c);
        }

        if !c.0.is_empty() {
            return Err(ConfigError(c.0));
        }
        let (Some(database_url), Some(issuer), Some(audience), Some(jwks_url)) = (database_url, issuer, audience, jwks_url) else {
            return Err(ConfigError(vec![Violation {
                code: "missing_required",
                key: "*".into(),
                message: "required value missing".into(),
            }]));
        };
        Ok(AppConfig {
            profile,
            bind_addr,
            database_url,
            oidc: OidcSettings { issuer, audience, jwks_url, allowed_algorithms, tenant_claim, leeway_secs },
            cloud,
            telemetry,
            control_plane_url,
            control_plane_data_export,
            allow_insecure,
            trusted_proxies,
            rate_limit,
        })
    }
}

fn bounded_u32(env: &EnvSnapshot, c: &mut Collector, key: &str, default: u32, min: u32, max: u32) -> u32 {
    match env.get(key).map(str::parse::<u32>) {
        None => default,
        Some(Ok(v)) if (min..=max).contains(&v) => v,
        Some(_) => {
            c.push("invalid_value", key, format!("must be an integer between {min} and {max}"));
            default
        }
    }
}

fn required(env: &EnvSnapshot, c: &mut Collector, key: &str) -> Option<String> {
    match env.get(key) {
        Some(v) => Some(v.to_string()),
        None => {
            c.push("missing_required", key, "required");
            None
        }
    }
}

fn required_url(env: &EnvSnapshot, c: &mut Collector, key: &str) -> Option<Url> {
    let raw = required(env, c, key)?;
    match Url::parse(&raw) {
        Ok(u) if u.host_str().is_some() => Some(u),
        _ => {
            c.push("invalid_value", key, "must be an absolute URL with a host");
            None
        }
    }
}

fn parse_bool(env: &EnvSnapshot, c: &mut Collector, key: &str) -> bool {
    match env.get(key) {
        None => false,
        Some("true" | "1" | "yes") => true,
        Some("false" | "0" | "no") => false,
        Some(_) => {
            c.push("invalid_value", key, "must be true/false");
            false
        }
    }
}

struct RuleInput<'a> {
    profile: Profile,
    env: &'a EnvSnapshot,
    db: &'a Redacted,
    issuer: &'a Url,
    jwks: &'a Url,
    cloud: &'a CloudSettings,
    telemetry: TelemetryMode,
    control_plane: Option<&'a Url>,
    data_export: bool,
    allow_insecure: bool,
}

/// True when an Azure Storage connection string embeds a shared account key (`AccountKey=`)
/// or a SAS token (`SharedAccessSignature=`). Keys inside connection strings are long-lived
/// static credentials (<https://learn.microsoft.com/azure/storage/common/storage-configure-connection-string>).
pub fn azure_connection_string_has_static_key(v: &str) -> bool {
    v.split(';').filter_map(|part| part.split_once('=')).any(|(k, val)| {
        let k = k.trim();
        (k.eq_ignore_ascii_case("AccountKey") || k.eq_ignore_ascii_case("SharedAccessSignature")) && !val.trim().is_empty()
    })
}

/// True when an Azure Storage connection string targets the local development emulator.
pub fn azure_connection_string_is_emulator(v: &str) -> bool {
    v.split(';').filter_map(|part| part.split_once('=')).any(|(k, val)| {
        let k = k.trim();
        let val = val.trim();
        (k.eq_ignore_ascii_case("UseDevelopmentStorage") && val.eq_ignore_ascii_case("true"))
            || (k.eq_ignore_ascii_case("AccountName") && is_dummy_credential(val))
            || (k.to_ascii_lowercase().ends_with("endpoint") && Url::parse(val).is_ok_and(|u| u.host_str().is_some_and(is_emulator_host)))
    })
}

/// Static, long-lived cloud credentials (staging, production and BYOC).
fn static_credential_violations(env: &EnvSnapshot, c: &mut Collector) {
    if env.get("AWS_ACCESS_KEY_ID").is_some_and(|k| k.starts_with("AKIA")) {
        c.push("static_credential", "AWS_ACCESS_KEY_ID", "long-lived IAM user keys are refused; use workload identity / STS");
    }
    for key in ["AZURE_STORAGE_KEY", "AZURE_CLIENT_SECRET", "AZURE_CLIENT_CERTIFICATE_PATH", "GOOGLE_APPLICATION_CREDENTIALS"] {
        if env.get(key).is_some() {
            c.push("static_credential", key, "static keys/key files are refused outside local profiles; use managed/workload identity");
        }
    }
    if let Some(cs) = env.get("AZURE_STORAGE_CONNECTION_STRING") {
        if azure_connection_string_has_static_key(cs) {
            c.push(
                "static_credential",
                "AZURE_STORAGE_CONNECTION_STRING",
                "connection string embeds an account key or SAS token; use managed identity",
            );
        }
        if azure_connection_string_is_emulator(cs) {
            c.push("emulator_endpoint", "AZURE_STORAGE_CONNECTION_STRING", "connection string targets the storage emulator");
        }
    }
}

fn check_profile_rules(r: &RuleInput<'_>, c: &mut Collector) {
    let env = r.env;
    let profile = r.profile;
    let db_url = Url::parse(r.db.expose()).ok();
    if db_url.is_none() {
        c.push("invalid_value", "AXIOM_DATABASE_URL", "must be a postgres:// URL");
    }

    if profile.requires_real_cloud() {
        // 1. No emulator endpoints and https only.
        let endpoints = [
            ("AXIOM_OIDC_ISSUER", Some(r.issuer)),
            ("AXIOM_OIDC_JWKS_URL", Some(r.jwks)),
            ("AXIOM_CLOUD_ENDPOINT", r.cloud.endpoint.as_ref()),
            ("AXIOM_CONTROL_PLANE_URL", r.control_plane),
        ];
        for (key, url) in endpoints {
            let Some(u) = url else { continue };
            let host = u.host_str().unwrap_or_default();
            if is_emulator_host(host) {
                c.push("emulator_endpoint", key, format!("host '{host}' is an emulator/loopback host; refused in profile {profile}"));
            }
            if u.scheme() != "https" {
                c.push("insecure_transport", key, "https is required outside local profiles");
            }
        }
        for key in
            ["AWS_ENDPOINT_URL", "AWS_ENDPOINT_URL_S3", "AWS_ENDPOINT_URL_SQS", "AWS_ENDPOINT_URL_KMS", "AWS_ENDPOINT_URL_SECRETS_MANAGER"]
        {
            if let Some(v) = env.get(key) {
                let host = Url::parse(v).ok().and_then(|u| u.host_str().map(str::to_string)).unwrap_or_else(|| v.to_string());
                if is_emulator_host(&host) {
                    c.push("emulator_endpoint", key, format!("'{host}' is an emulator endpoint"));
                }
            }
        }
        for key in EMULATOR_ENV_VARS {
            if env.get(key).is_some() {
                c.push("emulator_endpoint", key, "emulator environment variable present");
            }
        }
        for key in env.keys() {
            if key.starts_with("FLOCI_") || key.starts_with("LOCALSTACK_") {
                c.push("emulator_endpoint", key, "emulator environment variable present");
            }
            if key.starts_with("AXIOM_TEST_") {
                c.push("test_environment", key, "test-harness environment variable present; refused outside local profiles");
            }
        }
        // 2. Database: no emulator host; TLS unless the hop is loopback (e.g. a Cloud SQL Auth Proxy sidecar).
        if let Some(u) = &db_url {
            let host = u.host_str().unwrap_or_default();
            if EMULATOR_HOST_MARKERS.iter().any(|m| host.contains(m)) {
                c.push("emulator_endpoint", "AXIOM_DATABASE_URL", "database host is an emulator");
            }
            let sslmode = u.query_pairs().find(|(k, _)| k == "sslmode").map(|(_, v)| v.to_string());
            let tls_ok = matches!(sslmode.as_deref(), Some("require" | "verify-ca" | "verify-full"));
            if !tls_ok && !is_loopback_host(host) {
                c.push(
                    "insecure_transport",
                    "AXIOM_DATABASE_URL",
                    "sslmode=require|verify-ca|verify-full is required for non-loopback database hosts",
                );
            }
            if u.password().is_some_and(is_dummy_credential) {
                c.push("dummy_credential", "AXIOM_DATABASE_URL", "database password is a well-known dummy value");
            }
            if matches!(u.username(), "postgres" | "axiom_migrator" | "rdsadmin" | "cloudsqlsuperuser" | "azure_pg_admin") {
                c.push(
                    "privileged_role",
                    "AXIOM_DATABASE_URL",
                    "the API must connect as the restricted application role, not a superuser/migration role",
                );
            }
        }
        // 3. Dummy and static long-lived cloud credentials.
        for key in [
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
            "AWS_SESSION_TOKEN",
            "AZURE_STORAGE_ACCOUNT",
            "AZURE_STORAGE_KEY",
            "AZURE_CLIENT_SECRET",
            "GOOGLE_API_KEY",
        ] {
            if env.get(key).is_some_and(is_dummy_credential) {
                c.push("dummy_credential", key, "well-known dummy/emulator credential");
            }
        }
        // Static long-lived credentials are refused in staging as well as production/BYOC: staging
        // must exercise the same workload-identity path production uses.
        static_credential_violations(env, c);
        // 4. Insecure switches.
        if r.allow_insecure {
            c.push("insecure_setting", "AXIOM_ALLOW_INSECURE", "insecure mode is refused outside local profiles");
        }
        if profile.cloud_provider() == CloudProvider::Aws && env.get("AWS_EC2_METADATA_DISABLED") == Some("true") {
            c.push(
                "insecure_setting",
                "AWS_EC2_METADATA_DISABLED",
                "an emulator-only setting is present; real AWS workloads need instance/pod identity",
            );
        }
    } else if profile.cloud_provider() != CloudProvider::Local {
        // Local cloud profiles: no accidental real-cloud egress, no credential discovery.
        match &r.cloud.endpoint {
            None => c.push("real_cloud_from_local", "AXIOM_CLOUD_ENDPOINT", "local cloud profiles must point at an emulator endpoint"),
            Some(u) => {
                let host = u.host_str().unwrap_or_default();
                if !is_emulator_host(host) {
                    c.push("real_cloud_from_local", "AXIOM_CLOUD_ENDPOINT", format!("'{host}' is not an emulator/loopback host"));
                }
            }
        }
        if profile.cloud_provider() == CloudProvider::Aws && env.get("AWS_EC2_METADATA_DISABLED") != Some("true") {
            c.push(
                "credential_discovery",
                "AWS_EC2_METADATA_DISABLED",
                "must be 'true' in local profiles so the SDK never probes instance metadata",
            );
        }
    }

    // BYOC: customer data stays inside the customer boundary.
    if profile.is_byoc() {
        if r.telemetry == TelemetryMode::Full {
            c.push("byoc_telemetry", "AXIOM_TELEMETRY_MODE", "BYOC deployments allow only restricted or off telemetry");
        }
        if r.data_export {
            c.push(
                "byoc_data_export",
                "AXIOM_CONTROL_PLANE_DATA_EXPORT",
                "customer data must not be exported to the provider's control plane",
            );
        }
    }
}

#[cfg(test)]
mod tests;
