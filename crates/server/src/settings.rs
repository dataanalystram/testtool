//! Process settings that are not part of `axiom_config::AppConfig`: the tenant-binding key, the
//! deployment identity, the admin listener and pool sizes. Same rules as the config crate: read
//! once, validated before anything connects, secrets never printed.

use std::fmt;

use axiom_config::{EnvSnapshot, Profile};
use axiom_tenancy::{Isolation, TenantId};

/// Smallest accepted binding key (the tenancy crate refuses shorter keys too).
pub const MIN_BINDING_KEY_BYTES: usize = 32;

#[derive(Clone)]
pub struct Runtime {
    pub admin_addr: String,
    pub binding_key_id: String,
    binding_key: Vec<u8>,
    pub deployment_id: String,
    pub isolation: Isolation,
    /// Silo deployments serve exactly one tenant (one database, one login, one key).
    pub silo_tenant: Option<TenantId>,
    pub db_max_connections: u32,
    pub logout_audiences: Vec<String>,
    pub max_token_lifetime_secs: i64,
    pub revocation_poll_secs: u64,
    pub drain_secs: u64,
}

impl fmt::Debug for Runtime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Runtime")
            .field("admin_addr", &self.admin_addr)
            .field("binding_key_id", &self.binding_key_id)
            .field("binding_key", &"***")
            .field("deployment_id", &self.deployment_id)
            .field("isolation", &self.isolation)
            .field("silo_tenant", &self.silo_tenant)
            .finish_non_exhaustive()
    }
}

impl Runtime {
    pub fn binding_key(&self) -> &[u8] {
        &self.binding_key
    }

    /// Reads `AXIOM_BINDING_KEY_FILE` from disk (a mounted secret; never an inline value).
    pub fn from_env(env: &EnvSnapshot, profile: Profile) -> Result<Self, Vec<String>> {
        Self::from_env_with(env, profile, |p| std::fs::read_to_string(p).map_err(|e| e.kind().to_string()))
    }

    /// As [`Runtime::from_env`] with an injectable file reader (tests).
    pub fn from_env_with(env: &EnvSnapshot, profile: Profile, read: impl Fn(&str) -> Result<String, String>) -> Result<Self, Vec<String>> {
        let mut errors = Vec::new();
        if env.get("AXIOM_BINDING_KEY").is_some() {
            errors.push("AXIOM_BINDING_KEY: inline key material is refused; mount it as a file and set AXIOM_BINDING_KEY_FILE".to_string());
        }
        let binding_key = match env.get("AXIOM_BINDING_KEY_FILE") {
            None => {
                errors.push("AXIOM_BINDING_KEY_FILE: required (file holding the hex-encoded tenant-binding key)".to_string());
                Vec::new()
            }
            Some(path) => match read(path) {
                Err(kind) => {
                    errors.push(format!("AXIOM_BINDING_KEY_FILE: cannot read the key file ({kind})"));
                    Vec::new()
                }
                Ok(text) => match parse_key(&text) {
                    Ok(k) => k,
                    Err(e) => {
                        errors.push(format!("AXIOM_BINDING_KEY_FILE: {e}"));
                        Vec::new()
                    }
                },
            },
        };
        let binding_key_id = env.get("AXIOM_BINDING_KEY_ID").unwrap_or("k1").to_string();
        if !scope_ok(&binding_key_id) {
            errors.push("AXIOM_BINDING_KEY_ID: lowercase [a-z0-9_-]{1,63}".to_string());
        }
        let deployment_id = match env.get("AXIOM_DEPLOYMENT_ID") {
            Some(d) if scope_ok(d) => d.to_string(),
            Some(_) => {
                errors.push("AXIOM_DEPLOYMENT_ID: lowercase [a-z0-9_-]{1,63}".to_string());
                String::new()
            }
            None => {
                errors.push("AXIOM_DEPLOYMENT_ID: required".to_string());
                String::new()
            }
        };
        let isolation = match env.get("AXIOM_ISOLATION").unwrap_or(if profile.is_byoc() { "byoc" } else { "pooled" }) {
            "pooled" => Isolation::Pooled,
            "silo" => Isolation::Silo,
            "byoc" => Isolation::Byoc,
            _ => {
                errors.push("AXIOM_ISOLATION: one of pooled|silo|byoc".to_string());
                Isolation::Pooled
            }
        };
        if profile.is_byoc() != (isolation == Isolation::Byoc) {
            errors.push(format!("AXIOM_ISOLATION: byoc isolation is required for, and only for, BYOC profiles (profile {profile})"));
        }
        let silo_tenant = match (isolation, env.get("AXIOM_SILO_TENANT")) {
            (Isolation::Silo, Some(t)) => match t.parse::<uuid::Uuid>() {
                Ok(u) => Some(TenantId::from_uuid(u)),
                Err(_) => {
                    errors.push("AXIOM_SILO_TENANT: must be a UUID".to_string());
                    None
                }
            },
            (Isolation::Silo, None) => {
                errors.push("AXIOM_SILO_TENANT: required for silo isolation".to_string());
                None
            }
            (_, Some(_)) => {
                errors.push("AXIOM_SILO_TENANT: only valid with AXIOM_ISOLATION=silo".to_string());
                None
            }
            (_, None) => None,
        };
        let db_max_connections = bounded(env, &mut errors, "AXIOM_DB_MAX_CONNECTIONS", 10, 1, 200);
        let max_token_lifetime_secs = i64::from(bounded(env, &mut errors, "AXIOM_MAX_TOKEN_LIFETIME_SECS", 900, 60, 172_800));
        let revocation_poll_secs = u64::from(bounded(env, &mut errors, "AXIOM_REVOCATION_POLL_SECS", 5, 1, 300));
        let drain_secs = u64::from(bounded(env, &mut errors, "AXIOM_SHUTDOWN_DRAIN_SECS", 5, 0, 120));
        let logout_audiences: Vec<String> = env
            .get("AXIOM_LOGOUT_AUDIENCES")
            .unwrap_or("axiom-web")
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let admin_addr = env.get("AXIOM_ADMIN_ADDR").unwrap_or("127.0.0.1:9090").to_string();
        if !errors.is_empty() {
            return Err(errors);
        }
        Ok(Self {
            admin_addr,
            binding_key_id,
            binding_key,
            deployment_id,
            isolation,
            silo_tenant,
            db_max_connections,
            logout_audiences,
            max_token_lifetime_secs,
            revocation_poll_secs,
            drain_secs,
        })
    }
}

fn bounded(env: &EnvSnapshot, errors: &mut Vec<String>, key: &str, default: u32, min: u32, max: u32) -> u32 {
    match env.get(key).map(str::parse::<u32>) {
        None => default,
        Some(Ok(v)) if (min..=max).contains(&v) => v,
        Some(_) => {
            errors.push(format!("{key}: integer between {min} and {max}"));
            default
        }
    }
}

fn scope_ok(v: &str) -> bool {
    axiom_tenancy::scope_value_ok(v)
}

/// The key file holds hex (e.g. `openssl rand -hex 32`); surrounding whitespace is ignored.
pub fn parse_key(text: &str) -> Result<Vec<u8>, String> {
    let t = text.trim();
    let key = hex::decode(t).map_err(|_| "key file must contain only hex characters".to_string())?;
    if key.len() < MIN_BINDING_KEY_BYTES {
        return Err(format!("key must be at least {MIN_BINDING_KEY_BYTES} bytes ({} hex characters)", MIN_BINDING_KEY_BYTES * 2));
    }
    if key.iter().all(|b| *b == key[0]) {
        return Err("key is a repeated single byte; generate it from a CSPRNG".to_string());
    }
    Ok(key)
}

/// Comma-separated tenant UUIDs served by a worker (`AXIOM_WORKER_TENANTS`). The runtime role
/// cannot list tenants, so the operator's tenant registry supplies them.
pub fn parse_tenants(raw: Option<&str>) -> Result<Vec<TenantId>, String> {
    let Some(raw) = raw else { return Ok(Vec::new()) };
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.parse::<uuid::Uuid>().map(TenantId::from_uuid).map_err(|_| "AXIOM_WORKER_TENANTS: comma-separated UUIDs".to_string()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    fn env(extra: &[(&str, &str)]) -> EnvSnapshot {
        let mut v = vec![("AXIOM_BINDING_KEY_FILE", "/run/secrets/binding-key"), ("AXIOM_DEPLOYMENT_ID", "dep-1")];
        v.extend_from_slice(extra);
        EnvSnapshot::from_pairs(v)
    }

    fn read_ok(_: &str) -> Result<String, String> {
        Ok(format!("{KEY}\n"))
    }

    #[test]
    fn valid_pooled_settings() {
        let r = Runtime::from_env_with(&env(&[]), Profile::LocalCore, read_ok).unwrap();
        assert_eq!(r.isolation, Isolation::Pooled);
        assert_eq!(r.binding_key().len(), 32);
        assert!(!format!("{r:?}").contains("0011"), "key never printed");
        assert_eq!(r.admin_addr, "127.0.0.1:9090");
    }

    #[test]
    fn inline_key_and_weak_keys_refused() {
        let e = Runtime::from_env_with(&env(&[("AXIOM_BINDING_KEY", KEY)]), Profile::LocalCore, read_ok).unwrap_err();
        assert!(e.iter().any(|m| m.starts_with("AXIOM_BINDING_KEY:")));
        assert!(parse_key("abcd").is_err());
        assert!(parse_key(&"aa".repeat(32)).is_err());
        assert!(parse_key("zz").is_err());
        let missing = Runtime::from_env_with(&env(&[]), Profile::LocalCore, |_| Err("not found".into())).unwrap_err();
        assert!(missing.iter().any(|m| m.contains("cannot read")));
        assert!(!missing.iter().any(|m| m.contains(KEY)));
    }

    #[test]
    fn byoc_isolation_matches_profile() {
        let r = Runtime::from_env_with(&env(&[]), Profile::ByocGcp, read_ok).unwrap();
        assert_eq!(r.isolation, Isolation::Byoc);
        assert!(Runtime::from_env_with(&env(&[("AXIOM_ISOLATION", "pooled")]), Profile::ByocAws, read_ok).is_err());
        assert!(Runtime::from_env_with(&env(&[("AXIOM_ISOLATION", "byoc")]), Profile::ProductionGcp, read_ok).is_err());
    }

    #[test]
    fn silo_needs_exactly_one_tenant() {
        assert!(Runtime::from_env_with(&env(&[("AXIOM_ISOLATION", "silo")]), Profile::StagingGcp, read_ok).is_err());
        let t = "0190a1b2-0000-7000-8000-000000000001";
        let r =
            Runtime::from_env_with(&env(&[("AXIOM_ISOLATION", "silo"), ("AXIOM_SILO_TENANT", t)]), Profile::StagingGcp, read_ok).unwrap();
        assert!(r.silo_tenant.is_some());
        assert!(Runtime::from_env_with(&env(&[("AXIOM_SILO_TENANT", t)]), Profile::StagingGcp, read_ok).is_err());
    }

    #[test]
    fn bounds_and_scope_values() {
        assert!(Runtime::from_env_with(&env(&[("AXIOM_DB_MAX_CONNECTIONS", "0")]), Profile::LocalCore, read_ok).is_err());
        assert!(Runtime::from_env_with(&env(&[("AXIOM_DEPLOYMENT_ID", "Bad.Id")]), Profile::LocalCore, read_ok).is_err());
        assert!(parse_tenants(Some("not-a-uuid")).is_err());
        assert_eq!(parse_tenants(Some("0190a1b2-0000-7000-8000-000000000001, ")).unwrap().len(), 1);
        assert!(parse_tenants(None).unwrap().is_empty());
    }
}
