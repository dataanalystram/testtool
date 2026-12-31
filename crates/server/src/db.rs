//! Database pools and the tenant-bound data handle.

use std::collections::HashMap;
use std::str::FromStr;
use std::time::Duration;

use axiom_config::{Profile, Redacted, is_dummy_credential, is_loopback_host};
use axiom_tenancy::{BindingScope, Isolation, SiloTarget, TenantBinder, TenantDb};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};

use crate::settings::Runtime;

/// Database name and login role of a `postgres://` URL (both go into the binding scope).
pub fn database_and_role(url: &Redacted) -> Result<(String, String), String> {
    let u = url::Url::parse(url.expose()).map_err(|_| "database URL is not a URL".to_string())?;
    let db = u.path().trim_start_matches('/').to_string();
    let role = u.username().to_string();
    if db.is_empty() || role.is_empty() {
        return Err("database URL must name a database and a role".into());
    }
    Ok((db, role))
}

/// Rules for database URLs that `axiom_config` does not see (the migration and relay roles):
/// outside local profiles TLS is required for non-loopback hosts and dummy passwords are refused.
pub fn check_extra_db_url(profile: Profile, key: &str, url: &Redacted) -> Result<(), String> {
    let u = url::Url::parse(url.expose()).map_err(|_| format!("{key}: must be a postgres:// URL"))?;
    if !matches!(u.scheme(), "postgres" | "postgresql") {
        return Err(format!("{key}: must be a postgres:// URL"));
    }
    if profile.requires_real_cloud() {
        let host = u.host_str().unwrap_or_default();
        let tls_ok = u.query_pairs().any(|(k, v)| k == "sslmode" && matches!(v.as_ref(), "require" | "verify-ca" | "verify-full"));
        if !tls_ok && !is_loopback_host(host) {
            return Err(format!("{key}: sslmode=require|verify-ca|verify-full is required for non-loopback hosts in profile {profile}"));
        }
        if u.password().is_some_and(is_dummy_credential) {
            return Err(format!("{key}: password is a well-known dummy value"));
        }
        if axiom_config::is_emulator_host(host) && !is_loopback_host(host) {
            return Err(format!("{key}: emulator host refused in profile {profile}"));
        }
    }
    Ok(())
}

/// A lazily connecting pool: the process starts (and reports not-ready) while the database is
/// unreachable instead of crash-looping.
pub fn lazy_pool(url: &Redacted, max: u32, search_path: Option<&str>) -> Result<PgPool, String> {
    let mut opts = PgConnectOptions::from_str(url.expose()).map_err(|_| "database URL could not be parsed".to_string())?;
    if let Some(sp) = search_path {
        opts = opts.options([("search_path", sp)]);
    }
    Ok(PgPoolOptions::new()
        .max_connections(max)
        .acquire_timeout(Duration::from_secs(10))
        .idle_timeout(Some(Duration::from_secs(300)))
        .connect_lazy_with(opts))
}

/// The application's tenant data handle for this deployment's isolation mode.
pub fn tenant_db(rt: &Runtime, url: &Redacted, pool: PgPool) -> Result<TenantDb, String> {
    let (database, role) = database_and_role(url)?;
    let scope = BindingScope::new(&rt.deployment_id, rt.isolation, &database, &role).map_err(|e| e.to_string())?;
    let binder = TenantBinder::new(&rt.binding_key_id, rt.binding_key().to_vec(), scope).map_err(|e| e.to_string())?;
    Ok(match (rt.isolation, rt.silo_tenant) {
        (Isolation::Silo, Some(t)) => TenantDb::silo(HashMap::from([(t, SiloTarget { pool, binder })])),
        (Isolation::Silo, None) => return Err("silo isolation needs AXIOM_SILO_TENANT".into()),
        _ => TenantDb::pooled(pool, binder),
    })
}

/// `SELECT 1` within `timeout`.
pub async fn ping(pool: &PgPool, timeout: Duration) -> bool {
    matches!(tokio::time::timeout(timeout, sqlx::query_scalar::<_, i32>("SELECT 1").fetch_one(pool)).await, Ok(Ok(1)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn database_and_role_from_url() {
        let (db, role) = database_and_role(&Redacted::new("postgres://axiom_app:pw@db:5432/axiom?sslmode=require")).unwrap();
        assert_eq!((db.as_str(), role.as_str()), ("axiom", "axiom_app"));
        assert!(database_and_role(&Redacted::new("postgres://db:5432/")).is_err());
    }

    #[test]
    fn extra_urls_follow_the_profile_rules() {
        let plain = Redacted::new("postgres://axiom_migrator:Zq8-rnd-9x@db.internal.example.com:5432/axiom");
        let tls = Redacted::new("postgres://axiom_migrator:Zq8-rnd-9x@db.example.com:5432/axiom?sslmode=verify-full");
        let dummy = Redacted::new("postgres://axiom_migrator:postgres@db.example.com:5432/axiom?sslmode=require");
        let local = Redacted::new("postgres://axiom_migrator:postgres@postgres:5432/axiom");
        assert!(check_extra_db_url(Profile::ProductionGcp, "AXIOM_MIGRATOR_DATABASE_URL", &plain).is_err());
        assert!(check_extra_db_url(Profile::ProductionGcp, "AXIOM_MIGRATOR_DATABASE_URL", &tls).is_ok());
        assert!(check_extra_db_url(Profile::StagingAws, "AXIOM_MIGRATOR_DATABASE_URL", &dummy).is_err());
        assert!(check_extra_db_url(Profile::LocalCore, "AXIOM_MIGRATOR_DATABASE_URL", &local).is_ok());
        assert!(check_extra_db_url(Profile::LocalCore, "K", &Redacted::new("mysql://x@y/z")).is_err());
    }
}
