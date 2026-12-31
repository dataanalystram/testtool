//! `axiom-server`: the Axiom API process.
//!
//! ```text
//! axiom-server [serve]      run the API (default)
//! axiom-server migrate      apply migrations as the migration role, then install the binding key
//!                           and deployment identity (Helm pre-install/pre-upgrade Job)
//! axiom-server check-config validate the environment and exit 0, or exit 2 listing violations
//! ```
//! Exit codes: 0 ok, 1 runtime failure, 2 configuration refused.

use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use axiom_api::{AppState, RateLimits, RevocationHub};
use axiom_authorization::Enforcer;
use axiom_config::{AppConfig, EnvSnapshot, Redacted};
use axiom_identity::{RemoteJwks, RevocationList, RevocationSet, TokenValidator, ValidatorConfig};
use axiom_server::admin::{self, Metrics};
use axiom_server::settings::Runtime;
use axiom_server::{EXIT_CONFIG, EXIT_RUNTIME, db, headers, init_tracing, migrate, report_config_error, shutdown};
use axum::middleware;

#[tokio::main]
async fn main() -> ExitCode {
    init_tracing();
    let cmd = std::env::args().nth(1).unwrap_or_else(|| "serve".to_string());
    // `*_FILE` secret variants (database URLs) are resolved once; every later read sees the value.
    let env = match axiom_config::resolve_secret_files(&EnvSnapshot::from_process_env()) {
        Ok(e) => e,
        Err(e) => {
            report_config_error(&e);
            return ExitCode::from(EXIT_CONFIG);
        }
    };
    let cfg = match AppConfig::from_env(&env) {
        Ok(c) => c,
        Err(e) => {
            report_config_error(&e);
            return ExitCode::from(EXIT_CONFIG);
        }
    };
    let rt = match Runtime::from_env(&env, cfg.profile) {
        Ok(r) => r,
        Err(errors) => {
            for e in errors {
                tracing::error!(message = %e, "configuration refused");
            }
            return ExitCode::from(EXIT_CONFIG);
        }
    };
    match cmd.as_str() {
        "serve" => serve(cfg, rt).await,
        "migrate" => run_migrations(&env, &cfg, &rt).await,
        "check-config" => {
            tracing::info!(profile = %cfg.profile, isolation = rt.isolation.as_str(), telemetry = ?cfg.telemetry, "configuration accepted");
            ExitCode::SUCCESS
        }
        other => {
            tracing::error!(command = %other, "unknown command (serve | migrate | check-config)");
            ExitCode::from(EXIT_CONFIG)
        }
    }
}

async fn run_migrations(env: &EnvSnapshot, cfg: &AppConfig, rt: &Runtime) -> ExitCode {
    let Some(url) = env.get("AXIOM_MIGRATOR_DATABASE_URL").map(Redacted::new) else {
        tracing::error!(key = "AXIOM_MIGRATOR_DATABASE_URL", "required for migrate");
        return ExitCode::from(EXIT_CONFIG);
    };
    if let Err(e) = db::check_extra_db_url(cfg.profile, "AXIOM_MIGRATOR_DATABASE_URL", &url) {
        tracing::error!(message = %e, "configuration refused");
        return ExitCode::from(EXIT_CONFIG);
    }
    let lock_wait = env.get("AXIOM_MIGRATION_LOCK_WAIT_SECS").and_then(|v| v.parse::<u64>().ok()).unwrap_or(300).min(3600);
    let pool = match db::lazy_pool(&url, 3, Some("axiom")) {
        Ok(p) => p,
        Err(e) => {
            tracing::error!(message = %e, "configuration refused");
            return ExitCode::from(EXIT_CONFIG);
        }
    };
    // Schema changes and the binding-key / deployment-identity install happen under ONE advisory
    // lock (M0.5): a concurrent runner waits for both.
    match migrate::run_and_configure(&pool, Duration::from_secs(lock_wait), rt).await {
        Ok(r) => tracing::info!(applied_now = ?r.applied_now, total = r.total, "migrations complete"),
        Err(e) => {
            tracing::error!(error = %e, "migration or deployment configuration refused or failed");
            return ExitCode::from(EXIT_RUNTIME);
        }
    }
    tracing::info!(deployment = %rt.deployment_id, isolation = rt.isolation.as_str(), key_id = %rt.binding_key_id, "deployment identity configured");
    pool.close().await;
    ExitCode::SUCCESS
}

async fn serve(cfg: AppConfig, rt: Runtime) -> ExitCode {
    let metrics = Metrics::new();
    let pool = match db::lazy_pool(&cfg.database_url, rt.db_max_connections, None) {
        Ok(p) => p,
        Err(e) => {
            tracing::error!(message = %e, "configuration refused");
            return ExitCode::from(EXIT_CONFIG);
        }
    };
    let tdb = match db::tenant_db(&rt, &cfg.database_url, pool.clone()) {
        Ok(t) => t,
        Err(e) => {
            tracing::error!(message = %e, "configuration refused");
            return ExitCode::from(EXIT_CONFIG);
        }
    };
    let algorithms = match ValidatorConfig::parse_algorithms(&cfg.oidc.allowed_algorithms) {
        Ok(a) => a,
        Err(e) => {
            tracing::error!(error = %e, "configuration refused: OIDC algorithms");
            return ExitCode::from(EXIT_CONFIG);
        }
    };
    let issuer = cfg.oidc.issuer.as_str().trim_end_matches('/').to_string();
    let mut vcfg = ValidatorConfig::new(&issuer, &cfg.oidc.audience);
    vcfg.allowed_algorithms = algorithms;
    vcfg.tenant_claim = cfg.oidc.tenant_claim.clone();
    vcfg.leeway_secs = cfg.oidc.leeway_secs;
    let jwks = match RemoteJwks::new(cfg.oidc.jwks_url.as_str()) {
        Ok(j) => j,
        Err(e) => {
            tracing::error!(error = %e, "JWKS client could not be created");
            return ExitCode::from(EXIT_CONFIG);
        }
    };
    let revocations = Arc::new(RevocationSet::new());
    let as_list: Arc<dyn RevocationList> = revocations.clone();
    let validator = TokenValidator::new(vcfg, Arc::new(jwks), as_list);
    let hub = Arc::new(RevocationHub::new(revocations, rt.logout_audiences.clone(), rt.max_token_lifetime_secs).with_store(pool.clone()));
    let _poller = hub.clone().spawn_poller(Duration::from_secs(rt.revocation_poll_secs));

    let limits = RateLimits { capacity: f64::from(cfg.rate_limit.burst), refill_per_sec: f64::from(cfg.rate_limit.per_sec) };
    let state = AppState::new(validator, Enforcer::new(), tdb, limits)
        .with_revocation_hub(hub)
        .with_profile(cfg.profile)
        .with_trusted_proxies(cfg.trusted_proxies.clone());
    let policy = headers::HeaderPolicy { metrics: metrics.clone(), hsts: cfg.profile.requires_real_cloud() };
    let app = axiom_api::router(state).layer(middleware::from_fn_with_state(policy, headers::harden));

    // Readiness: the database answers as the runtime role.
    {
        let (m, p) = (metrics.clone(), pool.clone());
        tokio::spawn(async move {
            loop {
                let ok = db::ping(&p, Duration::from_secs(3)).await;
                if ok != m.is_ready() && !m.is_draining() {
                    tracing::info!(ready = ok, "readiness changed");
                }
                m.set_ready(ok);
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });
    }

    let stop = shutdown::install(metrics.clone(), Duration::from_secs(rt.drain_secs));
    let api_listener = match tokio::net::TcpListener::bind(&cfg.bind_addr).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!(addr = %cfg.bind_addr, error = %e, "cannot bind the API listener");
            return ExitCode::from(EXIT_RUNTIME);
        }
    };
    let admin_listener = match tokio::net::TcpListener::bind(&rt.admin_addr).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!(addr = %rt.admin_addr, error = %e, "cannot bind the admin listener");
            return ExitCode::from(EXIT_RUNTIME);
        }
    };
    let admin_app = admin::router(metrics.clone(), "server");
    let admin_stop = stop.clone();
    tokio::spawn(async move {
        let _ = axum::serve(admin_listener, admin_app).with_graceful_shutdown(shutdown::wait(admin_stop)).await;
    });
    tracing::info!(
        profile = %cfg.profile,
        addr = %cfg.bind_addr,
        admin = %rt.admin_addr,
        isolation = rt.isolation.as_str(),
        trusted_proxy_networks = cfg.trusted_proxies.networks().len(),
        "axiom-server listening"
    );
    let served = axum::serve(api_listener, app.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(shutdown::wait(stop))
        .await;
    pool.close().await;
    match served {
        Ok(()) => {
            tracing::info!("axiom-server stopped");
            ExitCode::SUCCESS
        }
        Err(e) => {
            tracing::error!(error = %e, "server error");
            ExitCode::from(EXIT_RUNTIME)
        }
    }
}
