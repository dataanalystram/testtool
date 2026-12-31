//! Deployable Axiom process entrypoints (M8).
//!
//! * `axiom-server` (src/main.rs): `serve` runs the API router from `axiom-api` with the declared
//!   deployment profile, the back-channel logout revocation hub, an admin listener (liveness,
//!   readiness, metrics; never secrets) and graceful shutdown. `migrate` applies the embedded
//!   migrations as the migration role under an advisory lock and refuses a dirty or newer schema.
//!   `check-config` validates the environment and exits (used by CI to prove the refusals).
//! * `axiom-worker` (src/bin/axiom-worker.rs): the outbox relay (lease-based claim) and the daily
//!   permit-ledger purge, with the same configuration guard and admin listener.
//!
//! Configuration is read only from environment variables through `axiom_config::AppConfig`, so
//! staging, production and BYOC profiles refuse emulator endpoints, dummy and static cloud
//! credentials and binaries with `test-impls` compiled in before any connection is opened.

pub mod admin;
pub mod db;
pub mod headers;
pub mod migrate;
pub mod settings;
pub mod shutdown;

/// Exit code for a refused configuration (distinct from a runtime failure).
pub const EXIT_CONFIG: u8 = 2;
/// Exit code for a runtime failure (database, bind, migration).
pub const EXIT_RUNTIME: u8 = 1;

/// JSON logs to stdout, filter from `RUST_LOG` (default `info`). Never logs configuration values.
pub fn init_tracing() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt().json().with_env_filter(filter).with_current_span(false).try_init();
}

/// Log every violation (stable code + key; messages never contain configuration values).
pub fn report_config_error(e: &axiom_config::ConfigError) {
    for v in &e.0 {
        tracing::error!(code = v.code, key = %v.key, message = %v.message, "configuration refused");
    }
}
