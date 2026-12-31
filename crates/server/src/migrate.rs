//! Schema migrations for deployments.
//!
//! Run as the migration role (`axiom_migrator`), never by the API process: a Helm pre-install /
//! pre-upgrade Job (or `docker compose run migrate`) executes `axiom-server migrate` and the
//! rollout only proceeds when it succeeds. Safety rules:
//! * one runner at a time: a session advisory lock ([`MIGRATION_LOCK`]) taken with a bounded
//!   wait; sqlx's own migration lock is kept on as well. Connect DIRECTLY to PostgreSQL (not
//!   through PgBouncer in transaction mode, which cannot hold session locks);
//! * a dirty schema (a migration recorded as failed) is refused; an operator must repair it;
//! * a schema NEWER than this binary (applied versions the binary does not embed) is refused, so
//!   a rolled-back image never "migrates" a database forward or backward;
//! * checksum drift of an applied migration is refused (sqlx verifies checksums).
//!
//! Rollback of the application is image-only: migrations are expand/contract, so the previous
//! image runs against the newer schema (see docs/deploy/M8_DEPLOYMENT.md).

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use sqlx::migrate::Migrator;
use sqlx::{Connection, PgConnection, PgPool};

pub static MIGRATOR: Migrator = sqlx::migrate!("../../migrations");

/// Advisory-lock key serialising migration runners ("axiom_mi").
pub const MIGRATION_LOCK: i64 = 0x6178_696f_6d5f_6d69;

#[derive(Debug, thiserror::Error)]
pub enum MigrateError {
    #[error("another migration runner holds the lock (waited {0}s)")]
    LockTimeout(u64),
    #[error("schema is dirty: migration(s) {0:?} recorded as failed; repair before migrating")]
    Dirty(Vec<i64>),
    #[error("database has migration(s) {0:?} this binary does not know; refusing (newer schema)")]
    NewerSchema(Vec<i64>),
    #[error("database error: {0}")]
    Database(String),
}

fn db(e: impl std::fmt::Display) -> MigrateError {
    MigrateError::Database(e.to_string())
}

/// Versions embedded in this binary.
pub fn embedded_versions() -> BTreeSet<i64> {
    MIGRATOR.iter().map(|m| m.version).collect()
}

/// What the migration table says, read through `conn` (search_path `axiom`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SchemaState {
    pub applied: BTreeSet<i64>,
    pub failed: Vec<i64>,
}

impl SchemaState {
    pub fn pending(&self) -> Vec<i64> {
        embedded_versions().difference(&self.applied).copied().collect()
    }
    pub fn unknown(&self) -> Vec<i64> {
        self.applied.difference(&embedded_versions()).copied().collect()
    }
}

pub async fn schema_state(conn: &mut PgConnection) -> Result<SchemaState, MigrateError> {
    let exists: bool =
        sqlx::query_scalar("SELECT to_regclass('axiom._sqlx_migrations') IS NOT NULL").fetch_one(&mut *conn).await.map_err(db)?;
    if !exists {
        return Ok(SchemaState::default());
    }
    let rows: Vec<(i64, bool)> =
        sqlx::query_as("SELECT version, success FROM axiom._sqlx_migrations ORDER BY version").fetch_all(&mut *conn).await.map_err(db)?;
    Ok(SchemaState {
        applied: rows.iter().filter(|(_, ok)| *ok).map(|(v, _)| *v).collect(),
        failed: rows.iter().filter(|(_, ok)| !*ok).map(|(v, _)| *v).collect(),
    })
}

/// Pre-flight decision, separated for unit tests.
pub fn preflight(state: &SchemaState) -> Result<(), MigrateError> {
    if !state.failed.is_empty() {
        return Err(MigrateError::Dirty(state.failed.clone()));
    }
    let unknown = state.unknown();
    if !unknown.is_empty() {
        return Err(MigrateError::NewerSchema(unknown));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrateReport {
    pub applied_now: Vec<i64>,
    pub total: usize,
}

/// Apply pending migrations under the advisory lock. `pool` must connect as the migration role
/// with `search_path=axiom`.
pub async fn run(pool: &PgPool, lock_wait: Duration) -> Result<MigrateReport, MigrateError> {
    run_locked(pool, lock_wait, None).await
}

/// As [`run`], then install the tenant-binding key and the deployment identity
/// ([`configure_deployment`]) on the lock-holding session BEFORE the advisory lock is released, so
/// two concurrent runners (e.g. an overlapping upgrade) can never interleave a schema change with
/// a key or identity install (M0.5).
pub async fn run_and_configure(pool: &PgPool, lock_wait: Duration, rt: &crate::settings::Runtime) -> Result<MigrateReport, MigrateError> {
    run_locked(pool, lock_wait, Some(rt)).await
}

async fn run_locked(pool: &PgPool, lock_wait: Duration, rt: Option<&crate::settings::Runtime>) -> Result<MigrateReport, MigrateError> {
    let mut lock_conn = pool.acquire().await.map_err(db)?.detach();
    let started = Instant::now();
    loop {
        let got: bool =
            sqlx::query_scalar("SELECT pg_try_advisory_lock($1)").bind(MIGRATION_LOCK).fetch_one(&mut lock_conn).await.map_err(db)?;
        if got {
            break;
        }
        if started.elapsed() >= lock_wait {
            let _ = lock_conn.close().await;
            return Err(MigrateError::LockTimeout(lock_wait.as_secs()));
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    let outcome = async {
        let before = schema_state(&mut lock_conn).await?;
        preflight(&before)?;
        let pending = before.pending();
        MIGRATOR.run(pool).await.map_err(db)?;
        let after = schema_state(&mut lock_conn).await?;
        preflight(&after)?;
        if let Some(rt) = rt {
            configure_deployment(&mut lock_conn, rt).await?;
        }
        Ok(MigrateReport { applied_now: pending, total: after.applied.len() })
    }
    .await;
    let _ = sqlx::query("SELECT pg_advisory_unlock($1)").bind(MIGRATION_LOCK).execute(&mut lock_conn).await;
    let _ = lock_conn.close().await;
    outcome
}

/// Install the tenant-binding key and the deployment identity (migration role; idempotent). Runs on
/// the session holding [`MIGRATION_LOCK`] (see [`run_and_configure`]).
pub async fn configure_deployment(conn: &mut PgConnection, rt: &crate::settings::Runtime) -> Result<(), MigrateError> {
    sqlx::query("SELECT axiom.install_binding_key($1, $2)")
        .bind(&rt.binding_key_id)
        .bind(rt.binding_key())
        .execute(&mut *conn)
        .await
        .map_err(db)?;
    sqlx::query("SELECT axiom.configure_deployment($1, $2, 300)")
        .bind(&rt.deployment_id)
        .bind(rt.isolation.as_str())
        .execute(&mut *conn)
        .await
        .map_err(db)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embeds_the_repository_migrations() {
        let v = embedded_versions();
        assert!(v.len() >= 10, "{v:?}");
        assert!(v.iter().all(|x| *x > 20_260_000_000_000));
    }

    #[test]
    fn preflight_refuses_dirty_and_newer_schemas() {
        let all = embedded_versions();
        let fresh = SchemaState::default();
        assert!(preflight(&fresh).is_ok());
        assert_eq!(fresh.pending().len(), all.len());
        let dirty = SchemaState { applied: BTreeSet::new(), failed: vec![1] };
        assert!(matches!(preflight(&dirty), Err(MigrateError::Dirty(_))));
        let mut newer = SchemaState { applied: all.clone(), failed: vec![] };
        newer.applied.insert(29_990_101_000_000);
        assert!(matches!(preflight(&newer), Err(MigrateError::NewerSchema(v)) if v == vec![29_990_101_000_000]));
        let current = SchemaState { applied: all, failed: vec![] };
        assert!(preflight(&current).is_ok() && current.pending().is_empty());
    }
}
