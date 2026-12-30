//! Tenancy primitives.
//!
//! * [`TenantContext`] is built by the API layer *only* from a validated identity token.
//! * [`TenantBinder`] mints a short-lived, single-use, HMAC-signed binding token for that
//!   tenant. The database verifies it in `axiom.bind_tenant()` (SECURITY DEFINER) and binds the
//!   tenant to the current transaction id. The runtime DB role cannot read the signing key, cannot
//!   write bindings and cannot influence `axiom.current_tenant()` through session variables, so SQL
//!   injection cannot switch tenant (the one attack that succeeded in the 28 Dec 2026 shared-DB test).
//! * [`TenantDb`] abstracts over the two isolation modes (ADR-005):
//!   **pooled** (one database, RLS) and **silo** (a separate database/login/instance per tenant).
//!   Both use the same binding protocol, so silo mode keeps RLS as defence in depth.

use std::collections::HashMap;
use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use sqlx::{PgConnection, PgPool, Postgres, Transaction};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct TenantId(Uuid);

impl TenantId {
    pub fn from_uuid(id: Uuid) -> Self {
        Self(id)
    }
    pub fn as_uuid(&self) -> Uuid {
        self.0
    }
}

impl fmt::Display for TenantId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ActorType {
    Human,
    Service,
    Agent,
    Workload,
    System,
}

impl ActorType {
    pub fn as_str(self) -> &'static str {
        match self {
            ActorType::Human => "human",
            ActorType::Service => "service",
            ActorType::Agent => "agent",
            ActorType::Workload => "workload",
            ActorType::System => "system",
        }
    }
}

/// Who is acting, for which tenant, under which correlation id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantContext {
    tenant_id: TenantId,
    actor_id: String,
    actor_type: ActorType,
    correlation_id: String,
}

impl TenantContext {
    /// Callers must derive `tenant_id` from a verified credential (see axiom-identity).
    pub fn new(tenant_id: TenantId, actor_id: impl Into<String>, actor_type: ActorType, correlation_id: impl Into<String>) -> Self {
        Self { tenant_id, actor_id: actor_id.into(), actor_type, correlation_id: correlation_id.into() }
    }
    pub fn tenant_id(&self) -> TenantId {
        self.tenant_id
    }
    pub fn actor_id(&self) -> &str {
        &self.actor_id
    }
    pub fn actor_type(&self) -> ActorType {
        self.actor_type
    }
    pub fn correlation_id(&self) -> &str {
        &self.correlation_id
    }
}

#[derive(Debug, thiserror::Error)]
pub enum TenancyError {
    #[error("tenant binding rejected by the database")]
    TenantRejected,
    #[error("tenant is not served by this deployment")]
    UnknownTenant,
    #[error("binding key must be at least 32 bytes")]
    WeakKey,
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),
}

/// Mints tenant-binding tokens. Holds the HMAC key (from the secret manager); never logged.
#[derive(Clone)]
pub struct TenantBinder {
    key_id: String,
    secret: Vec<u8>,
    ttl: Duration,
}

impl fmt::Debug for TenantBinder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TenantBinder").field("key_id", &self.key_id).field("secret", &"<redacted>").field("ttl", &self.ttl).finish()
    }
}

impl TenantBinder {
    pub fn new(key_id: &str, secret: Vec<u8>) -> Result<Self, TenancyError> {
        if secret.len() < 32 {
            return Err(TenancyError::WeakKey);
        }
        Ok(Self { key_id: key_id.to_string(), secret, ttl: Duration::from_secs(60) })
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Produce a single-use token for `tenant`, valid for the binder TTL (default 60 s).
    pub fn mint(&self, tenant: TenantId) -> String {
        self.mint_at(tenant, SystemTime::now() + self.ttl)
    }

    /// Mint with an explicit expiry (used by tests to prove expiry enforcement).
    pub fn mint_at(&self, tenant: TenantId, expires: SystemTime) -> String {
        let exp = expires.duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or_default();
        let mut nonce = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let nonce = hex::encode(nonce);
        let signed = format!("v1|{tenant}|{exp}|{nonce}|{}", self.key_id);
        let mac = self.sign(signed.as_bytes());
        format!("v1.{tenant}.{exp}.{nonce}.{}.{mac}", self.key_id)
    }

    fn sign(&self, msg: &[u8]) -> String {
        // HMAC accepts keys of any length; construction cannot fail.
        let mut m = <Hmac<Sha256> as Mac>::new_from_slice(&self.secret).unwrap_or_else(|_| unreachable!("HMAC accepts any key length"));
        m.update(msg);
        hex::encode(m.finalize().into_bytes())
    }
}

/// A transaction bound to exactly one tenant.
#[derive(Debug)]
pub struct TenantTx {
    tx: Transaction<'static, Postgres>,
    ctx: TenantContext,
}

impl TenantTx {
    pub async fn begin(pool: &PgPool, binder: &TenantBinder, ctx: &TenantContext) -> Result<Self, TenancyError> {
        let token = binder.mint(ctx.tenant_id);
        Self::begin_with_token(pool, &token, ctx).await
    }

    /// Lower-level entry used by tests to submit crafted tokens.
    pub async fn begin_with_token(pool: &PgPool, token: &str, ctx: &TenantContext) -> Result<Self, TenancyError> {
        let mut tx = pool.begin().await?;
        let bound: Result<Uuid, sqlx::Error> = sqlx::query_scalar("SELECT axiom.bind_tenant($1)").bind(token).fetch_one(&mut *tx).await;
        match bound {
            Ok(t) if t == ctx.tenant_id.as_uuid() => Ok(Self { tx, ctx: ctx.clone() }),
            Ok(_) => Err(TenancyError::TenantRejected),
            Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("42501") => Err(TenancyError::TenantRejected),
            Err(e) => Err(e.into()),
        }
    }

    pub fn context(&self) -> &TenantContext {
        &self.ctx
    }

    /// Executor for queries inside the tenant-bound transaction.
    pub fn conn(&mut self) -> &mut PgConnection {
        &mut self.tx
    }

    pub async fn commit(self) -> Result<(), TenancyError> {
        self.tx.commit().await?;
        Ok(())
    }

    pub async fn rollback(self) -> Result<(), TenancyError> {
        self.tx.rollback().await?;
        Ok(())
    }
}

/// One tenant's dedicated database in silo mode: its own pool (own login) and its own binding key.
#[derive(Debug, Clone)]
pub struct SiloTarget {
    pub pool: PgPool,
    pub binder: TenantBinder,
}

/// Isolation mode (ADR-005).
#[derive(Debug, Clone)]
pub enum IsolationMode {
    /// One database for many tenants, isolated by RLS + transaction-bound tenant context.
    Pooled { pool: PgPool, binder: TenantBinder },
    /// A separate database, login and binding key per tenant (ideally a separate instance).
    /// RLS and the binding protocol stay on inside each silo as defence in depth.
    Silo(HashMap<TenantId, SiloTarget>),
}

/// The application's handle to tenant data, independent of the isolation mode.
#[derive(Debug, Clone)]
pub struct TenantDb {
    mode: IsolationMode,
}

impl TenantDb {
    pub fn pooled(pool: PgPool, binder: TenantBinder) -> Self {
        Self { mode: IsolationMode::Pooled { pool, binder } }
    }

    pub fn silo(targets: HashMap<TenantId, SiloTarget>) -> Self {
        Self { mode: IsolationMode::Silo(targets) }
    }

    pub fn mode_name(&self) -> &'static str {
        match self.mode {
            IsolationMode::Pooled { .. } => "pooled",
            IsolationMode::Silo(_) => "silo",
        }
    }

    /// The pool and binder serving `tenant`. In silo mode an unknown tenant is refused before any
    /// connection is opened.
    pub fn route(&self, tenant: TenantId) -> Result<(&PgPool, &TenantBinder), TenancyError> {
        match &self.mode {
            IsolationMode::Pooled { pool, binder } => Ok((pool, binder)),
            IsolationMode::Silo(m) => m.get(&tenant).map(|t| (&t.pool, &t.binder)).ok_or(TenancyError::UnknownTenant),
        }
    }

    pub async fn begin(&self, ctx: &TenantContext) -> Result<TenantTx, TenancyError> {
        let (pool, binder) = self.route(ctx.tenant_id())?;
        TenantTx::begin(pool, binder, ctx).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_format_and_uniqueness() {
        let b = TenantBinder::new("k1", vec![7u8; 32]).unwrap();
        let t = TenantId::from_uuid(Uuid::nil());
        let a = b.mint(t);
        let c = b.mint(t);
        assert_ne!(a, c, "nonces make every token unique");
        let parts: Vec<&str> = a.split('.').collect();
        assert_eq!(parts.len(), 6);
        assert_eq!(parts[0], "v1");
        assert_eq!(parts[5].len(), 64);
        assert!(!format!("{b:?}").contains("7, 7"));
    }

    #[test]
    fn weak_keys_rejected() {
        assert!(matches!(TenantBinder::new("k1", vec![1u8; 16]), Err(TenancyError::WeakKey)));
    }
}
