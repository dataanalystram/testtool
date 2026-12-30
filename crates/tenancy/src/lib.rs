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

/// The authenticated principal attached to a tenant-bound transaction (`axiom.bind_principal`).
/// `capabilities` are what the API's authorisation decision granted for this request (for
/// example `policy.approve`); database functions trust them only because the token is signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundPrincipal {
    pub id: String,
    pub kind: ActorType,
    pub mfa: bool,
    pub capabilities: Vec<String>,
}

impl BoundPrincipal {
    pub fn new(id: impl Into<String>, kind: ActorType, mfa: bool) -> Self {
        Self { id: id.into(), kind, mfa, capabilities: Vec::new() }
    }
    pub fn with_capability(mut self, cap: &str) -> Self {
        self.capabilities.push(cap.to_string());
        self
    }
    fn valid(&self) -> bool {
        !self.id.is_empty()
            && self.id.len() <= 256
            && self
                .capabilities
                .iter()
                .all(|c| !c.is_empty() && c.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_.-".contains(&b)))
            && self.capabilities.join(",").len() <= 256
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
    #[error("invalid binding scope value: {0}")]
    InvalidScope(String),
    #[error("invalid principal for binding")]
    InvalidPrincipal,
    #[error("principal binding rejected by the database: {0}")]
    PrincipalRejected(String),
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),
}

/// Isolation mode named in a binding token and in `axiom.deployment_identity`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Isolation {
    Pooled,
    Silo,
    Byoc,
}

impl Isolation {
    pub fn as_str(self) -> &'static str {
        match self {
            Isolation::Pooled => "pooled",
            Isolation::Silo => "silo",
            Isolation::Byoc => "byoc",
        }
    }
}

/// The deployment and database security context a token is valid for (R1 / M0.1).
/// `axiom.bind_tenant()` rejects a token whose scope differs from the database's own
/// `axiom.deployment_identity`, `current_database()` or `session_user`, so a token minted for one
/// deployment, silo, database or login is useless anywhere else.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BindingScope {
    pub deployment_id: String,
    pub isolation: Isolation,
    pub database: String,
    pub db_role: String,
}

impl BindingScope {
    pub fn new(deployment_id: &str, isolation: Isolation, database: &str, db_role: &str) -> Result<Self, TenancyError> {
        for v in [deployment_id, database, db_role] {
            if !scope_value_ok(v) {
                return Err(TenancyError::InvalidScope(v.to_string()));
            }
        }
        Ok(Self { deployment_id: deployment_id.into(), isolation, database: database.into(), db_role: db_role.into() })
    }
}

/// Scope values travel inside the dot-separated token: lowercase `[a-z0-9_-]{1,63}` only.
pub fn scope_value_ok(v: &str) -> bool {
    !v.is_empty() && v.len() <= 63 && v.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Mints tenant-binding tokens. Holds the HMAC key (from the secret manager); never logged.
///
/// Token format v2 (R1 fix, ADR-005 addendum / ADR-007):
/// `v2.<tenant>.<exp>.<nonce>.<xact>.<deployment>.<isolation>.<database>.<role>.<key id>.<hmac>`
/// signed over the first ten fields joined by `|`. `<xact>` is the full 64-bit id of the
/// transaction the token may bind (`pg_current_xact_id()`); transaction ids are never reused, so
/// a token cannot bind again after its transaction rolls back, commits or its backend dies.
#[derive(Clone)]
pub struct TenantBinder {
    key_id: String,
    secret: Vec<u8>,
    ttl: Duration,
    scope: BindingScope,
}

impl fmt::Debug for TenantBinder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TenantBinder")
            .field("key_id", &self.key_id)
            .field("secret", &"<redacted>")
            .field("ttl", &self.ttl)
            .field("scope", &self.scope)
            .finish()
    }
}

impl TenantBinder {
    pub fn new(key_id: &str, secret: Vec<u8>, scope: BindingScope) -> Result<Self, TenancyError> {
        if secret.len() < 32 {
            return Err(TenancyError::WeakKey);
        }
        if key_id.is_empty() || key_id.len() > 64 || !key_id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
            return Err(TenancyError::InvalidScope(key_id.to_string()));
        }
        Ok(Self { key_id: key_id.to_string(), secret, ttl: Duration::from_secs(60), scope })
    }

    /// The same key with another scope (for example a silo login).
    pub fn with_scope(&self, scope: BindingScope) -> Self {
        Self { scope, ..self.clone() }
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn scope(&self) -> &BindingScope {
        &self.scope
    }

    /// Produce a single-use token for `tenant` and transaction `xact`, valid for the binder TTL.
    pub fn mint_for(&self, tenant: TenantId, xact: i64) -> String {
        self.mint_for_at(tenant, xact, SystemTime::now() + self.ttl)
    }

    /// Mint with an explicit expiry (used by tests to prove expiry enforcement).
    pub fn mint_for_at(&self, tenant: TenantId, xact: i64, expires: SystemTime) -> String {
        let exp = expires.duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or_default();
        let mut nonce = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let nonce = hex::encode(nonce);
        let s = &self.scope;
        let body = format!(
            "v2|{tenant}|{exp}|{nonce}|{xact}|{}|{}|{}|{}|{}",
            s.deployment_id,
            s.isolation.as_str(),
            s.database,
            s.db_role,
            self.key_id
        );
        let mac = self.sign(body.as_bytes());
        format!("{}.{mac}", body.replace('|', "."))
    }

    /// Principal token for `axiom.bind_principal` (format `p1`, see migration 000006).
    pub fn mint_principal(&self, tenant: TenantId, xact: i64, p: &BoundPrincipal) -> Result<String, TenancyError> {
        if !p.valid() {
            return Err(TenancyError::InvalidPrincipal);
        }
        let exp = (SystemTime::now() + self.ttl).duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or_default();
        let body = format!(
            "p1|{xact}|{tenant}|{}|{}|{}|{}|{exp}|{}",
            hex::encode(p.id.as_bytes()),
            p.kind.as_str(),
            if p.mfa { 1 } else { 0 },
            hex::encode(p.capabilities.join(",").as_bytes()),
            self.key_id
        );
        let mac = self.sign(body.as_bytes());
        Ok(format!("{}.{mac}", body.replace('|', ".")))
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
    xact: Option<i64>,
}

impl TenantTx {
    /// Begin a transaction, read its transaction id, mint a token for exactly that transaction
    /// and bind it. Works unchanged behind PgBouncer transaction pooling (one transaction).
    pub async fn begin(pool: &PgPool, binder: &TenantBinder, ctx: &TenantContext) -> Result<Self, TenancyError> {
        Self::begin_with(pool, ctx, |xact| binder.mint_for(ctx.tenant_id, xact)).await
    }

    /// Lower-level entry used by tests: `make_token` receives this transaction's id.
    pub async fn begin_with(pool: &PgPool, ctx: &TenantContext, make_token: impl FnOnce(i64) -> String) -> Result<Self, TenancyError> {
        let mut tx = pool.begin().await?;
        let xact: i64 = sqlx::query_scalar("SELECT pg_current_xact_id()::text::bigint").fetch_one(&mut *tx).await?;
        let token = make_token(xact);
        let mut t = Self::bind_in(tx, &token, ctx).await?;
        t.xact = Some(xact);
        Ok(t)
    }

    /// Submit a fixed (pre-crafted) token in a fresh transaction (negative tests).
    pub async fn begin_with_token(pool: &PgPool, token: &str, ctx: &TenantContext) -> Result<Self, TenancyError> {
        let tx = pool.begin().await?;
        Self::bind_in(tx, token, ctx).await
    }

    async fn bind_in(mut tx: Transaction<'static, Postgres>, token: &str, ctx: &TenantContext) -> Result<Self, TenancyError> {
        let bound: Result<Uuid, sqlx::Error> = sqlx::query_scalar("SELECT axiom.bind_tenant($1)").bind(token).fetch_one(&mut *tx).await;
        match bound {
            Ok(t) if t == ctx.tenant_id.as_uuid() => Ok(Self { tx, ctx: ctx.clone(), xact: None }),
            Ok(_) => Err(TenancyError::TenantRejected),
            Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("42501") => Err(TenancyError::TenantRejected),
            Err(e) => Err(e.into()),
        }
    }

    pub fn context(&self) -> &TenantContext {
        &self.ctx
    }

    /// This transaction's id.
    pub async fn xact(&mut self) -> Result<i64, TenancyError> {
        if let Some(x) = self.xact {
            return Ok(x);
        }
        let x: i64 = sqlx::query_scalar("SELECT pg_current_xact_id()::text::bigint").fetch_one(&mut *self.tx).await?;
        self.xact = Some(x);
        Ok(x)
    }

    /// Attach the authenticated principal to this transaction (once). The principal's id must
    /// match the context's actor id, so audit actor and bound principal can never diverge.
    pub async fn bind_principal(&mut self, binder: &TenantBinder, p: &BoundPrincipal) -> Result<(), TenancyError> {
        if p.id != self.ctx.actor_id {
            return Err(TenancyError::InvalidPrincipal);
        }
        let x = self.xact().await?;
        let token = binder.mint_principal(self.ctx.tenant_id, x, p)?;
        let r: Result<String, sqlx::Error> =
            sqlx::query_scalar("SELECT axiom.bind_principal($1)").bind(&token).fetch_one(&mut *self.tx).await;
        match r {
            Ok(id) if id == p.id => Ok(()),
            Ok(_) => Err(TenancyError::PrincipalRejected("principal id mismatch".into())),
            Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("42501") => {
                Err(TenancyError::PrincipalRejected(e.message().to_string()))
            }
            Err(e) => Err(e.into()),
        }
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

    /// Begin a tenant-bound transaction and bind the authenticated principal to it.
    pub async fn begin_as(&self, ctx: &TenantContext, principal: &BoundPrincipal) -> Result<TenantTx, TenancyError> {
        let (pool, binder) = self.route(ctx.tenant_id())?;
        let mut tx = TenantTx::begin(pool, binder, ctx).await?;
        tx.bind_principal(binder, principal).await?;
        Ok(tx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope() -> BindingScope {
        BindingScope::new("dep-1", Isolation::Pooled, "axiom_db", "axiom_app").unwrap()
    }

    #[test]
    fn token_format_and_uniqueness() {
        let b = TenantBinder::new("k1", vec![7u8; 32], scope()).unwrap();
        let t = TenantId::from_uuid(Uuid::nil());
        let a = b.mint_for(t, 42);
        let c = b.mint_for(t, 42);
        assert_ne!(a, c, "nonces make every token unique");
        let parts: Vec<&str> = a.split('.').collect();
        assert_eq!(parts.len(), 11);
        assert_eq!(parts[0], "v2");
        assert_eq!(parts[4], "42");
        assert_eq!(&parts[5..10], &["dep-1", "pooled", "axiom_db", "axiom_app", "k1"]);
        assert_eq!(parts[10].len(), 64);
        assert!(!format!("{b:?}").contains("7, 7"));
    }

    #[test]
    fn weak_keys_and_bad_scopes_rejected() {
        assert!(matches!(TenantBinder::new("k1", vec![1u8; 16], scope()), Err(TenancyError::WeakKey)));
        assert!(matches!(TenantBinder::new("k.1", vec![1u8; 32], scope()), Err(TenancyError::InvalidScope(_))));
        for bad in ["", "Has-Upper", "dot.ted", "pipe|d", &"x".repeat(64)] {
            assert!(BindingScope::new(bad, Isolation::Silo, "db", "r").is_err(), "{bad}");
            assert!(BindingScope::new("d", Isolation::Silo, bad, "r").is_err(), "{bad}");
            assert!(BindingScope::new("d", Isolation::Silo, "db", bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn scope_is_part_of_the_signature() {
        let b = TenantBinder::new("k1", vec![7u8; 32], scope()).unwrap();
        let other = b.with_scope(BindingScope::new("dep-1", Isolation::Silo, "axiom_db", "axiom_app").unwrap());
        let t = TenantId::from_uuid(Uuid::nil());
        let mac = |tok: &str| tok.rsplit('.').next().unwrap().to_string();
        assert_ne!(mac(&b.mint_for(t, 1)), mac(&other.mint_for(t, 1)));
    }
}
