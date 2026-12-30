//! Tenancy primitives.
//!
//! The only way to obtain a database transaction that can see tenant data is
//! [`TenantTx::begin`], which calls `axiom.set_tenant()` *inside* the transaction. The
//! binding is `set_config(..., is_local => true)`, so it disappears at COMMIT/ROLLBACK and
//! can never leak to the next borrower of a pooled connection (or the next client of a
//! PgBouncer server connection in transaction mode).
//!
//! A [`TenantContext`] is built by the API layer *only* from a validated identity token
//! (see `axiom-identity`). Nothing in this crate accepts a tenant id from a request body
//! or header.

use std::fmt;

use serde::{Deserialize, Serialize};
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
    /// Construct a context. Callers must derive `tenant_id` from a verified credential.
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
    #[error("tenant context rejected by the database (unknown or inactive tenant)")]
    TenantRejected,
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),
}

/// A transaction bound to exactly one tenant.
#[derive(Debug)]
pub struct TenantTx {
    tx: Transaction<'static, Postgres>,
    ctx: TenantContext,
}

impl TenantTx {
    pub async fn begin(pool: &PgPool, ctx: &TenantContext) -> Result<Self, TenancyError> {
        let mut tx = pool.begin().await?;
        match sqlx::query("SELECT axiom.set_tenant($1)").bind(ctx.tenant_id.as_uuid()).execute(&mut *tx).await {
            Ok(_) => Ok(Self { tx, ctx: ctx.clone() }),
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
