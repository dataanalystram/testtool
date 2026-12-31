//! Durable webhook [`ReplayGuard`] on PostgreSQL (`axiom.connector_webhook_deliveries`,
//! migration `20270103000002`). Each check runs in its own tenant-bound transaction
//! (`axiom-tenancy`), so row-level security confines it to the context's tenant; the SQL never
//! names a tenant id (the column defaults to `axiom.current_tenant()`).
//!
//! One statement decides: a first delivery inserts its key; a repeat hits the primary key and
//! the conditional `DO UPDATE` only takes over a record whose retention has passed. One row
//! affected means accepted, none means replay. Concurrent duplicates serialise on the unique
//! index, so exactly one of them is accepted.

use std::time::Duration;

use async_trait::async_trait;
use axiom_tenancy::{TenantContext, TenantDb};
use chrono::{DateTime, Utc};

use crate::ConnectorError;
use crate::webhook::{MIN_REPLAY_RETENTION, ReplayGuard};

#[derive(Debug, Clone)]
pub struct PgReplayGuard {
    db: TenantDb,
    ctx: TenantContext,
    connector: String,
    retention: chrono::Duration,
}

impl PgReplayGuard {
    /// `ctx` must come from a verified credential. `retention` is raised to at least
    /// [`MIN_REPLAY_RETENTION`] so a record never expires while its delivery is still acceptable.
    pub fn new(db: TenantDb, ctx: TenantContext, connector: impl Into<String>, retention: Duration) -> Result<Self, ConnectorError> {
        let retention = chrono::Duration::from_std(retention.max(MIN_REPLAY_RETENTION))
            .map_err(|_| ConnectorError::Config("replay retention too large".into()))?;
        Ok(Self { db, ctx, connector: connector.into(), retention })
    }
}

fn db_err(e: impl std::fmt::Display) -> ConnectorError {
    ConnectorError::Webhook(format!("replay store: {e}"))
}

#[async_trait]
impl ReplayGuard for PgReplayGuard {
    async fn check_and_record(&self, key: &str, now: DateTime<Utc>) -> Result<(), ConnectorError> {
        let mut tx = self.db.begin(&self.ctx).await.map_err(db_err)?;
        let res = sqlx::query(
            "INSERT INTO axiom.connector_webhook_deliveries (connector, delivery_key, received_at, expires_at)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (tenant_id, connector, delivery_key)
             DO UPDATE SET received_at = EXCLUDED.received_at, expires_at = EXCLUDED.expires_at
             WHERE axiom.connector_webhook_deliveries.expires_at <= EXCLUDED.received_at",
        )
        .bind(&self.connector)
        .bind(key)
        .bind(now)
        .bind(now + self.retention)
        .execute(tx.conn())
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        if res.rows_affected() == 1 { Ok(()) } else { Err(ConnectorError::Webhook("replayed delivery".into())) }
    }
}
