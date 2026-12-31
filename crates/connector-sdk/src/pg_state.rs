//! Durable [`SyncStateStore`] on PostgreSQL (`axiom.connector_sync_state`, migration
//! `20270103000001`). Every call runs in its own tenant-bound transaction (`axiom-tenancy`), so
//! row-level security confines reads and writes to the context's tenant; the SQL never names a
//! tenant id itself (the column defaults to `axiom.current_tenant()`).

use async_trait::async_trait;
use axiom_tenancy::{TenantContext, TenantDb};
use sqlx::Row;

use crate::ConnectorError;
use crate::incremental::{SyncState, SyncStateStore};

#[derive(Debug, Clone)]
pub struct PgSyncStateStore {
    db: TenantDb,
    ctx: TenantContext,
}

impl PgSyncStateStore {
    /// `ctx` must come from a verified credential; binding is enforced by `TenantDb::begin`.
    pub fn new(db: TenantDb, ctx: TenantContext) -> Self {
        Self { db, ctx }
    }
}

fn db_err(e: impl std::fmt::Display) -> ConnectorError {
    ConnectorError::Outbox(format!("sync state store: {e}"))
}

#[async_trait]
impl SyncStateStore for PgSyncStateStore {
    async fn load(&self, connector: &str, connection: &str, object: &str) -> Result<Option<SyncState>, ConnectorError> {
        let mut tx = self.db.begin(&self.ctx).await.map_err(db_err)?;
        let row = sqlx::query(
            "SELECT watermark, schema, last_run_id, updated_at FROM axiom.connector_sync_state
             WHERE connector = $1 AND connection = $2 AND object = $3",
        )
        .bind(connector)
        .bind(connection)
        .bind(object)
        .fetch_optional(tx.conn())
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        let Some(row) = row else { return Ok(None) };
        let watermark: Option<serde_json::Value> = row.try_get("watermark").map_err(db_err)?;
        let schema: Option<serde_json::Value> = row.try_get("schema").map_err(db_err)?;
        Ok(Some(SyncState {
            connector: connector.to_owned(),
            connection: connection.to_owned(),
            object: object.to_owned(),
            watermark: watermark.map(serde_json::from_value).transpose()?,
            schema: schema.map(serde_json::from_value).transpose()?,
            last_run_id: row.try_get("last_run_id").map_err(db_err)?,
            updated_at: row.try_get("updated_at").map_err(db_err)?,
        }))
    }

    async fn save(&self, state: &SyncState) -> Result<(), ConnectorError> {
        let watermark = state.watermark.as_ref().map(serde_json::to_value).transpose()?;
        let schema = state.schema.as_ref().map(serde_json::to_value).transpose()?;
        let mut tx = self.db.begin(&self.ctx).await.map_err(db_err)?;
        sqlx::query(
            "INSERT INTO axiom.connector_sync_state (connector, connection, object, watermark, schema, last_run_id, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, now())
             ON CONFLICT (tenant_id, connector, connection, object)
             DO UPDATE SET watermark = EXCLUDED.watermark, schema = EXCLUDED.schema,
                           last_run_id = EXCLUDED.last_run_id, updated_at = now()",
        )
        .bind(&state.connector)
        .bind(&state.connection)
        .bind(&state.object)
        .bind(watermark)
        .bind(schema)
        .bind(&state.last_run_id)
        .execute(tx.conn())
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)
    }
}
