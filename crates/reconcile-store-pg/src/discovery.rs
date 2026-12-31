//! Discovery sources, the scheduled read-only runner, snapshots and drift.
//!
//! A run (1) claims due sources with `FOR UPDATE SKIP LOCKED` and pushes their `next_due_at`
//! forward in a short transaction (a crashed run is simply retried at the next slot), (2) asks
//! the host's [`ConnectorProvider`] for the source's M2 connector and inventories it read-only
//! (`axiom_reconcile::discovery::inventory`: `discover_objects` / `describe_object` only), then
//! (3) in one transaction stores a metadata-only snapshot when the schema fingerprint changed,
//! records drift against the previous snapshot (one FACT row per changed object, plus a
//! `connector.schema.drift_detected` outbox event with references only), enqueues the catalog's
//! `connector.schema_discovered` event and consumes it into the M3 catalog (idempotent on the
//! event id) when a catalog source of the same name is registered.

use std::collections::BTreeSet;
use std::sync::Arc;

use axiom_authorization::Classification;
use axiom_catalog::discovery::EVENT_TYPE as SCHEMA_DISCOVERED;
use axiom_catalog_store_pg::discovery::{IngestReport, ingest};
use axiom_connector_sdk::Connector;
use axiom_connector_sdk::runner::EVENT_SCHEMA_DRIFT;
use axiom_events::{NewEvent, enqueue};
use axiom_reconcile::discovery::{Inventory, ObjectDrift, catalog_payload, drift, inventory, summary};
use axiom_tenancy::{ActorType, BoundPrincipal, TenantContext, TenantDb, TenantId, TenantTx};
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::{Value, json};
use sqlx::Row;
use uuid::Uuid;

use crate::{StoreError, class_of, class_str, json_err};

/// Event for a snapshot too large to inline (references only).
pub const SNAPSHOT_RECORDED: &str = "discovery.snapshot_recorded";

/// A configured discovery source.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SourceRow {
    pub name: String,
    pub connector_id: String,
    pub interval_seconds: i32,
    pub classification: Classification,
    pub markings: Vec<String>,
    pub enabled: bool,
    pub next_due_at: DateTime<Utc>,
    pub last_run_at: Option<DateTime<Utc>>,
    pub last_status: Option<String>,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
}

/// A new source (validated by the caller).
#[derive(Debug, Clone)]
pub struct NewSource {
    pub name: String,
    pub connector_id: String,
    pub interval_seconds: i32,
    pub classification: Classification,
    pub markings: BTreeSet<String>,
}

const SRC_COLS: &str = "name, connector_id, interval_seconds, classification, markings, enabled, next_due_at, last_run_at, last_status, created_by, created_at";

fn src_row(r: &sqlx::postgres::PgRow) -> Result<SourceRow, StoreError> {
    let class: String = r.try_get("classification")?;
    Ok(SourceRow {
        name: r.try_get("name")?,
        connector_id: r.try_get("connector_id")?,
        interval_seconds: r.try_get("interval_seconds")?,
        classification: class_of(&class),
        markings: r.try_get("markings")?,
        enabled: r.try_get("enabled")?,
        next_due_at: r.try_get("next_due_at")?,
        last_run_at: r.try_get("last_run_at")?,
        last_status: r.try_get("last_status")?,
        created_by: r.try_get("created_by")?,
        created_at: r.try_get("created_at")?,
    })
}

/// Register a source (the bound human is its creator). First run: immediately due.
pub async fn create_source(tx: &mut TenantTx, s: &NewSource, creator: &str) -> Result<SourceRow, StoreError> {
    let sql = format!(
        "INSERT INTO axiom.discovery_sources (name, connector_id, interval_seconds, classification, markings, created_by)
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING {SRC_COLS}"
    );
    let r = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(&s.name)
        .bind(&s.connector_id)
        .bind(s.interval_seconds)
        .bind(class_str(s.classification))
        .bind(s.markings.iter().cloned().collect::<Vec<String>>())
        .bind(creator)
        .fetch_one(tx.conn())
        .await?;
    src_row(&r)
}

pub async fn source(tx: &mut TenantTx, name: &str) -> Result<Option<SourceRow>, StoreError> {
    let sql = format!("SELECT {SRC_COLS} FROM axiom.discovery_sources WHERE name = $1");
    let r = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(name).fetch_optional(tx.conn()).await?;
    r.as_ref().map(src_row).transpose()
}

pub async fn sources(tx: &mut TenantTx) -> Result<Vec<SourceRow>, StoreError> {
    let sql = format!("SELECT {SRC_COLS} FROM axiom.discovery_sources ORDER BY name LIMIT 1000");
    let rows = sqlx::query(sqlx::AssertSqlSafe(sql)).fetch_all(tx.conn()).await?;
    rows.iter().map(src_row).collect()
}

/// Enable / disable a source, or change its interval (identity and labels are immutable).
pub async fn update_source(tx: &mut TenantTx, name: &str, enabled: Option<bool>, interval: Option<i32>) -> Result<SourceRow, StoreError> {
    let sql = format!(
        "UPDATE axiom.discovery_sources SET enabled = COALESCE($2, enabled), interval_seconds = COALESCE($3, interval_seconds)
         WHERE name = $1 RETURNING {SRC_COLS}"
    );
    let r = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(name).bind(enabled).bind(interval).fetch_optional(tx.conn()).await?;
    r.as_ref().map(src_row).transpose()?.ok_or(StoreError::NotFound)
}

/// The latest snapshot of a source: (id, inventory, taken_at).
pub async fn latest_snapshot(tx: &mut TenantTx, name: &str) -> Result<Option<(Uuid, Inventory, DateTime<Utc>)>, StoreError> {
    let r: Option<(Uuid, Value, DateTime<Utc>)> = sqlx::query_as(
        "SELECT id, inventory, taken_at FROM axiom.discovery_snapshots WHERE source_name = $1 ORDER BY taken_at DESC, id DESC LIMIT 1",
    )
    .bind(name)
    .fetch_optional(tx.conn())
    .await?;
    r.map(|(id, v, at)| Ok((id, serde_json::from_value(v).map_err(json_err)?, at))).transpose()
}

/// A stored drift row.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DriftRow {
    pub id: Uuid,
    pub source_name: String,
    pub snapshot_id: Uuid,
    pub previous_id: Uuid,
    pub object: String,
    pub change: String,
    pub breaking: bool,
    pub detail: Value,
    pub detected_at: DateTime<Utc>,
}

/// Drift of a source, newest first.
pub async fn drift_rows(tx: &mut TenantTx, name: &str, limit: i64) -> Result<Vec<DriftRow>, StoreError> {
    let rows = sqlx::query(
        "SELECT id, source_name, snapshot_id, previous_id, object, change, breaking, detail, detected_at FROM axiom.discovery_drift
         WHERE source_name = $1 ORDER BY detected_at DESC, object LIMIT $2",
    )
    .bind(name)
    .bind(limit.clamp(1, 1000))
    .fetch_all(tx.conn())
    .await?;
    rows.iter()
        .map(|r| {
            Ok(DriftRow {
                id: r.try_get("id")?,
                source_name: r.try_get("source_name")?,
                snapshot_id: r.try_get("snapshot_id")?,
                previous_id: r.try_get("previous_id")?,
                object: r.try_get("object")?,
                change: r.try_get("change")?,
                breaking: r.try_get("breaking")?,
                detail: r.try_get("detail")?,
                detected_at: r.try_get("detected_at")?,
            })
        })
        .collect()
}

/// What one discovery run of one source did.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RunReport {
    pub source: String,
    /// `unchanged` (same fingerprint as the latest snapshot), `baseline` (first snapshot),
    /// `drift` (changed), or `failed: <reason>`.
    pub status: String,
    pub snapshot_id: Option<Uuid>,
    pub drift: Vec<ObjectDrift>,
    pub catalog: Option<IngestReport>,
}

/// Record one inventory of `src` (the bound principal is the runner).
pub async fn record(tx: &mut TenantTx, src: &SourceRow, inv: &Inventory, actor: &str) -> Result<RunReport, StoreError> {
    let fp = inv.fingerprint();
    let prev = latest_snapshot(tx, &src.name).await?;
    if prev.as_ref().is_some_and(|(_, p, _)| p.fingerprint() == fp) {
        return Ok(RunReport { source: src.name.clone(), status: "unchanged".into(), snapshot_id: None, drift: vec![], catalog: None });
    }
    let doc = serde_json::to_value(inv).map_err(json_err)?;
    let snap: Uuid = sqlx::query_scalar(
        "INSERT INTO axiom.discovery_snapshots (source_name, inventory, fingerprint, object_count, taken_by) VALUES ($1, $2, $3, $4, $5)
         RETURNING id",
    )
    .bind(&src.name)
    .bind(&doc)
    .bind(&fp)
    .bind(i32::try_from(inv.objects.len()).unwrap_or(i32::MAX))
    .bind(actor)
    .fetch_one(tx.conn())
    .await?;
    let mut drifts = Vec::new();
    if let Some((prev_id, prev_inv, _)) = &prev {
        drifts = drift(prev_inv, inv);
        for d in &drifts {
            let detail = json!({"fields": d.fields, "summary": summary(&src.name, d), "label": "FACT"});
            let id: Uuid = sqlx::query_scalar(
                "INSERT INTO axiom.discovery_drift (source_name, snapshot_id, previous_id, object, change, breaking, detail)
                 VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id",
            )
            .bind(&src.name)
            .bind(snap)
            .bind(prev_id)
            .bind(&d.object)
            .bind(d.change.as_str())
            .bind(d.breaking)
            .bind(&detail)
            .fetch_one(tx.conn())
            .await?;
            enqueue(
                tx,
                &NewEvent {
                    aggregate_type: "discovery_source".into(),
                    aggregate_id: id,
                    event_type: EVENT_SCHEMA_DRIFT.into(),
                    payload: json!({"drift_id": id, "source": src.name, "object": d.object, "change": d.change.as_str(), "breaking": d.breaking}),
                    idempotency_key: format!("discovery-drift-{id}"),
                },
            )
            .await
            .map_err(|e| StoreError::Database(e.to_string()))?;
        }
    }
    let payload = catalog_payload(&src.name, &snap.to_string(), inv);
    let doc = serde_json::to_value(&payload).map_err(json_err)?;
    // The outbox caps payloads (64 KiB): a large schema travels by reference (snapshot id) and is
    // consumed into the catalog directly below with the same event id.
    let (event_type, body) = if doc.to_string().len() <= axiom_connector_sdk::runner::MAX_INLINE_PAYLOAD {
        (SCHEMA_DISCOVERED, doc)
    } else {
        (SNAPSHOT_RECORDED, json!({"source_name": src.name, "snapshot_id": snap, "fingerprint": fp, "objects": inv.objects.len()}))
    };
    let event_id = enqueue(
        tx,
        &NewEvent {
            aggregate_type: "discovery_source".into(),
            aggregate_id: snap,
            event_type: event_type.into(),
            payload: body,
            idempotency_key: format!("discovery-snapshot-{snap}"),
        },
    )
    .await
    .map_err(|e| StoreError::Database(e.to_string()))?;
    let catalog = match axiom_catalog_store_pg::assets::source_by_name(tx.conn(), &src.name).await {
        Ok(Some(_)) => Some(ingest(tx.conn(), event_id, &payload, actor).await.map_err(|e| StoreError::Conflict(format!("catalog: {e}")))?),
        Ok(None) => None,
        Err(e) => return Err(StoreError::Database(format!("catalog: {e}"))),
    };
    let status = if prev.is_none() { "baseline" } else { "drift" };
    Ok(RunReport { source: src.name.clone(), status: status.into(), snapshot_id: Some(snap), drift: drifts, catalog })
}

/// Supplies the M2 connector of a discovery source (the host wires real connectors with their
/// secrets; tests supply synthetic ones). `None` = not available on this host.
pub trait ConnectorProvider: Send + Sync {
    fn connector(&self, tenant: Uuid, source: &SourceRow) -> Option<Arc<dyn Connector>>;
}

/// The scheduled read-only discovery runner (a service principal; never a human's authority).
#[derive(Clone)]
pub struct DiscoveryRunner {
    tdb: TenantDb,
    provider: Arc<dyn ConnectorProvider>,
    actor: String,
}

impl std::fmt::Debug for DiscoveryRunner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DiscoveryRunner").field("actor", &self.actor).finish()
    }
}

impl DiscoveryRunner {
    pub fn new(tdb: TenantDb, provider: Arc<dyn ConnectorProvider>, actor: &str) -> Self {
        Self { tdb, provider, actor: actor.to_string() }
    }

    fn ctx(&self, tenant: Uuid) -> TenantContext {
        TenantContext::new(TenantId::from_uuid(tenant), &self.actor, ActorType::Service, &format!("discovery-{}", Uuid::now_v7()))
    }

    async fn tx(&self, tenant: Uuid) -> Result<TenantTx, StoreError> {
        self.tdb
            .begin_as(&self.ctx(tenant), &BoundPrincipal::new(self.actor.clone(), ActorType::Service, false))
            .await
            .map_err(|e| StoreError::Database(e.to_string()))
    }

    /// Run every due source of `tenant` (at most `max`).
    pub async fn tick(&self, tenant: Uuid, max: i64) -> Result<Vec<RunReport>, StoreError> {
        let mut tx = self.tx(tenant).await?;
        let sql = format!(
            "UPDATE axiom.discovery_sources s SET next_due_at = now() + make_interval(secs => s.interval_seconds)
             WHERE s.name IN (SELECT name FROM axiom.discovery_sources WHERE enabled AND next_due_at <= now()
                              ORDER BY next_due_at, name LIMIT $1 FOR UPDATE SKIP LOCKED)
             RETURNING {}",
            SRC_COLS.split(", ").map(|c| format!("s.{c}")).collect::<Vec<_>>().join(", ")
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(max.clamp(1, 100)).fetch_all(tx.conn()).await?;
        let due: Vec<SourceRow> = rows.iter().map(src_row).collect::<Result<_, _>>()?;
        tx.commit().await.map_err(|e| StoreError::Database(e.to_string()))?;
        let mut out = Vec::new();
        for src in due {
            out.push(self.run_one(tenant, &src).await?);
        }
        Ok(out)
    }

    async fn run_one(&self, tenant: Uuid, src: &SourceRow) -> Result<RunReport, StoreError> {
        let result = match self.provider.connector(tenant, src) {
            None => Err("connector not available on this host".to_string()),
            Some(c) if c.connector_id() != src.connector_id => Err("connector id does not match the source".to_string()),
            Some(c) => inventory(c.as_ref()).await.map_err(|e| e.to_string()),
        };
        let mut tx = self.tx(tenant).await?;
        let report = match result {
            Ok(inv) => match record(&mut tx, src, &inv, &self.actor).await {
                Ok(r) => r,
                Err(e) => {
                    let _ = tx.rollback().await;
                    tx = self.tx(tenant).await?;
                    RunReport { source: src.name.clone(), status: format!("failed: {e}"), snapshot_id: None, drift: vec![], catalog: None }
                }
            },
            Err(e) => {
                RunReport { source: src.name.clone(), status: format!("failed: {e}"), snapshot_id: None, drift: vec![], catalog: None }
            }
        };
        let status: String = report.status.chars().take(400).collect();
        sqlx::query("UPDATE axiom.discovery_sources SET last_run_at = now(), last_status = $2 WHERE name = $1")
            .bind(&src.name)
            .bind(&status)
            .execute(tx.conn())
            .await?;
        tx.commit().await.map_err(|e| StoreError::Database(e.to_string()))?;
        if report.status.starts_with("failed") {
            tracing::warn!(source = %src.name, status = %status, "discovery run failed");
        }
        Ok(report)
    }
}
