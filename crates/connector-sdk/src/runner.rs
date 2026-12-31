//! Connector execution: discovery + drift check + paginated read, with every record emitted as
//! an outbox event inside a tenant-bound transaction.
//!
//! * Each page is one transaction: all of its record events commit together or not at all.
//! * Event idempotency keys are derived from (tenant, connector, connection, object, record id,
//!   content hash), so a retried page or an overlapping watermark window never duplicates.
//! * The watermark advances only after the last page committed (records are not assumed to be
//!   sorted), then a `connector.sync.completed` checkpoint event records it.
//! * Breaking schema drift halts the run under [`DriftPolicy::HaltOnBreaking`].

use async_trait::async_trait;
use axiom_events::NewEvent;
use axiom_tenancy::{TenantContext, TenantDb};
use serde::Serialize;
use serde_json::json;

use crate::ConnectorError;
use crate::connector::{Connector, ReadRequest};
use crate::idempotency::{RecordKey, content_hash, run_event_key};
use crate::ids::ConnectionId;
use crate::incremental::{SyncState, SyncStateStore, Watermark};
use crate::pagination::PageGuard;
use crate::reconcile::{Checksum, ReconciliationReport};
use crate::schema::{DriftPolicy, SchemaDrift, detect_drift};

pub const EVENT_RECORD_UPSERTED: &str = "connector.record.upserted";
pub const EVENT_RECORD_DELETED: &str = "connector.record.deleted";
pub const EVENT_SCHEMA_DRIFT: &str = "connector.schema.drift_detected";
pub const EVENT_SYNC_COMPLETED: &str = "connector.sync.completed";

/// Outbox payloads are capped at 64 KiB by the database; leave headroom for the envelope.
pub const MAX_INLINE_PAYLOAD: usize = 60 * 1024;

/// Where events go. Implementations must write a batch atomically.
#[async_trait]
pub trait EventSink: Send + Sync {
    async fn emit_batch(&self, events: &[NewEvent]) -> Result<(), ConnectorError>;
}

/// The production sink: `axiom-events` transactional outbox, tenant-bound via `axiom-tenancy`.
#[derive(Debug, Clone)]
pub struct OutboxSink {
    db: TenantDb,
    ctx: TenantContext,
}

impl OutboxSink {
    /// `ctx` must come from a verified credential (see axiom-identity); the binding is enforced
    /// by `TenantDb::begin` and row-level security, not by this crate.
    pub fn new(db: TenantDb, ctx: TenantContext) -> Self {
        Self { db, ctx }
    }
}

#[async_trait]
impl EventSink for OutboxSink {
    async fn emit_batch(&self, events: &[NewEvent]) -> Result<(), ConnectorError> {
        if events.is_empty() {
            return Ok(());
        }
        let mut tx = self.db.begin(&self.ctx).await.map_err(|e| ConnectorError::Outbox(e.to_string()))?;
        for ev in events {
            axiom_events::enqueue(&mut tx, ev).await.map_err(|e| ConnectorError::Outbox(e.to_string()))?;
        }
        tx.commit().await.map_err(|e| ConnectorError::Outbox(e.to_string()))
    }
}

#[cfg(any(test, feature = "test-impls"))]
pub use memory::MemorySink;

#[cfg(any(test, feature = "test-impls"))]
mod memory {
    use std::sync::Mutex;

    use super::*;

    /// Test sink with the outbox's de-duplication semantics (unique idempotency key).
    #[derive(Debug, Default)]
    pub struct MemorySink {
        events: Mutex<Vec<NewEvent>>,
    }

    impl MemorySink {
        pub fn events(&self) -> Vec<NewEvent> {
            self.events.lock().unwrap_or_else(|p| p.into_inner()).clone()
        }
        pub fn of_type(&self, t: &str) -> Vec<NewEvent> {
            self.events().into_iter().filter(|e| e.event_type == t).collect()
        }
    }

    #[async_trait]
    impl EventSink for MemorySink {
        async fn emit_batch(&self, events: &[NewEvent]) -> Result<(), ConnectorError> {
            let mut all = self.events.lock().unwrap_or_else(|p| p.into_inner());
            for ev in events {
                if !all.iter().any(|e| e.idempotency_key == ev.idempotency_key) {
                    all.push(ev.clone());
                }
            }
            Ok(())
        }
    }
}

#[derive(Debug, Clone)]
pub struct SyncOptions {
    pub connection: ConnectionId,
    /// Unique per run (e.g. a UUIDv7 string).
    pub run_id: String,
    pub page_size: u32,
    pub max_pages: u64,
    pub drift_policy: DriftPolicy,
    /// Ask the connector for an independent count on full reads.
    pub reconcile: bool,
}

impl SyncOptions {
    pub fn new(connection: ConnectionId, run_id: impl Into<String>) -> Self {
        Self {
            connection,
            run_id: run_id.into(),
            page_size: 200,
            max_pages: 100_000,
            drift_policy: DriftPolicy::HaltOnBreaking,
            reconcile: true,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SyncReport {
    pub object: String,
    pub records: u64,
    pub deleted: u64,
    pub pages: u64,
    pub oversize: u64,
    pub watermark: Option<Watermark>,
    pub drift: Option<SchemaDrift>,
    pub schema_fingerprint: String,
    pub reconciliation: ReconciliationReport,
}

fn object_aggregate(tenant: &str, connector: &str, connection: &str, object: &str) -> uuid::Uuid {
    RecordKey { tenant, connector, connection, object, record_id: "", content_hash: "" }.aggregate_id()
}

/// Run one object of one connection for `tenant` (the tenant id string, used in keys; the
/// sink binds the database transaction to the same tenant).
pub async fn sync_object(
    connector: &dyn Connector,
    sink: &dyn EventSink,
    store: &dyn SyncStateStore,
    tenant: &str,
    opts: &SyncOptions,
    object: &str,
) -> Result<SyncReport, ConnectorError> {
    let cid = connector.connector_id().to_owned();
    let conn = opts.connection.as_str();
    let mut state = store.load(&cid, conn, object).await?.unwrap_or_else(|| SyncState::initial(&cid, conn, object));

    // 1. Discover the current schema and compare with the accepted one.
    let schema = connector.describe_object(object).await?;
    let fingerprint = schema.fingerprint();
    let mut drift_found = None;
    if let Some(prev) = &state.schema {
        let drift = detect_drift(prev, &schema);
        if !drift.is_empty() {
            let key = run_event_key(EVENT_SCHEMA_DRIFT, &cid, conn, object, &format!("{}->{fingerprint}", prev.fingerprint()));
            let ev = NewEvent {
                aggregate_type: "connector_object".into(),
                aggregate_id: object_aggregate(tenant, &cid, conn, object),
                event_type: EVENT_SCHEMA_DRIFT.into(),
                payload: json!({"connector": cid, "connection": conn, "object": object, "breaking": drift.is_breaking(), "drift": drift, "new_fingerprint": fingerprint}),
                idempotency_key: key,
            };
            sink.emit_batch(std::slice::from_ref(&ev)).await?;
            if drift.is_breaking() && opts.drift_policy == DriftPolicy::HaltOnBreaking {
                return Err(ConnectorError::Drift(format!(
                    "{object}: removed={:?} type_changed={} key_changed={}",
                    drift.removed,
                    drift.type_changed.len(),
                    drift.primary_key_changed
                )));
            }
            drift_found = Some(drift);
        }
    }

    // 2. Read every page since the watermark.
    let full_read = state.watermark.is_none();
    let mut guard = PageGuard::new(opts.max_pages);
    let mut page = None;
    let mut checksum = Checksum::default();
    let (mut records, mut deleted, mut oversize) = (0u64, 0u64, 0u64);
    let mut watermark = state.watermark.clone();
    loop {
        let req =
            ReadRequest { object: object.to_owned(), watermark: state.watermark.clone(), page: page.take(), page_size: opts.page_size };
        let result = connector.read_page(&req).await?;
        let mut batch = Vec::with_capacity(result.items.len());
        for rec in &result.items {
            let hash = content_hash(&rec.fields);
            let key = RecordKey { tenant, connector: &cid, connection: conn, object, record_id: &rec.id, content_hash: &hash };
            checksum.add(&rec.id, &hash);
            if let Some(w) = &rec.watermark {
                watermark = Some(Watermark::advance(watermark.as_ref(), w));
            }
            let mut payload = json!({
                "connector": cid,
                "connection": conn,
                "object": object,
                "record_id": rec.id,
                "source": axiom_contracts::SourceSystemRef { system: cid.clone(), object_type: object.to_owned(), external_id: rec.id.clone(), api_version: None },
                "content_hash": hash,
                "schema_fingerprint": fingerprint,
                "modified_at": rec.modified_at,
                "fields": rec.fields,
            });
            if serde_json::to_vec(&payload).map(|v| v.len()).unwrap_or(usize::MAX) > MAX_INLINE_PAYLOAD {
                // Too large for the outbox: consumers re-fetch by id; the hash still proves the version.
                payload["fields"] = serde_json::Value::Null;
                payload["oversize"] = json!(true);
                oversize += 1;
            }
            let (event_type, prefix) = if rec.deleted {
                deleted += 1;
                (EVENT_RECORD_DELETED, "d:")
            } else {
                records += 1;
                (EVENT_RECORD_UPSERTED, "")
            };
            batch.push(NewEvent {
                aggregate_type: "connector_record".into(),
                aggregate_id: key.aggregate_id(),
                event_type: event_type.into(),
                payload,
                idempotency_key: format!("{prefix}{}", key.idempotency_key()),
            });
        }
        sink.emit_batch(&batch).await?;
        if !guard.advance(result.next.as_ref())? {
            break;
        }
        page = result.next;
    }

    // 3. Reconcile (full reads only: an incremental window has no independent total).
    let source_count = if full_read && opts.reconcile { connector.count(object).await? } else { None };
    let reconciliation = ReconciliationReport::new(object, None, source_count, &checksum);

    // 4. Checkpoint: emit, then persist.
    let report = SyncReport {
        object: object.to_owned(),
        records,
        deleted,
        pages: guard.pages(),
        oversize,
        watermark: watermark.clone(),
        drift: drift_found,
        schema_fingerprint: fingerprint,
        reconciliation,
    };
    let done = NewEvent {
        aggregate_type: "connector_object".into(),
        aggregate_id: object_aggregate(tenant, &cid, conn, object),
        event_type: EVENT_SYNC_COMPLETED.into(),
        payload: json!({"connector": cid, "connection": conn, "run_id": opts.run_id, "report": report}),
        idempotency_key: run_event_key(EVENT_SYNC_COMPLETED, &cid, conn, object, &opts.run_id),
    };
    sink.emit_batch(std::slice::from_ref(&done)).await?;
    state.watermark = watermark;
    state.schema = Some(schema);
    state.last_run_id = Some(opts.run_id.clone());
    state.updated_at = Some(chrono::Utc::now());
    store.save(&state).await?;
    Ok(report)
}
