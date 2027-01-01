//! Resumable incremental sync of one APPROVED mapping into the ontology.
//!
//! [`sync_page`] processes ONE page per transaction and checkpoints in `axiom.di_sync_cursors`:
//! the committed watermark, the in-flight run id, the vendor page token, the pending watermark
//! and running counts. A crash or a failed page leaves the checkpoint at the last committed page,
//! so the next call resumes there (recovery) without re-reading committed pages; the committed
//! watermark moves only when the last page of a run commits. Rate limits: the connector's HTTP
//! client already retries with capped backoff and honours `Retry-After`; a `RateLimited` error
//! that still surfaces is recorded with its wait, and pages are deferred until it passes.
//!
//! Per record: the mapping is applied ([`axiom_dataintel::materialise`]); unchanged content (same
//! hash in the record ledger) is a no-op (idempotent re-reads, overlapping pages, re-runs);
//! changed content upserts the ontology object keyed by its source identity and appends one
//! provenance row per property; a vendor tombstone retires the object (valid_to set: soft delete,
//! history and lineage kept) and a later re-appearance revives it.

use axiom_connector_sdk::ConnectorError;
use axiom_connector_sdk::connector::{Connector, ReadRequest};
use axiom_connector_sdk::incremental::Watermark;
use axiom_connector_sdk::pagination::PageToken;
use axiom_dataintel::discovery::shown;
use axiom_dataintel::health::{ConnectionTest, error_class};
use axiom_dataintel::materialise::{Materialised, ObjectDraft, SyncContext, materialise};
use axiom_events::{NewEvent, enqueue};
use axiom_ontology::model::OntologyDefinition;
use axiom_ontology_store_pg::store::{self as ostore, ObjectInput};
use axiom_tenancy::{BoundPrincipal, TenantContext, TenantDb, TenantTx};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::Row;
use uuid::Uuid;

use crate::mappings::{self, MappingRow};
use crate::{StoreError, discovery, json_err};

pub const EVENT_SYNC_COMPLETED: &str = "dataintel.sync.completed";
/// Most rejected-record samples kept per run.
pub const MAX_SAMPLES: usize = 20;

#[derive(Debug, Clone, Copy)]
pub struct SyncOptions {
    pub page_size: u32,
    /// Mark materialised objects synthetic (fixtures / demos).
    pub synthetic: bool,
}

impl Default for SyncOptions {
    fn default() -> Self {
        Self { page_size: 200, synthetic: false }
    }
}

/// Every field defaults, so a reset checkpoint (`run_counts = '{}'`) reads back as zero counts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SyncCounts {
    pub pages: u64,
    pub read: u64,
    pub created: u64,
    pub updated: u64,
    pub unchanged: u64,
    pub retired: u64,
    pub revived: u64,
    pub tombstones_unknown: u64,
    pub rejected: u64,
    pub invalid_values: u64,
    pub resumed: u64,
    pub rejected_samples: Vec<String>,
}

impl SyncCounts {
    fn reject(&mut self, sample: String) {
        self.rejected += 1;
        if self.rejected_samples.len() < MAX_SAMPLES {
            self.rejected_samples.push(sample);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RunSummary {
    pub run_id: Uuid,
    pub mapping_id: Uuid,
    pub mapping_version: i32,
    pub counts: SyncCounts,
    pub watermark_before: Option<Watermark>,
    pub watermark_after: Option<Watermark>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub enum PageOutcome {
    /// A page committed; more pages remain in this run.
    More { run_id: Uuid, counts: SyncCounts },
    /// The run's last page committed and the watermark advanced.
    Finished(RunSummary),
    /// The page failed; the checkpoint is unchanged and the next call resumes from it.
    Failed { run_id: Uuid, error_class: String, retry_after_seconds: Option<u64> },
    /// The vendor asked us to wait; nothing was read.
    Deferred { until: DateTime<Utc> },
}

#[derive(Debug, Clone)]
struct Cursor {
    watermark: Option<Watermark>,
    run_id: Option<Uuid>,
    run_mapping_id: Option<Uuid>,
    run_started_at: Option<DateTime<Utc>>,
    page_token: Option<PageToken>,
    pending_watermark: Option<Watermark>,
    counts: SyncCounts,
    retry_after_until: Option<DateTime<Utc>>,
}

fn from_json<T: serde::de::DeserializeOwned>(v: Option<Value>) -> Result<Option<T>, StoreError> {
    v.map(|v| serde_json::from_value(v).map_err(json_err)).transpose()
}

fn to_json<T: Serialize>(v: &Option<T>) -> Result<Option<Value>, StoreError> {
    v.as_ref().map(|v| serde_json::to_value(v).map_err(json_err)).transpose()
}

async fn load_cursor(tx: &mut TenantTx, key: &str) -> Result<Cursor, StoreError> {
    sqlx::query("INSERT INTO axiom.di_sync_cursors (mapping_key) VALUES ($1) ON CONFLICT (tenant_id, mapping_key) DO NOTHING")
        .bind(key)
        .execute(tx.conn())
        .await?;
    let r = sqlx::query(
        "SELECT watermark, run_id, run_mapping_id, run_started_at, page_token, pending_watermark, run_counts, retry_after_until
           FROM axiom.di_sync_cursors WHERE mapping_key = $1 FOR UPDATE",
    )
    .bind(key)
    .fetch_one(tx.conn())
    .await?;
    Ok(Cursor {
        watermark: from_json(r.try_get("watermark")?)?,
        run_id: r.try_get("run_id")?,
        run_mapping_id: r.try_get("run_mapping_id")?,
        run_started_at: r.try_get("run_started_at")?,
        page_token: from_json(r.try_get("page_token")?)?,
        pending_watermark: from_json(r.try_get("pending_watermark")?)?,
        counts: from_json(r.try_get("run_counts")?)?.unwrap_or_default(),
        retry_after_until: r.try_get("retry_after_until")?,
    })
}

/// The committed checkpoint of a mapping key (for status pages and tests).
pub async fn cursor_json(tx: &mut TenantTx, key: &str) -> Result<Option<Value>, StoreError> {
    let r = sqlx::query(
        "SELECT watermark, run_id, page_token, pending_watermark, run_counts, last_run_id, last_success_at, last_error, retry_after_until,
                consecutive_failures, updated_at FROM axiom.di_sync_cursors WHERE mapping_key = $1",
    )
    .bind(key)
    .fetch_optional(tx.conn())
    .await?;
    r.map(|r| -> Result<Value, StoreError> {
        Ok(json!({"watermark": r.try_get::<Option<Value>, _>("watermark")?, "run_id": r.try_get::<Option<Uuid>, _>("run_id")?,
                  "page_token": r.try_get::<Option<Value>, _>("page_token")?, "pending_watermark": r.try_get::<Option<Value>, _>("pending_watermark")?,
                  "run_counts": r.try_get::<Value, _>("run_counts")?, "last_run_id": r.try_get::<Option<Uuid>, _>("last_run_id")?,
                  "last_success_at": r.try_get::<Option<DateTime<Utc>>, _>("last_success_at")?, "last_error": r.try_get::<Option<String>, _>("last_error")?,
                  "retry_after_until": r.try_get::<Option<DateTime<Utc>>, _>("retry_after_until")?,
                  "consecutive_failures": r.try_get::<i32, _>("consecutive_failures")?, "updated_at": r.try_get::<DateTime<Utc>, _>("updated_at")?}))
    })
    .transpose()
}

async fn save_checkpoint(tx: &mut TenantTx, key: &str, c: &Cursor) -> Result<(), StoreError> {
    sqlx::query(
        "UPDATE axiom.di_sync_cursors SET run_id = $2, run_mapping_id = $3, run_started_at = $4, page_token = $5, pending_watermark = $6,
                run_counts = $7, updated_at = now() WHERE mapping_key = $1",
    )
    .bind(key)
    .bind(c.run_id)
    .bind(c.run_mapping_id)
    .bind(c.run_started_at)
    .bind(to_json(&c.page_token)?)
    .bind(to_json(&c.pending_watermark)?)
    .bind(serde_json::to_value(&c.counts).map_err(json_err)?)
    .execute(tx.conn())
    .await?;
    Ok(())
}

async fn health_row(
    tx: &mut TenantTx,
    m: &MappingRow,
    ok: bool,
    class: Option<String>,
    retry: Option<u64>,
    actor: &str,
) -> Result<(), StoreError> {
    let t =
        ConnectionTest { ok, latency_ms: 0, objects_visible: None, error_class: class, retry_after_seconds: retry, tested_at: Utc::now() };
    discovery::record_test(tx, &m.connector_id, &m.connection, "sync", &t, actor).await
}

/// Process one page of the active (highest approved) version of mapping `key`.
pub async fn sync_page(tx: &mut TenantTx, c: &dyn Connector, key: &str, opts: SyncOptions, actor: &str) -> Result<PageOutcome, StoreError> {
    let m = mappings::active(tx, key).await?.ok_or_else(|| {
        StoreError::Forbidden("mapping has no approved version: draft, in-review, rejected and blocked mappings never materialise".into())
    })?;
    if c.connector_id() != m.connector_id {
        return Err(StoreError::Invalid("connector does not match the mapping".into()));
    }
    let (ver, def) = ostore::published(tx.conn()).await?.ok_or_else(|| StoreError::Invalid("no published ontology".into()))?;
    let mut cur = load_cursor(tx, key).await?;
    let now = Utc::now();
    if let Some(until) = cur.retry_after_until
        && until > now
    {
        return Ok(PageOutcome::Deferred { until });
    }
    if cur.run_id.is_none() || cur.run_mapping_id != Some(m.id) {
        // New run (or the approved version changed mid-run: restart from the committed watermark).
        cur.run_id = Some(Uuid::now_v7());
        cur.run_mapping_id = Some(m.id);
        cur.run_started_at = Some(now);
        cur.page_token = None;
        cur.pending_watermark = cur.watermark.clone();
        cur.counts = SyncCounts::default();
    } else {
        cur.counts.resumed += 1;
    }
    let run_id = cur.run_id.unwrap_or_else(Uuid::now_v7);
    let req = ReadRequest {
        object: m.source_object.clone(),
        watermark: cur.watermark.clone(),
        page: cur.page_token.clone(),
        page_size: opts.page_size.clamp(1, 10_000),
    };
    let page = match c.read_page(&req).await {
        Ok(p) => p,
        Err(e) => return fail(tx, &m, key, &mut cur, run_id, &e, actor).await,
    };
    let cx = SyncContext { run_id, fetched_at: now, mapping_key: m.mapping_key.clone(), mapping_version: m.version };
    cur.counts.pages += 1;
    for rec in &page.items {
        cur.counts.read += 1;
        if let Some(w) = &rec.watermark {
            cur.pending_watermark = Some(Watermark::advance(cur.pending_watermark.as_ref(), w));
        }
        match materialise(&m.spec, rec, &cx) {
            Err(e) => cur.counts.reject(format!("record {}: {e}", shown(&rec.id))),
            Ok(Materialised::Tombstone { record_id }) => retire(tx, &m, &record_id, run_id, &mut cur.counts).await?,
            Ok(Materialised::Upsert(d)) => upsert(tx, &m, &def, ver, &d, run_id, opts, &mut cur.counts).await?,
        }
    }
    cur.page_token = page.next.clone();
    if page.next.is_some() {
        save_checkpoint(tx, key, &cur).await?;
        return Ok(PageOutcome::More { run_id, counts: cur.counts });
    }
    // Last page: finish the run.
    let summary = RunSummary {
        run_id,
        mapping_id: m.id,
        mapping_version: m.version,
        counts: cur.counts.clone(),
        watermark_before: cur.watermark.clone(),
        watermark_after: cur.pending_watermark.clone(),
    };
    sqlx::query(
        "UPDATE axiom.di_sync_cursors SET watermark = $2, run_id = NULL, run_mapping_id = NULL, run_started_at = NULL, page_token = NULL,
                pending_watermark = NULL, run_counts = '{}'::jsonb, last_run_id = $3, last_success_at = now(), last_error = NULL,
                retry_after_until = NULL, consecutive_failures = 0, updated_at = now() WHERE mapping_key = $1",
    )
    .bind(key)
    .bind(to_json(&summary.watermark_after)?)
    .bind(run_id)
    .execute(tx.conn())
    .await?;
    sqlx::query(
        "INSERT INTO axiom.di_sync_runs (id, mapping_id, mapping_key, mapping_version, status, counts, watermark_before, watermark_after, started_at, finished_by)
         VALUES ($1, $2, $3, $4, 'succeeded', $5, $6, $7, $8, $9)",
    )
    .bind(run_id)
    .bind(m.id)
    .bind(&m.mapping_key)
    .bind(m.version)
    .bind(serde_json::to_value(&summary.counts).map_err(json_err)?)
    .bind(to_json(&summary.watermark_before)?)
    .bind(to_json(&summary.watermark_after)?)
    .bind(cur.run_started_at.unwrap_or(now))
    .bind(actor)
    .execute(tx.conn())
    .await?;
    health_row(tx, &m, true, None, None, actor).await?;
    enqueue(
        tx,
        &NewEvent {
            aggregate_type: "data_mapping".into(),
            aggregate_id: m.id,
            event_type: EVENT_SYNC_COMPLETED.into(),
            payload: json!({"run_id": run_id, "mapping_key": m.mapping_key, "mapping_version": m.version, "counts": summary.counts}),
            idempotency_key: format!("di-sync-{run_id}"),
        },
    )
    .await?;
    Ok(PageOutcome::Finished(summary))
}

async fn fail(
    tx: &mut TenantTx,
    m: &MappingRow,
    key: &str,
    cur: &mut Cursor,
    run_id: Uuid,
    e: &ConnectorError,
    actor: &str,
) -> Result<PageOutcome, StoreError> {
    let class = error_class(e).to_string();
    let retry = match e {
        ConnectorError::RateLimited { retry_after } => retry_after.map(|d| d.as_secs().max(1)),
        _ => None,
    };
    // Keep the checkpoint exactly at the last committed page.
    save_checkpoint(tx, key, cur).await?;
    sqlx::query(
        "UPDATE axiom.di_sync_cursors SET last_error = $2, consecutive_failures = consecutive_failures + 1,
                retry_after_until = CASE WHEN $3::bigint IS NULL THEN NULL ELSE now() + make_interval(secs => $3::bigint) END,
                updated_at = now() WHERE mapping_key = $1",
    )
    .bind(key)
    .bind(&class)
    .bind(retry.map(|s| i64::try_from(s).unwrap_or(i64::MAX)))
    .execute(tx.conn())
    .await?;
    health_row(tx, m, false, Some(class.clone()), retry, actor).await?;
    Ok(PageOutcome::Failed { run_id, error_class: class, retry_after_seconds: retry })
}

async fn retire(tx: &mut TenantTx, m: &MappingRow, record_id: &str, run_id: Uuid, counts: &mut SyncCounts) -> Result<(), StoreError> {
    let r = sqlx::query("SELECT entity_id, deleted_at FROM axiom.di_record_ledger WHERE mapping_key = $1 AND record_id = $2")
        .bind(&m.mapping_key)
        .bind(record_id)
        .fetch_optional(tx.conn())
        .await?;
    let Some(r) = r else {
        counts.tombstones_unknown += 1;
        return Ok(());
    };
    let entity: Uuid = r.try_get("entity_id")?;
    let deleted: Option<DateTime<Utc>> = r.try_get("deleted_at")?;
    if deleted.is_some() {
        counts.unchanged += 1;
        return Ok(());
    }
    sqlx::query(
        "UPDATE axiom.entities SET valid_to = now(), version = version + 1, updated_at = now(),
                provenance = provenance || jsonb_build_object('retired_by_sync_run', $2::text, 'retired_reason', 'source_deleted')
          WHERE id = $1 AND valid_to IS NULL",
    )
    .bind(entity)
    .bind(run_id.to_string())
    .execute(tx.conn())
    .await?;
    sqlx::query("UPDATE axiom.di_record_ledger SET deleted_at = now(), last_run_id = $3 WHERE mapping_key = $1 AND record_id = $2")
        .bind(&m.mapping_key)
        .bind(record_id)
        .bind(run_id)
        .execute(tx.conn())
        .await?;
    counts.retired += 1;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn upsert(
    tx: &mut TenantTx,
    m: &MappingRow,
    def: &OntologyDefinition,
    ver: i32,
    d: &ObjectDraft,
    run_id: Uuid,
    opts: SyncOptions,
    counts: &mut SyncCounts,
) -> Result<(), StoreError> {
    counts.invalid_values += d.invalid.len() as u64;
    let prev = sqlx::query("SELECT content_sha256, deleted_at FROM axiom.di_record_ledger WHERE mapping_key = $1 AND record_id = $2")
        .bind(&m.mapping_key)
        .bind(&d.record_id)
        .fetch_optional(tx.conn())
        .await?;
    let (existed, was_deleted, same) = match &prev {
        Some(r) => {
            let sha: String = r.try_get("content_sha256")?;
            let del: Option<DateTime<Utc>> = r.try_get("deleted_at")?;
            (true, del.is_some(), sha == d.content_sha256)
        }
        None => (false, false, false),
    };
    if existed && same && !was_deleted {
        counts.unchanged += 1;
        return Ok(());
    }
    let input = ObjectInput {
        object_type: m.target_type.clone(),
        source_system: m.connector_id.clone(),
        source_object: format!("{}/{}", m.connection, m.source_object),
        source_id: d.record_id.clone(),
        properties: d.properties.clone(),
        classification: None,
        extra_markings: vec![],
        owner: None,
        valid_from: None,
        valid_to: None,
        evidence_id: None,
        synthetic: opts.synthetic,
    };
    let entity = match ostore::upsert_object(tx.conn(), def, ver, &input).await {
        Ok(id) => id,
        Err(axiom_ontology::OntologyError::Invalid(issues)) => {
            let what: Vec<String> = issues.iter().map(|i| i.message.clone()).collect();
            counts.reject(format!("record {}: ontology validation failed ({})", shown(&d.record_id), what.join(", ")));
            return Ok(());
        }
        Err(e) => return Err(e.into()),
    };
    for p in &d.provenance {
        sqlx::query(
            "INSERT INTO axiom.di_property_provenance (entity_id, property, sync_run_id, connector_id, connection, source_object, record_id,
                 source_field, transform, mapping_key, mapping_version, value_sha256, fetched_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
             ON CONFLICT (tenant_id, entity_id, property, sync_run_id) DO NOTHING",
        )
        .bind(entity)
        .bind(&p.property)
        .bind(p.sync_run_id)
        .bind(&p.connector)
        .bind(&p.connection)
        .bind(&p.object)
        .bind(&p.record_id)
        .bind(&p.field)
        .bind(&p.transform)
        .bind(&p.mapping_key)
        .bind(p.mapping_version)
        .bind(&p.value_sha256)
        .bind(p.fetched_at)
        .execute(tx.conn())
        .await?;
    }
    sqlx::query(
        "INSERT INTO axiom.di_record_ledger (mapping_key, record_id, entity_id, content_sha256, record_key, first_run_id, last_run_id, fetched_at)
         VALUES ($1, $2, $3, $4, $5, $6, $6, now())
         ON CONFLICT (tenant_id, mapping_key, record_id) DO UPDATE
            SET content_sha256 = EXCLUDED.content_sha256, record_key = EXCLUDED.record_key, last_run_id = EXCLUDED.last_run_id,
                fetched_at = EXCLUDED.fetched_at, deleted_at = NULL",
    )
    .bind(&m.mapping_key)
    .bind(&d.record_id)
    .bind(entity)
    .bind(&d.content_sha256)
    .bind(&d.key)
    .bind(run_id)
    .execute(tx.conn())
    .await?;
    if !existed {
        counts.created += 1;
    } else if was_deleted {
        counts.revived += 1;
    } else {
        counts.updated += 1;
    }
    Ok(())
}

/// Run pages until the run finishes, fails, is deferred or `max_pages` pages were processed; one
/// tenant-bound transaction per page (each page commits its checkpoint).
pub async fn sync_all(
    db: &TenantDb,
    ctx: &TenantContext,
    principal: &BoundPrincipal,
    c: &dyn Connector,
    key: &str,
    opts: SyncOptions,
    max_pages: u32,
) -> Result<PageOutcome, StoreError> {
    let mut last = None;
    for _ in 0..max_pages.max(1) {
        let mut tx = db.begin_as(ctx, principal).await.map_err(|e| StoreError::Database(e.to_string()))?;
        let out = sync_page(&mut tx, c, key, opts, ctx.actor_id()).await;
        match out {
            Ok(o) => {
                tx.commit().await.map_err(|e| StoreError::Database(e.to_string()))?;
                let more = matches!(o, PageOutcome::More { .. });
                last = Some(o);
                if !more {
                    break;
                }
            }
            Err(e) => {
                let _ = tx.rollback().await;
                return Err(e);
            }
        }
    }
    last.ok_or_else(|| StoreError::Database("no page processed".into()))
}

/// Finished runs of a mapping key, newest first.
pub async fn runs(tx: &mut TenantTx, key: &str, limit: i64) -> Result<Vec<Value>, StoreError> {
    let rows = sqlx::query(
        "SELECT id, mapping_version, status, counts, watermark_before, watermark_after, started_at, finished_at
           FROM axiom.di_sync_runs WHERE mapping_key = $1 ORDER BY finished_at DESC LIMIT $2",
    )
    .bind(key)
    .bind(limit.clamp(1, 500))
    .fetch_all(tx.conn())
    .await?;
    rows.iter()
        .map(|r| -> Result<Value, StoreError> {
            Ok(json!({"run_id": r.try_get::<Uuid, _>("id")?, "mapping_version": r.try_get::<i32, _>("mapping_version")?,
                      "status": r.try_get::<String, _>("status")?, "counts": r.try_get::<Value, _>("counts")?,
                      "watermark_before": r.try_get::<Option<Value>, _>("watermark_before")?,
                      "watermark_after": r.try_get::<Option<Value>, _>("watermark_after")?,
                      "started_at": r.try_get::<DateTime<Utc>, _>("started_at")?, "finished_at": r.try_get::<DateTime<Utc>, _>("finished_at")?}))
        })
        .collect()
}
