//! Data-quality measurements, reconciliation reports, provenance reads and the feed.

use axiom_connector_sdk::connector::{Connector, ReadRequest, Record};
use axiom_dataintel::contract_shim::DqMetric;
use axiom_dataintel::dq::{DqThresholds, measure};
use axiom_dataintel::mapping::apply_all;
use axiom_dataintel::reconcile::{MAX_DIFFS, ReconReport, SourceRow, TargetRow, reconcile};
use axiom_tenancy::TenantTx;
use chrono::{DateTime, Utc};
use serde_json::{Map, Value, json};
use sqlx::Row;
use uuid::Uuid;

use crate::mappings::{self, MappingRow};
use crate::{StoreError, json_err};

/// Most pages a full read follows.
pub const MAX_PAGES: u32 = 10_000;

/// Full read-only read of one object (no watermark), following the vendor's pages.
pub async fn read_all(c: &dyn Connector, object: &str, page_size: u32) -> Result<Vec<Record>, StoreError> {
    let mut out = Vec::new();
    let mut page = None;
    for _ in 0..MAX_PAGES {
        let p = c
            .read_page(&ReadRequest {
                object: object.to_string(),
                watermark: None,
                page: page.take(),
                page_size: page_size.clamp(1, 10_000),
            })
            .await
            .map_err(|e| StoreError::Connector(axiom_dataintel::health::error_class(&e).to_string()))?;
        out.extend(p.items);
        match p.next {
            Some(n) => page = Some(n),
            None => return Ok(out),
        }
    }
    Err(StoreError::Connector(format!("more than {MAX_PAGES} pages")))
}

async fn active(tx: &mut TenantTx, c: &dyn Connector, key: &str) -> Result<MappingRow, StoreError> {
    let m = mappings::active(tx, key).await?.ok_or_else(|| StoreError::Forbidden("mapping has no approved version".into()))?;
    if c.connector_id() != m.connector_id {
        return Err(StoreError::Invalid("connector does not match the mapping".into()));
    }
    Ok(m)
}

/// Measure DQ of the mapping's source object now and store the metrics.
pub async fn measure_dq(
    tx: &mut TenantTx,
    c: &dyn Connector,
    key: &str,
    th: &DqThresholds,
    actor: &str,
) -> Result<Vec<DqMetric>, StoreError> {
    th.validate().map_err(StoreError::Invalid)?;
    let m = active(tx, c, key).await?;
    let records = read_all(c, &m.source_object, 500).await?;
    let metrics = measure(&m.spec, &records, Utc::now(), th);
    let measurement = Uuid::now_v7();
    for x in &metrics {
        sqlx::query(
            "INSERT INTO axiom.di_dq_metrics (measurement_id, mapping_key, source_object, field, kind, value, threshold, breached, sample_size, note, measured_by)
             VALUES ($1, $2, $3, $4, $5, $6::numeric, $7::numeric, $8, $9, $10, $11)",
        )
        .bind(measurement)
        .bind(&m.mapping_key)
        .bind(&x.object)
        .bind(&x.field)
        .bind(x.kind.as_str())
        .bind(x.value.map(|v| v.to_string()))
        .bind(x.threshold.to_string())
        .bind(x.breached)
        .bind(i64::try_from(x.sample_size).unwrap_or(i64::MAX))
        .bind(&x.note)
        .bind(actor)
        .execute(tx.conn())
        .await?;
    }
    Ok(metrics)
}

/// The latest measurement of a mapping key.
pub async fn latest_dq(tx: &mut TenantTx, key: &str) -> Result<Vec<Value>, StoreError> {
    let rows = sqlx::query(
        "SELECT field, kind, value::text AS value, threshold::text AS threshold, breached, sample_size, note, measured_at FROM axiom.di_dq_metrics
          WHERE mapping_key = $1 AND measurement_id = (SELECT measurement_id FROM axiom.di_dq_metrics WHERE mapping_key = $1 ORDER BY measured_at DESC, id DESC LIMIT 1)
          ORDER BY kind, field",
    )
    .bind(key)
    .fetch_all(tx.conn())
    .await?;
    rows.iter()
        .map(|r| -> Result<Value, StoreError> {
            Ok(json!({"field": r.try_get::<Option<String>, _>("field")?, "kind": r.try_get::<String, _>("kind")?,
                      "value": r.try_get::<Option<String>, _>("value")?, "threshold": r.try_get::<String, _>("threshold")?,
                      "breached": r.try_get::<bool, _>("breached")?, "sample_size": r.try_get::<i64, _>("sample_size")?,
                      "note": r.try_get::<Option<String>, _>("note")?, "measured_at": r.try_get::<DateTime<Utc>, _>("measured_at")?}))
        })
        .collect()
}

/// Reconcile the mapping's source (fresh full read) against its materialised objects; store the report.
pub async fn reconcile_mapping(tx: &mut TenantTx, c: &dyn Connector, key: &str, actor: &str) -> Result<ReconReport, StoreError> {
    let m = active(tx, c, key).await?;
    let records = read_all(c, &m.source_object, 500).await?;
    let source: Vec<SourceRow> = records
        .iter()
        .filter(|r| !r.deleted && r.object == m.source_object)
        .map(|r| SourceRow { record_id: r.id.clone(), properties: apply_all(&m.spec, &r.fields).0 })
        .collect();
    let rows = sqlx::query(
        "SELECT l.record_id, l.entity_id, e.properties, (e.valid_to IS NOT NULL OR l.deleted_at IS NOT NULL) AS retired
           FROM axiom.di_record_ledger l JOIN axiom.entities e ON e.tenant_id = l.tenant_id AND e.id = l.entity_id
          WHERE l.mapping_key = $1",
    )
    .bind(key)
    .fetch_all(tx.conn())
    .await?;
    let mut target = Vec::with_capacity(rows.len());
    for r in &rows {
        let props: Value = r.try_get("properties")?;
        target.push(TargetRow {
            record_id: r.try_get("record_id")?,
            entity_id: r.try_get("entity_id")?,
            properties: props.as_object().cloned().unwrap_or_else(Map::new),
            retired: r.try_get("retired")?,
        });
    }
    let report = reconcile(&source, &target, MAX_DIFFS);
    sqlx::query(
        "INSERT INTO axiom.di_recon_reports (mapping_key, mapping_version, in_sync, report, created_by) VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(key)
    .bind(m.version)
    .bind(report.in_sync)
    .bind(serde_json::to_value(&report).map_err(json_err)?)
    .bind(actor)
    .execute(tx.conn())
    .await?;
    Ok(report)
}

/// Reconciliation reports of a key, newest first.
pub async fn recon_reports(tx: &mut TenantTx, key: &str, limit: i64) -> Result<Vec<Value>, StoreError> {
    let rows = sqlx::query(
        "SELECT id, mapping_version, in_sync, report, created_by, created_at FROM axiom.di_recon_reports WHERE mapping_key = $1 ORDER BY created_at DESC LIMIT $2",
    )
    .bind(key)
    .bind(limit.clamp(1, 200))
    .fetch_all(tx.conn())
    .await?;
    rows.iter()
        .map(|r| -> Result<Value, StoreError> {
            Ok(json!({"id": r.try_get::<Uuid, _>("id")?, "mapping_version": r.try_get::<i32, _>("mapping_version")?,
                      "in_sync": r.try_get::<bool, _>("in_sync")?, "report": r.try_get::<Value, _>("report")?,
                      "created_by": r.try_get::<String, _>("created_by")?, "created_at": r.try_get::<DateTime<Utc>, _>("created_at")?}))
        })
        .collect()
}

/// Field-level provenance of an entity: every row (lineage, newest first).
pub async fn provenance(tx: &mut TenantTx, entity: Uuid) -> Result<Vec<Value>, StoreError> {
    let rows = sqlx::query(
        "SELECT property, sync_run_id, connector_id, connection, source_object, record_id, source_field, transform, mapping_key, mapping_version,
                value_sha256, fetched_at, recorded_at
           FROM axiom.di_property_provenance WHERE entity_id = $1 ORDER BY recorded_at DESC, property",
    )
    .bind(entity)
    .fetch_all(tx.conn())
    .await?;
    rows.iter()
        .map(|r| -> Result<Value, StoreError> {
            Ok(json!({"property": r.try_get::<String, _>("property")?, "sync_run_id": r.try_get::<Uuid, _>("sync_run_id")?,
                      "connector": r.try_get::<String, _>("connector_id")?, "connection": r.try_get::<String, _>("connection")?,
                      "object": r.try_get::<String, _>("source_object")?, "record_id": r.try_get::<String, _>("record_id")?,
                      "field": r.try_get::<String, _>("source_field")?, "transform": r.try_get::<String, _>("transform")?,
                      "mapping_key": r.try_get::<String, _>("mapping_key")?, "mapping_version": r.try_get::<i32, _>("mapping_version")?,
                      "value_sha256": r.try_get::<String, _>("value_sha256")?, "fetched_at": r.try_get::<DateTime<Utc>, _>("fetched_at")?,
                      "recorded_at": r.try_get::<DateTime<Utc>, _>("recorded_at")?}))
        })
        .collect()
}

/// Feed items: latest DQ breaches per mapping, blocked mappings, breaking drift, the identity
/// review queue and failing syncs. Every item is a FACT with references, newest first.
pub async fn feed(tx: &mut TenantTx) -> Result<Vec<Value>, StoreError> {
    let mut items = Vec::new();
    let rows = sqlx::query(
        "SELECT DISTINCT ON (d.mapping_key, d.kind, coalesce(d.field, '')) d.id, d.mapping_key, d.kind, d.field, d.value::text AS value, d.threshold::text AS threshold, d.measured_at
           FROM axiom.di_dq_metrics d
          WHERE d.measurement_id = (SELECT x.measurement_id FROM axiom.di_dq_metrics x WHERE x.mapping_key = d.mapping_key ORDER BY x.measured_at DESC, x.id DESC LIMIT 1)
            AND d.breached
          ORDER BY d.mapping_key, d.kind, coalesce(d.field, ''), d.measured_at DESC",
    )
    .fetch_all(tx.conn())
    .await?;
    for r in &rows {
        items.push(
            json!({"id": format!("dq_{}", r.try_get::<Uuid, _>("id")?), "kind": "task", "rule": "data_quality_threshold", "label": "FACT",
            "mapping_key": r.try_get::<String, _>("mapping_key")?, "metric": r.try_get::<String, _>("kind")?,
            "field": r.try_get::<Option<String>, _>("field")?, "value": r.try_get::<Option<String>, _>("value")?,
            "threshold": r.try_get::<String, _>("threshold")?, "at": r.try_get::<DateTime<Utc>, _>("measured_at")?}),
        );
    }
    let rows = sqlx::query(
        "SELECT id, mapping_key, version, blocked_reason, blocked_at FROM axiom.di_mappings WHERE status = 'blocked' ORDER BY blocked_at DESC LIMIT 100",
    )
    .fetch_all(tx.conn())
    .await?;
    for r in &rows {
        items.push(json!({"id": format!("blocked_{}", r.try_get::<Uuid, _>("id")?), "kind": "task", "rule": "mapping_blocked_by_drift", "label": "FACT",
            "mapping_key": r.try_get::<String, _>("mapping_key")?, "version": r.try_get::<i32, _>("version")?,
            "reason": r.try_get::<Option<String>, _>("blocked_reason")?, "at": r.try_get::<Option<DateTime<Utc>>, _>("blocked_at")?}));
    }
    let rows = sqlx::query(
        "SELECT id, connector_id, connection, object, change, detected_at FROM axiom.di_drift_events WHERE breaking ORDER BY detected_at DESC LIMIT 100",
    )
    .fetch_all(tx.conn())
    .await?;
    for r in &rows {
        items.push(json!({"id": format!("drift_{}", r.try_get::<Uuid, _>("id")?), "kind": "signal", "rule": "breaking_schema_drift", "label": "FACT",
            "connector": r.try_get::<String, _>("connector_id")?, "connection": r.try_get::<String, _>("connection")?,
            "object": r.try_get::<String, _>("object")?, "change": r.try_get::<String, _>("change")?, "at": r.try_get::<DateTime<Utc>, _>("detected_at")?}));
    }
    let review: i64 =
        sqlx::query_scalar("SELECT count(*) FROM axiom.di_identity_links WHERE status = 'review'").fetch_one(tx.conn()).await?;
    if review > 0 {
        items.push(json!({"id": "identity_review_queue", "kind": "task", "rule": "identity_review_queue", "label": "FACT", "count": review, "at": Utc::now()}));
    }
    let rows = sqlx::query(
        "SELECT mapping_key, last_error, consecutive_failures, updated_at FROM axiom.di_sync_cursors WHERE consecutive_failures > 0 ORDER BY updated_at DESC LIMIT 100",
    )
    .fetch_all(tx.conn())
    .await?;
    for r in &rows {
        let key: String = r.try_get("mapping_key")?;
        items.push(json!({"id": format!("sync_{key}"), "kind": "signal", "rule": "sync_failing", "label": "FACT", "mapping_key": key,
            "error_class": r.try_get::<Option<String>, _>("last_error")?, "consecutive_failures": r.try_get::<i32, _>("consecutive_failures")?,
            "at": r.try_get::<DateTime<Utc>, _>("updated_at")?}));
    }
    items.sort_by(|a, b| b["at"].as_str().cmp(&a["at"].as_str()));
    Ok(items)
}
