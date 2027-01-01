//! Discovery persistence: versioned snapshots, drift events, relationship proposals, blocking of
//! approved mappings a breaking drift affects, connector capability versions, connection tests
//! (health history), and credential references.

use axiom_cloud::SecretProvider;
use axiom_connector_sdk::connector::Connector;
use axiom_dataintel::contract_shim::SchemaDriftEvent;
use axiom_dataintel::discovery::{DiscoveredSchema, discover, drift};
use axiom_dataintel::health::{Capabilities, ConnectionTest, HealthState, fold_health, test_connection};
use axiom_dataintel::ident::{connection_ok, connector_id_ok};
use axiom_dataintel::mapping::MappingSpec;
use axiom_dataintel::relationships::{cardinality_str, propose};
use axiom_events::{NewEvent, enqueue};
use axiom_tenancy::TenantTx;
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::{Value, json};
use sqlx::Row;
use uuid::Uuid;

use crate::{StoreError, json_err};

pub const EVENT_DRIFT: &str = "dataintel.schema.drift_detected";
pub const EVENT_BLOCKED: &str = "dataintel.mapping.blocked";

/// A stored snapshot (without its schema body).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SnapshotRow {
    pub id: Uuid,
    pub connector_id: String,
    pub connection: String,
    pub version: i32,
    pub fingerprint: String,
    pub object_count: i32,
    pub custom_object_count: i32,
    pub field_count: i32,
    pub rejected_count: i32,
    pub capability_version: Option<i32>,
    pub taken_by: String,
    pub taken_at: DateTime<Utc>,
}

const SNAP_COLS: &str = "id, connector_id, connection, version, fingerprint, object_count, custom_object_count, field_count, rejected_count, capability_version, taken_by, taken_at";

fn snap_row(r: &sqlx::postgres::PgRow) -> Result<SnapshotRow, StoreError> {
    Ok(SnapshotRow {
        id: r.try_get("id")?,
        connector_id: r.try_get("connector_id")?,
        connection: r.try_get("connection")?,
        version: r.try_get("version")?,
        fingerprint: r.try_get("fingerprint")?,
        object_count: r.try_get("object_count")?,
        custom_object_count: r.try_get("custom_object_count")?,
        field_count: r.try_get("field_count")?,
        rejected_count: r.try_get("rejected_count")?,
        capability_version: r.try_get("capability_version")?,
        taken_by: r.try_get("taken_by")?,
        taken_at: r.try_get("taken_at")?,
    })
}

fn check_conn(connector: &str, connection: &str) -> Result<(), StoreError> {
    if connector_id_ok(connector) && connection_ok(connection) {
        Ok(())
    } else {
        Err(StoreError::Invalid("connector or connection name not accepted".into()))
    }
}

/// Latest snapshot of a connection.
pub async fn latest(tx: &mut TenantTx, connector: &str, connection: &str) -> Result<Option<SnapshotRow>, StoreError> {
    let sql = format!(
        "SELECT {SNAP_COLS} FROM axiom.di_schema_snapshots WHERE connector_id = $1 AND connection = $2 ORDER BY version DESC LIMIT 1"
    );
    let r = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(connector).bind(connection).fetch_optional(tx.conn()).await?;
    r.as_ref().map(snap_row).transpose()
}

/// Every snapshot of a connection, newest first.
pub async fn list(tx: &mut TenantTx, connector: &str, connection: &str) -> Result<Vec<SnapshotRow>, StoreError> {
    let sql = format!(
        "SELECT {SNAP_COLS} FROM axiom.di_schema_snapshots WHERE connector_id = $1 AND connection = $2 ORDER BY version DESC LIMIT 200"
    );
    let rows = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(connector).bind(connection).fetch_all(tx.conn()).await?;
    rows.iter().map(snap_row).collect()
}

/// Every connection with at least one snapshot: (connector, connection, latest version).
pub async fn connections(tx: &mut TenantTx) -> Result<Vec<(String, String, i32)>, StoreError> {
    let rows = sqlx::query(
        "SELECT connector_id, connection, max(version) AS v FROM axiom.di_schema_snapshots GROUP BY connector_id, connection ORDER BY 1, 2",
    )
    .fetch_all(tx.conn())
    .await?;
    rows.iter()
        .map(|r| -> Result<(String, String, i32), StoreError> {
            Ok((r.try_get("connector_id")?, r.try_get("connection")?, r.try_get("v")?))
        })
        .collect()
}

/// The schema body of a snapshot.
pub async fn schema(tx: &mut TenantTx, id: Uuid) -> Result<Option<DiscoveredSchema>, StoreError> {
    let v: Option<Value> =
        sqlx::query_scalar("SELECT schema FROM axiom.di_schema_snapshots WHERE id = $1").bind(id).fetch_optional(tx.conn()).await?;
    v.map(|v| serde_json::from_value(v).map_err(json_err)).transpose()
}

/// A snapshot row by version.
pub async fn by_version(tx: &mut TenantTx, connector: &str, connection: &str, version: i32) -> Result<Option<SnapshotRow>, StoreError> {
    let sql = format!("SELECT {SNAP_COLS} FROM axiom.di_schema_snapshots WHERE connector_id = $1 AND connection = $2 AND version = $3");
    let r = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(connector).bind(connection).bind(version).fetch_optional(tx.conn()).await?;
    r.as_ref().map(snap_row).transpose()
}

/// What recording a snapshot did.
#[derive(Debug, Clone, Serialize)]
pub struct SnapshotOutcome {
    pub snapshot: SnapshotRow,
    /// False when the fingerprint equals the latest snapshot's (nothing new stored).
    pub changed: bool,
    pub drift: Vec<SchemaDriftEvent>,
    pub proposals_added: u64,
    /// Approved mappings the drift blocked: (mapping id, reason).
    pub blocked: Vec<(Uuid, String)>,
}

fn to_i32(n: usize) -> i32 {
    i32::try_from(n).unwrap_or(i32::MAX)
}

/// Store `s` as the next snapshot version of the connection (unless unchanged), record drift
/// against the previous version, add relationship proposals, and block approved mappings the
/// drift breaks (re-approval required).
pub async fn record_snapshot(
    tx: &mut TenantTx,
    connection: &str,
    s: &DiscoveredSchema,
    capability_version: Option<i32>,
    actor: &str,
) -> Result<SnapshotOutcome, StoreError> {
    check_conn(&s.connector, connection)?;
    let prev = latest(tx, &s.connector, connection).await?;
    if let Some(p) = &prev
        && p.fingerprint == s.fingerprint
    {
        return Ok(SnapshotOutcome { snapshot: p.clone(), changed: false, drift: vec![], proposals_added: 0, blocked: vec![] });
    }
    let counts = s.counts();
    let version = prev.as_ref().map_or(1, |p| p.version + 1);
    let body = serde_json::to_value(s).map_err(json_err)?;
    let sql = format!(
        "INSERT INTO axiom.di_schema_snapshots (connector_id, connection, version, schema, fingerprint, object_count, custom_object_count,
             field_count, rejected_count, capability_version, taken_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) RETURNING {SNAP_COLS}"
    );
    let r = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(&s.connector)
        .bind(connection)
        .bind(version)
        .bind(&body)
        .bind(&s.fingerprint)
        .bind(to_i32(counts.objects))
        .bind(to_i32(counts.custom_objects))
        .bind(to_i32(counts.fields))
        .bind(to_i32(counts.rejected))
        .bind(capability_version)
        .bind(actor)
        .fetch_one(tx.conn())
        .await?;
    let snapshot = snap_row(&r)?;

    let mut events = Vec::new();
    if let Some(p) = &prev {
        let old = schema(tx, p.id).await?.ok_or_else(|| StoreError::Corrupt("previous snapshot body missing".into()))?;
        events = drift(connection, &old, s);
        for e in &events {
            sqlx::query(
                "INSERT INTO axiom.di_drift_events (snapshot_id, previous_id, connector_id, connection, object, change, breaking, detail)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
            )
            .bind(snapshot.id)
            .bind(p.id)
            .bind(&s.connector)
            .bind(connection)
            .bind(&e.object)
            .bind(e.change.as_str())
            .bind(e.breaking)
            .bind(serde_json::to_value(e).map_err(json_err)?)
            .execute(tx.conn())
            .await?;
        }
    }

    let mut proposals_added = 0;
    for p in propose(&s.objects) {
        let res = sqlx::query(
            "INSERT INTO axiom.di_relationship_proposals (connector_id, connection, proposal_key, from_object, from_field, to_object,
                 cardinality, source, name, target_discovered, snapshot_id, proposed_by)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
             ON CONFLICT (tenant_id, connector_id, connection, proposal_key) DO NOTHING",
        )
        .bind(&s.connector)
        .bind(connection)
        .bind(p.key())
        .bind(&p.from_object)
        .bind(&p.from_field)
        .bind(&p.to_object)
        .bind(cardinality_str(p.cardinality))
        .bind(p.source.as_str())
        .bind(&p.name)
        .bind(p.target_discovered)
        .bind(snapshot.id)
        .bind(actor)
        .execute(tx.conn())
        .await?;
        proposals_added += res.rows_affected();
    }

    let blocked = if events.is_empty() { vec![] } else { block_broken(tx, &s.connector, connection, &events, actor).await? };
    if !events.is_empty() {
        enqueue(
            tx,
            &NewEvent {
                aggregate_type: "data_schema".into(),
                aggregate_id: snapshot.id,
                event_type: EVENT_DRIFT.into(),
                payload: json!({"connector": s.connector, "connection": connection, "snapshot_version": version,
                                "changed_objects": events.len(), "breaking": events.iter().filter(|e| e.breaking).count(),
                                "blocked_mappings": blocked.iter().map(|b| b.0).collect::<Vec<_>>()}),
                idempotency_key: format!("di-drift-{}", snapshot.id),
            },
        )
        .await?;
    }
    Ok(SnapshotOutcome { snapshot, changed: true, drift: events, proposals_added, blocked })
}

/// Block every APPROVED mapping of the connection that `events` break.
async fn block_broken(
    tx: &mut TenantTx,
    connector: &str,
    connection: &str,
    events: &[SchemaDriftEvent],
    actor: &str,
) -> Result<Vec<(Uuid, String)>, StoreError> {
    let rows = sqlx::query("SELECT id, spec FROM axiom.di_mappings WHERE connector_id = $1 AND connection = $2 AND status = 'approved'")
        .bind(connector)
        .bind(connection)
        .fetch_all(tx.conn())
        .await?;
    let mut out = Vec::new();
    for r in rows {
        let id: Uuid = r.try_get("id")?;
        let spec: MappingSpec = serde_json::from_value(r.try_get("spec")?).map_err(json_err)?;
        let Some(reason) = spec.broken_by(events) else { continue };
        let reason: String = reason.chars().take(4000).collect();
        sqlx::query("UPDATE axiom.di_mappings SET status = 'blocked', blocked_reason = $2 WHERE id = $1")
            .bind(id)
            .bind(&reason)
            .execute(tx.conn())
            .await?;
        sqlx::query(
            "INSERT INTO axiom.di_mapping_decisions (mapping_id, action, from_status, to_status, actor, note) VALUES ($1, 'block', 'approved', 'blocked', $2, $3)",
        )
        .bind(id)
        .bind(actor)
        .bind(&reason)
        .execute(tx.conn())
        .await?;
        enqueue(
            tx,
            &NewEvent {
                aggregate_type: "data_mapping".into(),
                aggregate_id: id,
                event_type: EVENT_BLOCKED.into(),
                payload: json!({"mapping_id": id, "reason": reason}),
                idempotency_key: format!("di-blocked-{id}-{}", Uuid::now_v7()),
            },
        )
        .await?;
        out.push((id, reason));
    }
    Ok(out)
}

/// Drift events of a connection, newest first.
pub async fn drift_events(tx: &mut TenantTx, connector: &str, connection: &str, limit: i64) -> Result<Vec<Value>, StoreError> {
    let rows = sqlx::query(
        "SELECT d.id, s.version, d.object, d.change, d.breaking, d.detail, d.detected_at
           FROM axiom.di_drift_events d JOIN axiom.di_schema_snapshots s ON s.tenant_id = d.tenant_id AND s.id = d.snapshot_id
          WHERE d.connector_id = $1 AND d.connection = $2 ORDER BY d.detected_at DESC, d.object LIMIT $3",
    )
    .bind(connector)
    .bind(connection)
    .bind(limit.clamp(1, 1000))
    .fetch_all(tx.conn())
    .await?;
    rows.iter()
        .map(|r| -> Result<Value, StoreError> {
            Ok(json!({"id": r.try_get::<Uuid, _>("id")?, "snapshot_version": r.try_get::<i32, _>("version")?,
                      "object": r.try_get::<String, _>("object")?, "change": r.try_get::<String, _>("change")?,
                      "breaking": r.try_get::<bool, _>("breaking")?, "detail": r.try_get::<Value, _>("detail")?,
                      "detected_at": r.try_get::<DateTime<Utc>, _>("detected_at")?}))
        })
        .collect()
}

/// Record the connector's capability descriptor; returns its capability version (existing when
/// unchanged, next number when the fingerprint is new).
pub async fn record_capabilities(tx: &mut TenantTx, c: &Capabilities, actor: &str) -> Result<i32, StoreError> {
    if !connector_id_ok(&c.connector) || c.writes_enabled {
        return Err(StoreError::Invalid("capabilities refused (writes must stay disabled)".into()));
    }
    let existing: Option<i32> =
        sqlx::query_scalar("SELECT version FROM axiom.di_capabilities WHERE connector_id = $1 AND fingerprint = $2")
            .bind(&c.connector)
            .bind(&c.fingerprint)
            .fetch_optional(tx.conn())
            .await?;
    if let Some(v) = existing {
        return Ok(v);
    }
    let next: i32 = sqlx::query_scalar("SELECT coalesce(max(version), 0) + 1 FROM axiom.di_capabilities WHERE connector_id = $1")
        .bind(&c.connector)
        .fetch_one(tx.conn())
        .await?;
    sqlx::query(
        "INSERT INTO axiom.di_capabilities (connector_id, version, fingerprint, descriptor, recorded_by) VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(&c.connector)
    .bind(next)
    .bind(&c.fingerprint)
    .bind(serde_json::to_value(c).map_err(json_err)?)
    .bind(actor)
    .execute(tx.conn())
    .await?;
    Ok(next)
}

/// Capability versions of a connector, newest first.
pub async fn capabilities(tx: &mut TenantTx, connector: &str) -> Result<Vec<Value>, StoreError> {
    let rows =
        sqlx::query("SELECT version, descriptor, recorded_at FROM axiom.di_capabilities WHERE connector_id = $1 ORDER BY version DESC")
            .bind(connector)
            .fetch_all(tx.conn())
            .await?;
    rows.iter()
        .map(|r| -> Result<Value, StoreError> {
            Ok(json!({"version": r.try_get::<i32, _>("version")?, "descriptor": r.try_get::<Value, _>("descriptor")?,
                      "recorded_at": r.try_get::<DateTime<Utc>, _>("recorded_at")?}))
        })
        .collect()
}

/// Record one health observation (a test, a discovery or a sync outcome).
pub async fn record_test(
    tx: &mut TenantTx,
    connector: &str,
    connection: &str,
    kind: &str,
    t: &ConnectionTest,
    actor: &str,
) -> Result<(), StoreError> {
    check_conn(connector, connection)?;
    sqlx::query(
        "INSERT INTO axiom.di_connection_tests (connector_id, connection, kind, ok, latency_ms, objects_visible, error_class, retry_after_seconds, tested_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(connector)
    .bind(connection)
    .bind(kind)
    .bind(t.ok)
    .bind(i64::try_from(t.latency_ms).unwrap_or(i64::MAX))
    .bind(t.objects_visible.map(to_i32))
    .bind(&t.error_class)
    .bind(t.retry_after_seconds.map(|s| i64::try_from(s).unwrap_or(i64::MAX)))
    .bind(actor)
    .execute(tx.conn())
    .await?;
    Ok(())
}

/// Test a connection (one read-only call) and record the result.
pub async fn test_and_record(tx: &mut TenantTx, c: &dyn Connector, connection: &str, actor: &str) -> Result<ConnectionTest, StoreError> {
    let t = test_connection(c).await;
    record_test(tx, c.connector_id(), connection, "test", &t, actor).await?;
    Ok(t)
}

/// Discovery run: capability version, read-only inventory, snapshot (when changed), health row.
#[derive(Debug, Clone, Serialize)]
pub struct DiscoveryRun {
    pub capability_version: i32,
    pub outcome: Option<SnapshotOutcome>,
    pub error_class: Option<String>,
}

pub async fn discover_and_record(tx: &mut TenantTx, c: &dyn Connector, connection: &str, actor: &str) -> Result<DiscoveryRun, StoreError> {
    check_conn(c.connector_id(), connection)?;
    let cap = record_capabilities(tx, &Capabilities::of(c.manifest()), actor).await?;
    let started = std::time::Instant::now();
    let result = discover(c).await;
    let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    match result {
        Ok(s) => {
            let outcome = record_snapshot(tx, connection, &s, Some(cap), actor).await?;
            let t = ConnectionTest {
                ok: true,
                latency_ms,
                objects_visible: Some(s.objects.len()),
                error_class: None,
                retry_after_seconds: None,
                tested_at: Utc::now(),
            };
            record_test(tx, c.connector_id(), connection, "discovery", &t, actor).await?;
            Ok(DiscoveryRun { capability_version: cap, outcome: Some(outcome), error_class: None })
        }
        Err(_) => {
            let t = ConnectionTest {
                ok: false,
                latency_ms,
                objects_visible: None,
                error_class: Some("discovery_failed".into()),
                retry_after_seconds: None,
                tested_at: Utc::now(),
            };
            record_test(tx, c.connector_id(), connection, "discovery", &t, actor).await?;
            Ok(DiscoveryRun { capability_version: cap, outcome: None, error_class: Some("discovery_failed".into()) })
        }
    }
}

/// Health of a connection: folded state, last observation, freshness of each mapping.
#[derive(Debug, Clone, Serialize)]
pub struct Health {
    pub connector: String,
    pub connection: String,
    pub state: HealthState,
    pub last_ok_at: Option<DateTime<Utc>>,
    pub last_error_class: Option<String>,
    pub observations: usize,
    /// (mapping key, seconds since its last successful sync, consecutive sync failures).
    pub freshness: Vec<(String, Option<i64>, i32)>,
}

pub async fn health(tx: &mut TenantTx, connector: &str, connection: &str) -> Result<Health, StoreError> {
    check_conn(connector, connection)?;
    let rows = sqlx::query(
        "SELECT ok, error_class, tested_at FROM axiom.di_connection_tests WHERE connector_id = $1 AND connection = $2 ORDER BY tested_at DESC LIMIT 10",
    )
    .bind(connector)
    .bind(connection)
    .fetch_all(tx.conn())
    .await?;
    let mut oks = Vec::new();
    let mut last_ok_at = None;
    let mut last_error_class = None;
    for r in &rows {
        let ok: bool = r.try_get("ok")?;
        if ok && last_ok_at.is_none() {
            last_ok_at = Some(r.try_get::<DateTime<Utc>, _>("tested_at")?);
        }
        if !ok && last_error_class.is_none() {
            last_error_class = r.try_get::<Option<String>, _>("error_class")?;
        }
        oks.push(ok);
    }
    let fr = sqlx::query(
        "SELECT DISTINCT ON (m.mapping_key) m.mapping_key,
                (extract(epoch FROM (now() - c.last_success_at)))::bigint AS age, coalesce(c.consecutive_failures, 0) AS failures
           FROM axiom.di_mappings m LEFT JOIN axiom.di_sync_cursors c ON c.tenant_id = m.tenant_id AND c.mapping_key = m.mapping_key
          WHERE m.connector_id = $1 AND m.connection = $2 ORDER BY m.mapping_key",
    )
    .bind(connector)
    .bind(connection)
    .fetch_all(tx.conn())
    .await?;
    let freshness = fr
        .iter()
        .map(|r| -> Result<(String, Option<i64>, i32), StoreError> {
            Ok((r.try_get::<String, _>("mapping_key")?, r.try_get::<Option<i64>, _>("age")?, r.try_get::<i32, _>("failures")?))
        })
        .collect::<Result<Vec<_>, StoreError>>()?;
    Ok(Health {
        connector: connector.into(),
        connection: connection.into(),
        state: fold_health(&oks),
        last_ok_at,
        last_error_class,
        observations: rows.len(),
        freshness,
    })
}

/// Secret-store reference names (never a secret value): lower-case letters, digits, `-` and `_`,
/// starting with a letter or digit, at most 96 bytes. This is the portable subset every
/// `SecretProvider` accepts (GCP Secret Manager ids allow only `[A-Za-z0-9_-]`; the local store
/// and the AWS / Azure names also refuse `/` here), so a reference that passes can be resolved by
/// any deployment's store; `/`, `.` and whitespace (token-like values) are refused.
pub fn secret_ref_ok(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 96
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'-'))
}

/// Rotate a connection's credential: the new secret must already exist in the deployment's secret
/// store (checked by fetching it; the value is dropped immediately, never stored, logged or
/// returned). Records the reference as the next credential version.
pub async fn rotate_credential(
    tx: &mut TenantTx,
    secrets: &dyn SecretProvider,
    connector: &str,
    connection: &str,
    secret_ref: &str,
    actor: &str,
) -> Result<i32, StoreError> {
    check_conn(connector, connection)?;
    if !secret_ref_ok(secret_ref) {
        return Err(StoreError::Invalid("secret reference must be a secret-store name, not a value".into()));
    }
    if secrets.get_secret(secret_ref).await.is_err() {
        return Err(StoreError::Invalid("secret reference not found in the secret store".into()));
    }
    let next: i32 = sqlx::query_scalar(
        "SELECT coalesce(max(version), 0) + 1 FROM axiom.di_credential_refs WHERE connector_id = $1 AND connection = $2",
    )
    .bind(connector)
    .bind(connection)
    .fetch_one(tx.conn())
    .await?;
    sqlx::query(
        "INSERT INTO axiom.di_credential_refs (connector_id, connection, version, secret_ref, rotated_by) VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(connector)
    .bind(connection)
    .bind(next)
    .bind(secret_ref)
    .bind(actor)
    .execute(tx.conn())
    .await?;
    Ok(next)
}

/// Current credential reference (version, name) of a connection.
pub async fn current_credential(tx: &mut TenantTx, connector: &str, connection: &str) -> Result<Option<(i32, String)>, StoreError> {
    let r = sqlx::query(
        "SELECT version, secret_ref FROM axiom.di_credential_refs WHERE connector_id = $1 AND connection = $2 ORDER BY version DESC LIMIT 1",
    )
    .bind(connector)
    .bind(connection)
    .fetch_optional(tx.conn())
    .await?;
    r.map(|r| -> Result<(i32, String), StoreError> { Ok((r.try_get("version")?, r.try_get("secret_ref")?)) }).transpose()
}
