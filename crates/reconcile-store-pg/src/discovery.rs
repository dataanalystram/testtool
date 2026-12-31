//! Discovery sources, the scheduled read-only runner, snapshots and drift.
//!
//! A run (1) claims due sources with `FOR UPDATE SKIP LOCKED` and pushes their `next_due_at`
//! forward in a short transaction (a crashed run is simply retried at the next slot), (2) asks
//! the host's [`ConnectorProvider`] for the source's M2 connector and inventories it read-only
//! (`axiom_reconcile::discovery::inventory`: `discover_objects` / `describe_object` only), then
//! (3) in one transaction stores a metadata-only snapshot when the schema fingerprint changed,
//! records drift against the previous snapshot (one FACT row per changed object, plus a
//! `connector.schema.drift_detected` outbox event with references and the source's labels), and,
//! ONLY for a source explicitly linked to an M3 catalog source at creation, enqueues the
//! catalog's `connector.schema_discovered` event (named after the CATALOG source) and consumes it
//! into the catalog (idempotent on the event id).
//!
//! Every run re-checks, before anything is stored:
//! * the source's labels are at least the connection's (the host's [`ConnectorProvider::labels`];
//!   unknown labels = refused), so a restricted connection's schema is never published lower;
//! * for a linked source: the catalog source still has the same connector, the source's labels
//!   are at least the catalog source's, and the frozen authority of the person who linked it is
//!   still allowed to update that catalog source under the LIVE tenant policy. A failed link check
//!   records the snapshot and drift but never touches the catalog (`catalog_refused`).
//! * (M0.5) the linker's principal status: a linker disabled or offboarded in the tenant
//!   (`axiom.principal_inactive`, M0.4) stops the catalog ingest at once; a status-store error
//!   refuses too (fail closed);
//! * (M0.5) freshness of the frozen authority, like the M7 owner attestation: a link older than
//!   [`LINK_AUTHORITY_MAX_AGE_DAYS`] no longer ingests. Links are immutable, so the refresh is
//!   re-creating the source with a new link by a person who currently holds catalog update
//!   rights (the old source can be disabled). The live-policy check above still runs every time.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axiom_agents::definition::HumanSnapshot;
use axiom_authorization::{Action, Channel, Classification, Enforcer, RequestContext, Resource, Verb, authorize};
use axiom_catalog::discovery::EVENT_TYPE as SCHEMA_DISCOVERED;
use axiom_catalog::security::ASSET_RESOURCE;
use axiom_catalog_store_pg::assets::SourceRow as CatalogSource;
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
    /// The linked M3 catalog source (None = no catalog ingest).
    pub catalog_source_id: Option<Uuid>,
    /// The linker's frozen authority (never shown).
    #[serde(skip)]
    pub catalog_authority: Option<Value>,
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
    /// Explicit catalog link: the catalog source and the linker's authority snapshot (the caller
    /// has checked catalog update rights, the connector and the label floor; the database checks
    /// the connector and the floor again).
    pub catalog: Option<(Uuid, HumanSnapshot)>,
}

const SRC_COLS: &str = "name, connector_id, interval_seconds, classification, markings, catalog_source_id, catalog_authority, enabled, next_due_at, last_run_at, last_status, created_by, created_at";

fn src_row(r: &sqlx::postgres::PgRow) -> Result<SourceRow, StoreError> {
    let class: String = r.try_get("classification")?;
    Ok(SourceRow {
        name: r.try_get("name")?,
        connector_id: r.try_get("connector_id")?,
        interval_seconds: r.try_get("interval_seconds")?,
        classification: class_of(&class),
        markings: r.try_get("markings")?,
        catalog_source_id: r.try_get("catalog_source_id")?,
        catalog_authority: r.try_get("catalog_authority")?,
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
        "INSERT INTO axiom.discovery_sources (name, connector_id, interval_seconds, classification, markings, created_by,
             catalog_source_id, catalog_authority)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING {SRC_COLS}"
    );
    let authority = match &s.catalog {
        Some((_, h)) => Some(serde_json::to_value(h).map_err(json_err)?),
        None => None,
    };
    let r = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(&s.name)
        .bind(&s.connector_id)
        .bind(s.interval_seconds)
        .bind(class_str(s.classification))
        .bind(s.markings.iter().cloned().collect::<Vec<String>>())
        .bind(creator)
        .bind(s.catalog.as_ref().map(|(id, _)| *id))
        .bind(authority)
        .fetch_one(tx.conn())
        .await?;
    src_row(&r)
}

/// A catalog source by id (raw; callers check rights).
pub async fn catalog_source(tx: &mut TenantTx, id: Uuid) -> Result<Option<CatalogSource>, StoreError> {
    let all = axiom_catalog_store_pg::assets::list_sources(tx.conn()).await.map_err(|e| StoreError::Database(format!("catalog: {e}")))?;
    Ok(all.into_iter().find(|c| c.id == id))
}

/// The labels of a connection, as the host knows them (the floor for its discovery sources).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionLabels {
    pub classification: Classification,
    pub markings: BTreeSet<String>,
}

/// Whether labels `(class, markings)` are at least `floor`.
pub fn labels_cover(class: Classification, markings: &[String], floor: &ConnectionLabels) -> bool {
    class >= floor.classification && floor.markings.iter().all(|m| markings.contains(m))
}

/// Maximum age of a catalog link's frozen authority (M0.5). Longer than the 24 h M7 owner
/// attestation because a link has no re-attestation path: refreshing means re-creating the
/// source; the live-policy and principal-status checks run on every run regardless.
pub const LINK_AUTHORITY_MAX_AGE_DAYS: i64 = 90;

/// Whether a link created at `linked_at` is still fresh at `now`.
pub fn link_fresh(linked_at: DateTime<Utc>, now: DateTime<Utc>) -> Result<(), String> {
    if now - linked_at > chrono::Duration::days(LINK_AUTHORITY_MAX_AGE_DAYS) {
        return Err(format!(
            "the link's authority is older than {LINK_AUTHORITY_MAX_AGE_DAYS} days; re-create the source with a current link"
        ));
    }
    Ok(())
}

/// Whether a catalog link is still sound: same connector, label floor, catalog source present.
pub fn link_sound(src: &SourceRow, cat: &CatalogSource) -> Result<(), String> {
    if cat.connector_id.as_deref() != Some(src.connector_id.as_str()) {
        return Err("the catalog source's connector no longer matches".into());
    }
    if src.classification < cat.classification {
        return Err("the source is labelled below its catalog source".into());
    }
    Ok(())
}

/// Whether `who` may update catalog source `cat` under the live policy of `tenant`.
pub fn may_update_catalog(enforcer: &Enforcer, tenant: Uuid, who: &HumanSnapshot, cat: &CatalogSource) -> bool {
    let res = Resource {
        tenant_id: tenant,
        resource_type: ASSET_RESOURCE.into(),
        id: Some(cat.id.to_string()),
        owner: None,
        classification: cat.classification,
        attributes: BTreeMap::new(),
        fields: BTreeSet::new(),
    };
    let ctx = RequestContext { now: Utc::now(), channel: Channel::Job, approval_ref: None };
    let policy = enforcer.policy_for(tenant);
    authorize(&policy, &who.subject(tenant), &Action::new(Verb::Update, ASSET_RESOURCE), &res, &ctx).allowed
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
    /// Why a linked source's catalog ingest was refused on this run (None = not linked or ingested).
    pub catalog_refused: Option<String>,
}

impl RunReport {
    fn bare(source: &str, status: String) -> Self {
        Self { source: source.to_string(), status, snapshot_id: None, drift: vec![], catalog: None, catalog_refused: None }
    }
}

fn labels_json(src: &SourceRow) -> (Value, Value) {
    (json!(class_str(src.classification)), json!(src.markings))
}

/// Record one inventory of `src` (the bound principal is the runner). `catalog` is the linked
/// catalog source when this run's link checks passed (None = no catalog ingest); `refused` says
/// why a linked source's checks failed.
pub async fn record(
    tx: &mut TenantTx,
    src: &SourceRow,
    inv: &Inventory,
    actor: &str,
    catalog: Option<&CatalogSource>,
    refused: Option<String>,
) -> Result<RunReport, StoreError> {
    let fp = inv.fingerprint();
    let prev = latest_snapshot(tx, &src.name).await?;
    if prev.as_ref().is_some_and(|(_, p, _)| p.fingerprint() == fp) {
        return Ok(RunReport::bare(&src.name, "unchanged".into()));
    }
    let (class, marks) = labels_json(src);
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
                    aggregate_type: "discovery_drift".into(),
                    aggregate_id: id,
                    event_type: EVENT_SCHEMA_DRIFT.into(),
                    payload: json!({"drift_id": id, "source": src.name, "object": d.object, "change": d.change.as_str(), "breaking": d.breaking,
                                    "classification": class, "markings": marks}),
                    idempotency_key: format!("discovery-drift-{id}"),
                },
            )
            .await
            .map_err(|e| StoreError::Database(e.to_string()))?;
        }
    }
    // Only a linked source publishes the catalog's event, under the CATALOG source's name; an
    // unlinked source records a reference-only snapshot event. Both carry the source's labels.
    let reference = json!({"source_name": src.name, "snapshot_id": snap, "fingerprint": fp, "objects": inv.objects.len(),
                           "classification": class, "markings": marks});
    let mut ingest_with = None;
    let (event_type, body) = match catalog {
        Some(cat) => {
            let payload = catalog_payload(&cat.name, &snap.to_string(), inv);
            let mut doc = serde_json::to_value(&payload).map_err(json_err)?;
            if let Some(o) = doc.as_object_mut() {
                o.insert("classification".into(), class.clone());
                o.insert("markings".into(), marks.clone());
            }
            // The outbox caps payloads (64 KiB): a large schema travels by reference (snapshot id)
            // and is consumed into the catalog directly below with the same event id.
            let inline = doc.to_string().len() <= axiom_connector_sdk::runner::MAX_INLINE_PAYLOAD;
            ingest_with = Some(payload);
            if inline { (SCHEMA_DISCOVERED, doc) } else { (SNAPSHOT_RECORDED, reference) }
        }
        None => (SNAPSHOT_RECORDED, reference),
    };
    let event_id = enqueue(
        tx,
        &NewEvent {
            aggregate_type: "discovery_snapshot".into(),
            aggregate_id: snap,
            event_type: event_type.into(),
            payload: body,
            idempotency_key: format!("discovery-snapshot-{snap}"),
        },
    )
    .await
    .map_err(|e| StoreError::Database(e.to_string()))?;
    let catalog = match ingest_with {
        Some(payload) => {
            Some(ingest(tx.conn(), event_id, &payload, actor).await.map_err(|e| StoreError::Conflict(format!("catalog: {e}")))?)
        }
        None => None,
    };
    let status = if prev.is_none() { "baseline" } else { "drift" };
    Ok(RunReport {
        source: src.name.clone(),
        status: status.into(),
        snapshot_id: Some(snap),
        drift: drifts,
        catalog,
        catalog_refused: refused,
    })
}

/// Supplies the M2 connector of a discovery source (the host wires real connectors with their
/// secrets; tests supply synthetic ones). `None` = not available on this host.
pub trait ConnectorProvider: Send + Sync {
    fn connector(&self, tenant: Uuid, source: &SourceRow) -> Option<Arc<dyn Connector>>;
    /// The labels of the connection behind `source` (its data's classification and markings).
    /// `None` = unknown: the run is refused (fail closed).
    fn labels(&self, tenant: Uuid, source: &SourceRow) -> Option<ConnectionLabels>;
}

/// The scheduled read-only discovery runner (a service principal; never a human's authority).
#[derive(Clone)]
pub struct DiscoveryRunner {
    tdb: TenantDb,
    provider: Arc<dyn ConnectorProvider>,
    actor: String,
    enforcer: Option<Enforcer>,
}

impl std::fmt::Debug for DiscoveryRunner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DiscoveryRunner").field("actor", &self.actor).finish()
    }
}

impl DiscoveryRunner {
    pub fn new(tdb: TenantDb, provider: Arc<dyn ConnectorProvider>, actor: &str) -> Self {
        Self { tdb, provider, actor: actor.to_string(), enforcer: None }
    }

    /// The enforcer whose live policy re-checks a linked source's catalog authority on every run
    /// (without one, linked sources never reach the catalog).
    pub fn with_enforcer(mut self, enforcer: Enforcer) -> Self {
        self.enforcer = Some(enforcer);
        self
    }

    /// The catalog source a linked source may ingest into on this run, or why not.
    async fn link(&self, tx: &mut TenantTx, tenant: Uuid, src: &SourceRow) -> Result<Option<CatalogSource>, String> {
        let Some(cid) = src.catalog_source_id else { return Ok(None) };
        let cat = catalog_source(tx, cid).await.map_err(|e| e.to_string())?.ok_or("the catalog source no longer exists")?;
        link_sound(src, &cat)?;
        let who: HumanSnapshot =
            src.catalog_authority.clone().and_then(|v| serde_json::from_value(v).ok()).ok_or("the link's authority is unreadable")?;
        link_fresh(src.created_at, Utc::now())?;
        // M0.4 principal lifecycle: a disabled or offboarded linker's authority is not used.
        match axiom_authorization::principals::is_inactive(tx, &who.id).await {
            Ok(false) => {}
            Ok(true) => return Err("the person who linked the source is disabled or offboarded".into()),
            Err(_) => return Err("the linker's principal status cannot be checked".into()),
        }
        let e = self.enforcer.as_ref().ok_or("catalog authority cannot be checked on this runner")?;
        if !may_update_catalog(e, tenant, &who, &cat) {
            return Err("the person who linked the source may no longer update the catalog source".into());
        }
        Ok(Some(cat))
    }

    fn ctx(&self, tenant: Uuid) -> TenantContext {
        TenantContext::new(TenantId::from_uuid(tenant), &self.actor, ActorType::Service, format!("discovery-{}", Uuid::now_v7()))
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
        let floor = self.provider.labels(tenant, src);
        let result = match (self.provider.connector(tenant, src), floor) {
            (None, _) => Err("connector not available on this host".to_string()),
            (Some(c), _) if c.connector_id() != src.connector_id => Err("connector id does not match the source".to_string()),
            (_, None) => Err("the connection's labels are unknown".to_string()),
            (_, Some(f)) if !labels_cover(src.classification, &src.markings, &f) => {
                Err("the source is labelled below its connection".to_string())
            }
            (Some(c), Some(_)) => inventory(c.as_ref()).await.map_err(|e| e.to_string()),
        };
        let mut tx = self.tx(tenant).await?;
        let report = match result {
            Ok(inv) => {
                let (cat, refused) = match self.link(&mut tx, tenant, src).await {
                    Ok(c) => (c, None),
                    Err(why) => (None, Some(why)),
                };
                match record(&mut tx, src, &inv, &self.actor, cat.as_ref(), refused).await {
                    Ok(r) => r,
                    Err(e) => {
                        let _ = tx.rollback().await;
                        tx = self.tx(tenant).await?;
                        RunReport::bare(&src.name, format!("failed: {e}"))
                    }
                }
            }
            Err(e) => RunReport::bare(&src.name, format!("failed: {e}")),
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

#[cfg(test)]
mod m05_tests {
    use super::*;

    #[test]
    fn link_authority_freshness_bound() {
        let now = Utc::now();
        assert!(link_fresh(now - chrono::Duration::days(1), now).is_ok());
        assert!(link_fresh(now - chrono::Duration::days(LINK_AUTHORITY_MAX_AGE_DAYS), now).is_ok());
        let old = link_fresh(now - chrono::Duration::days(LINK_AUTHORITY_MAX_AGE_DAYS + 1), now).unwrap_err();
        assert!(old.contains("older than"), "{old}");
    }
}
