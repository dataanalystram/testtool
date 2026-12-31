//! Connector runner against real PostgreSQL 18 (CI): records land in the transactional outbox
//! through tenant-bound transactions, a re-run is idempotent, sync state is durable, and both
//! the outbox rows and the sync state are invisible to another tenant (RLS).
//! Synthetic data only; no vendor system is involved.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Mutex;

use async_trait::async_trait;
use axiom_connector_sdk::connector::{Connector, ObjectRef, ReadRequest, Record};
use axiom_connector_sdk::incremental::{SyncStateStore, Watermark};
use axiom_connector_sdk::pagination::{Page, PageToken};
use axiom_connector_sdk::pg_state::PgSyncStateStore;
use axiom_connector_sdk::runner::{EVENT_RECORD_UPSERTED, EVENT_SYNC_COMPLETED, OutboxSink, SyncOptions, sync_object};
use axiom_connector_sdk::schema::{FieldSchema, ObjectKind, ObjectSchema};
use axiom_connector_sdk::{ConnectionId, ConnectorError, ConnectorManifest};
use axiom_tenancy::{ActorType, TenantContext, TenantId};
use axiom_testkit::TestDb;
use serde_json::json;
use uuid::Uuid;

const MANIFEST: &str = r#"
manifest_version: 0.1.0
connector: synthetic_fixture
vendor: Axiom (synthetic test fixture)
reviewed: 2026-12-31
default_mode: read_only
api_versions: [{version: "1", verification: verified}]
auth: [{method: other, verification: verified}]
objects: [{api_name: widgets, display_name: Widget, kind: custom, primary_id: id, verification: verified}]
pagination: [{style: cursor, verification: verified}]
rate_limits: []
incremental_sync: {strategy: modified_since_filter, cursor_field: seq, verification: verified}
deletion_handling: {strategy: reconcile_full_scan, verification: verified}
retry_policy: {retry_on: [], max_attempts: 0, backoff: fixed}
idempotency: {native: false, strategy: "content hash", verification: verified}
known_limitations: ["synthetic test fixture"]
sources: [{url: "https://www.postgresql.org/docs/18/ddl-rowsecurity.html", reviewed: 2026-12-31}]
"#;

/// Synthetic source: `n` records, two per page, watermark = integer sequence.
#[derive(Debug)]
struct Fixture {
    manifest: ConnectorManifest,
    rows: Mutex<Vec<(i64, String)>>,
}

impl Fixture {
    fn new(n: i64) -> Self {
        let manifest = axiom_connector_sdk::manifest::ManifestValidator::new().unwrap().validate_str(MANIFEST).unwrap().manifest;
        Self { manifest, rows: Mutex::new((1..=n).map(|i| (i, format!("widget-{i}"))).collect()) }
    }
}

#[async_trait]
impl Connector for Fixture {
    fn manifest(&self) -> &ConnectorManifest {
        &self.manifest
    }
    async fn discover_objects(&self) -> Result<Vec<ObjectRef>, ConnectorError> {
        Ok(vec![ObjectRef { name: "widgets".into(), label: None, kind: ObjectKind::Custom }])
    }
    async fn describe_object(&self, object: &str) -> Result<ObjectSchema, ConnectorError> {
        let f = |n: &str, t: &str| FieldSchema {
            name: n.into(),
            label: None,
            data_type: t.into(),
            nullable: false,
            custom: false,
            references: vec![],
        };
        Ok(ObjectSchema {
            name: object.into(),
            label: None,
            kind: ObjectKind::Custom,
            primary_key: vec!["id".into()],
            cursor_field: Some("seq".into()),
            fields: vec![f("id", "text"), f("seq", "bigint"), f("name", "text")],
            relationships: vec![],
            vendor_metadata: serde_json::Value::Null,
        })
    }
    async fn read_page(&self, req: &ReadRequest) -> Result<Page<Record>, ConnectorError> {
        let after = match (&req.page, &req.watermark) {
            (Some(PageToken::Cursor(c)), _) => c.parse::<i64>().unwrap(),
            (None, Some(Watermark::Integer(w))) => *w,
            _ => 0,
        };
        let rows = self.rows.lock().unwrap().clone();
        let page: Vec<_> = rows.into_iter().filter(|(s, _)| *s > after).take(2).collect();
        let next = if page.len() == 2 { Some(PageToken::Cursor(page[1].0.to_string())) } else { None };
        let items = page
            .into_iter()
            .map(|(seq, name)| Record {
                object: "widgets".into(),
                id: format!("w{seq}"),
                fields: json!({"id": format!("w{seq}"), "seq": seq, "name": name}),
                modified_at: None,
                watermark: Some(Watermark::Integer(seq)),
                deleted: false,
            })
            .collect();
        Ok(Page { items, next })
    }
    async fn count(&self, _object: &str) -> Result<Option<u64>, ConnectorError> {
        Ok(Some(self.rows.lock().unwrap().len() as u64))
    }
}

fn ctx(t: Uuid) -> TenantContext {
    TenantContext::new(TenantId::from_uuid(t), "connector-runner", ActorType::Service, "corr-connector-test")
}

async fn outbox_count(db: &TestDb, t: Uuid, event_type: &str) -> i64 {
    let mut tx = db.begin(&ctx(t)).await.unwrap();
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM axiom.outbox_events WHERE event_type = $1")
        .bind(event_type)
        .fetch_one(tx.conn())
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    n
}

#[tokio::test]
async fn runner_outbox_idempotent_rerun_durable_state_and_tenant_isolation() {
    let db = TestDb::create().await;
    let a = db.provision_tenant("conn-a").await;
    let b = db.provision_tenant("conn-b").await;
    let conn = ConnectionId::new("synthetic-1").unwrap();
    let src = Fixture::new(5);

    // Run 1: full read of 5 records over 3 pages.
    let sink = OutboxSink::new(db.tdb.clone(), ctx(a));
    let store = PgSyncStateStore::new(db.tdb.clone(), ctx(a));
    let r1 = sync_object(&src, &sink, &store, &a.to_string(), &SyncOptions::new(conn.clone(), "run-1"), "widgets").await.unwrap();
    assert_eq!(r1.records, 5);
    assert_eq!(r1.pages, 3);
    assert!(r1.reconciliation.reconciled(), "{:?}", r1.reconciliation);
    assert_eq!(outbox_count(&db, a, EVENT_RECORD_UPSERTED).await, 5);

    // Durable state: the watermark is the highest sequence seen.
    let st = store.load("synthetic_fixture", "synthetic-1", "widgets").await.unwrap().unwrap();
    assert_eq!(st.watermark, Some(Watermark::Integer(5)));
    assert!(st.schema.is_some());

    // Replaying run 1 from scratch (state lost) emits nothing new: same idempotency keys.
    let fresh = Fixture::new(5);
    let scratch_store = PgSyncStateStore::new(db.tdb.clone(), ctx(a));
    let mut tx = db.begin(&ctx(a)).await.unwrap();
    sqlx::query("UPDATE axiom.connector_sync_state SET watermark = NULL").execute(tx.conn()).await.unwrap();
    tx.commit().await.unwrap();
    let r_replay =
        sync_object(&fresh, &sink, &scratch_store, &a.to_string(), &SyncOptions::new(conn.clone(), "run-1"), "widgets").await.unwrap();
    assert_eq!(r_replay.records, 5);
    assert_eq!(outbox_count(&db, a, EVENT_RECORD_UPSERTED).await, 5, "re-run must not duplicate outbox events");
    assert_eq!(outbox_count(&db, a, EVENT_SYNC_COMPLETED).await, 1, "same run id => one completion event");

    // Run 2: incremental from watermark 5 after two new records.
    fresh.rows.lock().unwrap().extend([(6, "widget-6".to_string()), (7, "widget-7".to_string())]);
    let r2 = sync_object(&fresh, &sink, &store, &a.to_string(), &SyncOptions::new(conn.clone(), "run-2"), "widgets").await.unwrap();
    assert_eq!(r2.records, 2);
    assert_eq!(r2.watermark, Some(Watermark::Integer(7)));
    assert_eq!(outbox_count(&db, a, EVENT_RECORD_UPSERTED).await, 7);

    // Tenant isolation: tenant B sees neither A's outbox events nor A's sync state.
    assert_eq!(outbox_count(&db, b, EVENT_RECORD_UPSERTED).await, 0);
    let store_b = PgSyncStateStore::new(db.tdb.clone(), ctx(b));
    assert!(store_b.load("synthetic_fixture", "synthetic-1", "widgets").await.unwrap().is_none());
    let mut tx = db.begin(&ctx(b)).await.unwrap();
    let visible: i64 = sqlx::query_scalar("SELECT count(*) FROM axiom.connector_sync_state").fetch_one(tx.conn()).await.unwrap();
    let updated = sqlx::query("UPDATE axiom.connector_sync_state SET last_run_id = 'hijack'").execute(tx.conn()).await.unwrap();
    tx.rollback().await.unwrap();
    assert_eq!(visible, 0);
    assert_eq!(updated.rows_affected(), 0, "tenant B cannot touch tenant A's sync state");

    // Writing a row for another tenant explicitly is rejected by the restrictive policy.
    let mut tx = db.begin(&ctx(b)).await.unwrap();
    let forged =
        sqlx::query("INSERT INTO axiom.connector_sync_state (tenant_id, connector, connection, object) VALUES ($1, 'x', 'y', 'z')")
            .bind(a)
            .execute(tx.conn())
            .await;
    tx.rollback().await.unwrap();
    assert!(forged.is_err(), "cross-tenant insert must fail");

    // The runtime role cannot delete sync state (no DELETE grant).
    let mut tx = db.begin(&ctx(a)).await.unwrap();
    let del = sqlx::query("DELETE FROM axiom.connector_sync_state").execute(tx.conn()).await;
    tx.rollback().await.unwrap();
    assert!(del.is_err(), "DELETE must be refused");
}
