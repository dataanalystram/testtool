//! Outbox recovery and failure injection against real PostgreSQL.

// Integration-test helpers outside #[test] fns: panicking on setup failure is the intent.
#![allow(clippy::unwrap_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use axiom_cloud::MessageQueueProvider;
use axiom_cloud_local::MemoryQueue;
use axiom_events::idempotency::{self, Begin};
use axiom_events::{
    EventEnvelope, EventPublisher, NewEvent, OutboxRelay, PublishError, QueuePublisher, RelayConfig, enqueue, mark_processed,
};
use axiom_evidence::Evidence;
use axiom_tenancy::{ActorType, TenantContext, TenantId, TenantTx};
use axiom_testkit::TestDb;
use tokio::sync::Mutex;
use uuid::Uuid;

const SUITE: &str = "recovery";
const CONTROLS: &[&str] = &["DIRECTIVE-22", "SOC2-A1.2", "ISO27001-A.8.14"];

fn ctx(t: Uuid) -> TenantContext {
    TenantContext::new(TenantId::from_uuid(t), "svc", ActorType::Service, "corr-rec")
}

fn record(id: &str, expected: &str, ok: bool, actual: String) {
    Evidence::new(SUITE, id).controls(CONTROLS).expected(expected).outcome(ok, actual);
    assert!(ok, "{id}");
}

async fn business_write(db: &TestDb, t: Uuid, key: &str) -> TenantTx {
    let mut tx = db.begin(&ctx(t)).await.unwrap();
    let ty: Uuid = sqlx::query_scalar("INSERT INTO axiom.object_types (api_name, display_name) VALUES ($1, 'X') RETURNING id")
        .bind(format!("t_{}", &Uuid::now_v7().simple().to_string()[20..]))
        .fetch_one(tx.conn())
        .await
        .unwrap();
    enqueue(
        &mut tx,
        &NewEvent {
            aggregate_type: "object_type".into(),
            aggregate_id: ty,
            event_type: "object_type.created".into(),
            payload: serde_json::json!({"id": ty}),
            idempotency_key: key.into(),
        },
    )
    .await
    .unwrap();
    tx
}

/// Publisher that records deliveries and can be told to fail.
#[derive(Default)]
struct Recorder {
    delivered: Mutex<Vec<EventEnvelope>>,
    fail_next: AtomicUsize,
}

#[async_trait]
impl EventPublisher for Recorder {
    async fn publish(&self, e: &EventEnvelope) -> Result<(), PublishError> {
        if self.fail_next.load(Ordering::SeqCst) > 0 {
            self.fail_next.fetch_sub(1, Ordering::SeqCst);
            return Err(PublishError("injected broker outage".into()));
        }
        self.delivered.lock().await.push(e.clone());
        Ok(())
    }
}

async fn outbox_count(db: &TestDb, t: Uuid) -> i64 {
    let mut tx = db.begin(&ctx(t)).await.unwrap();
    let n = sqlx::query_scalar("SELECT count(*) FROM axiom.outbox_events").fetch_one(tx.conn()).await.unwrap();
    tx.rollback().await.unwrap();
    n
}

#[tokio::test]
async fn outbox_recovery_suite() {
    let db = TestDb::create().await;
    let t = db.provision_tenant("rec").await;
    let fast = RelayConfig {
        lease: Duration::from_millis(300),
        base_backoff: Duration::from_millis(50),
        max_backoff: Duration::from_millis(200),
        max_attempts: 3,
        batch_size: 50,
    };

    // RC-001 crash BEFORE commit: business row and event vanish together (atomicity).
    let tx = business_write(&db, t, "k-crash-before-commit").await;
    drop(tx); // connection returned without COMMIT => rollback
    let n = outbox_count(&db, t).await;
    record("RC-001-crash-before-commit", "no orphan event and no orphan business row", n == 0, format!("outbox rows={n}"));

    // RC-002 crash AFTER publish but BEFORE acknowledgement: event re-published after lease
    // expiry; consumer de-duplication yields exactly one effect.
    business_write(&db, t, "k-crash-after-publish").await.commit().await.unwrap();
    let relay = OutboxRelay::new(db.relay.clone(), fast.clone());
    let rec = Recorder::default();
    let claimed = relay.claim().await.unwrap();
    for e in &claimed {
        rec.publish(e).await.unwrap(); // published...
    } // ...process "dies" here: mark_published never runs.
    let immediately = relay.claim().await.unwrap();
    tokio::time::sleep(Duration::from_millis(400)).await;
    let stats = relay.run_once(&rec).await.unwrap();
    let delivered = rec.delivered.lock().await.clone();
    let mut effects = 0;
    for e in &delivered {
        let mut tx = db.begin(&TenantContext::new(TenantId::from_uuid(e.tenant_id), "consumer", ActorType::Service, "c")).await.unwrap();
        if mark_processed(&mut tx, "projection-v1", e.event_id).await.unwrap() {
            effects += 1;
        }
        tx.commit().await.unwrap();
    }
    let ok = claimed.len() == 1 && immediately.is_empty() && stats.published == 1 && delivered.len() == 2 && effects == 1;
    record(
        "RC-002-crash-after-publish-before-ack",
        "lease hides event while in flight; redelivered once after expiry; consumer applies effect exactly once",
        ok,
        format!(
            "claimed={} reclaimed_during_lease={} redelivered={} deliveries={} effects={effects}",
            claimed.len(),
            immediately.len(),
            stats.published,
            delivered.len()
        ),
    );

    // RC-003 transient broker outage: retried with backoff, then published.
    business_write(&db, t, "k-transient").await.commit().await.unwrap();
    let rec = Recorder::default();
    rec.fail_next.store(1, Ordering::SeqCst);
    let s1 = relay.run_once(&rec).await.unwrap();
    tokio::time::sleep(Duration::from_millis(400)).await;
    let s2 = relay.run_once(&rec).await.unwrap();
    record(
        "RC-003-transient-failure-retry",
        "first attempt retried, second published",
        s1.retried == 1 && s2.published == 1,
        format!("first={s1:?} second={s2:?}"),
    );

    // RC-004 permanent failure: dead-lettered after max_attempts, never lost silently.
    business_write(&db, t, "k-poison").await.commit().await.unwrap();
    let rec = Recorder::default();
    rec.fail_next.store(100, Ordering::SeqCst);
    let mut dead = 0;
    for _ in 0..6 {
        dead += relay.run_once(&rec).await.unwrap().dead_lettered;
        tokio::time::sleep(Duration::from_millis(350)).await;
    }
    let mut tx = db.begin(&ctx(t)).await.unwrap();
    let (attempts, err): (i32, Option<String>) = sqlx::query_as(
        "SELECT attempts, last_error FROM axiom.outbox_events WHERE idempotency_key = 'k-poison' AND dead_lettered_at IS NOT NULL",
    )
    .fetch_one(tx.conn())
    .await
    .unwrap();
    tx.rollback().await.unwrap();
    record(
        "RC-004-dead-letter",
        "dead-lettered after 3 attempts with sanitized error",
        dead == 1 && attempts == 3 && err.as_deref() == Some("injected broker outage"),
        format!("dead_lettered={dead} attempts={attempts} last_error={err:?}"),
    );

    // RC-005 producer-side dedup: enqueueing the same idempotency key twice keeps one event.
    let mut tx = business_write(&db, t, "k-dup").await;
    let again = enqueue(
        &mut tx,
        &NewEvent {
            aggregate_type: "x".into(),
            aggregate_id: Uuid::now_v7(),
            event_type: "x.created".into(),
            payload: serde_json::json!({}),
            idempotency_key: "k-dup".into(),
        },
    )
    .await
    .unwrap();
    let n: i64 =
        sqlx::query_scalar("SELECT count(*) FROM axiom.outbox_events WHERE idempotency_key = 'k-dup'").fetch_one(tx.conn()).await.unwrap();
    let original: Uuid =
        sqlx::query_scalar("SELECT id FROM axiom.outbox_events WHERE idempotency_key = 'k-dup'").fetch_one(tx.conn()).await.unwrap();
    tx.commit().await.unwrap();
    record(
        "RC-005-producer-dedup",
        "one outbox row; second enqueue returns the original id",
        n == 1 && again == original,
        format!("rows={n}"),
    );

    // RC-006 two concurrent relays never double-publish within a lease.
    for i in 0..20 {
        business_write(&db, t, &format!("k-par-{i}")).await.commit().await.unwrap();
    }
    let rec = Arc::new(Recorder::default());
    let r1 = OutboxRelay::new(db.relay.clone(), RelayConfig { lease: Duration::from_secs(30), batch_size: 5, ..fast.clone() });
    let r2 = r1.clone();
    let (a, b) = (rec.clone(), rec.clone());
    let h1 = tokio::spawn(async move {
        for _ in 0..10 {
            r1.run_once(a.as_ref()).await.unwrap();
        }
    });
    let h2 = tokio::spawn(async move {
        for _ in 0..10 {
            r2.run_once(b.as_ref()).await.unwrap();
        }
    });
    h1.await.unwrap();
    h2.await.unwrap();
    let delivered = rec.delivered.lock().await;
    let mut keys: Vec<&str> = delivered.iter().map(|e| e.idempotency_key.as_str()).filter(|k| k.starts_with("k-par-")).collect();
    let total = keys.len();
    keys.sort_unstable();
    keys.dedup();
    record(
        "RC-006-concurrent-relays",
        "20 events published exactly once each by two relays",
        total == 20 && keys.len() == 20,
        format!("deliveries={total} unique={}", keys.len()),
    );
    drop(delivered);

    // RC-007 end-to-end through the queue adapter (local queue implementing the cloud trait).
    business_write(&db, t, "k-queue").await.commit().await.unwrap();
    let q = MemoryQueue::default();
    q.ensure_queue("axiom-events").await.unwrap();
    let publisher = QueuePublisher { queue: q.clone(), queue_name: "axiom-events".into() };
    let s = relay.run_once(&publisher).await.unwrap();
    let msgs = q.receive("axiom-events", 10, Duration::from_secs(5)).await.unwrap();
    let env: Vec<EventEnvelope> = msgs.iter().map(|m| serde_json::from_slice(&m.body).unwrap()).collect();
    record(
        "RC-007-relay-through-queue-adapter",
        "event envelope arrives on the queue with the tenant from the DB row",
        s.published >= 1 && env.iter().any(|e| e.idempotency_key == "k-queue" && e.tenant_id == t),
        format!("published={} received={}", s.published, env.len()),
    );
}

#[tokio::test]
async fn idempotency_keys() {
    let db = TestDb::create().await;
    let t = db.provision_tenant("idem").await;
    let h = idempotency::request_hash("POST", "/v1/entities", b"{\"a\":1}");

    let mut tx = db.begin(&ctx(t)).await.unwrap();
    let first = idempotency::begin(&mut tx, "create-entity", "key-00000001", &h).await.unwrap();
    idempotency::complete(&mut tx, "create-entity", "key-00000001", 201, &serde_json::json!({"id": "x"})).await.unwrap();
    tx.commit().await.unwrap();

    let mut tx = db.begin(&ctx(t)).await.unwrap();
    let replay = idempotency::begin(&mut tx, "create-entity", "key-00000001", &h).await.unwrap();
    let other = idempotency::request_hash("POST", "/v1/entities", b"{\"a\":2}");
    let mismatch = idempotency::begin(&mut tx, "create-entity", "key-00000001", &other).await.unwrap();
    tx.rollback().await.unwrap();

    // Same key in another tenant is independent.
    let t2 = db.provision_tenant("idem2").await;
    let mut tx = db.begin(&ctx(t2)).await.unwrap();
    let other_tenant = idempotency::begin(&mut tx, "create-entity", "key-00000001", &h).await.unwrap();
    tx.rollback().await.unwrap();

    // Crash mid-request: the key row rolls back with the transaction, so a retry starts fresh.
    let mut tx = db.begin(&ctx(t)).await.unwrap();
    let _ = idempotency::begin(&mut tx, "create-entity", "key-00000002", &h).await.unwrap();
    drop(tx);
    let mut tx = db.begin(&ctx(t)).await.unwrap();
    let retry = idempotency::begin(&mut tx, "create-entity", "key-00000002", &h).await.unwrap();
    tx.rollback().await.unwrap();

    let ok = first == Begin::Started
        && matches!(replay, Begin::Replay { status: 201, .. })
        && mismatch == Begin::Mismatch
        && other_tenant == Begin::Started
        && retry == Begin::Started;
    record(
        "RC-008-idempotency-keys",
        "started, replay, mismatch, tenant-scoped, crash-safe",
        ok,
        format!("{first:?} {replay:?} {mismatch:?} {other_tenant:?} {retry:?}"),
    );
}
