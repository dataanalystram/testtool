//! PostgreSQL 18 transactional outbox -> cloud message queue, end to end, on emulators.
//!
//! For each provider (AWS SQS on Floci, GCP Pub/Sub on floci-gcp, Azure Storage Queues on
//! floci-az) the SAME scenario runs through a fault-injection proxy:
//! * E2E-01 commit -> relay -> queue -> consumer applies the effect once (`mark_processed`).
//! * E2E-02 broker outage (proxy cut): publish fails, the event is retried with backoff, and is
//!   delivered once the broker is back. No event is lost.
//! * E2E-03 relay crash after publish, before acknowledgement: the event is published again
//!   after the lease expires; the consumer de-duplicates, so the effect happens exactly once.
//!
//! Needs `AXIOM_TEST_ADMIN_URL` plus the emulator endpoint variable per provider. With
//! `AXIOM_REQUIRE_EMULATORS=1` a missing endpoint fails instead of skipping.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use axiom_cloud::MessageQueueProvider;
use axiom_cloud_e2e_tests::FaultProxy;
use axiom_events::{EventEnvelope, EventPublisher, NewEvent, OutboxRelay, QueuePublisher, RelayConfig, enqueue, mark_processed};
use axiom_evidence::{Evidence, Target};
use axiom_tenancy::{ActorType, TenantContext, TenantId};
use axiom_testkit::TestDb;
use uuid::Uuid;

const SUITE: &str = "cloud-e2e-outbox";
const CONTROLS: &[&str] = &["DIRECTIVE-22", "ADR-003", "SOC2-A1.2", "ISO27001-A.8.14"];

fn endpoint(var: &str, provider: &str) -> Option<String> {
    match std::env::var(var) {
        Ok(v) => Some(v),
        Err(_) => {
            assert!(std::env::var("AXIOM_REQUIRE_EMULATORS").as_deref() != Ok("1"), "AXIOM_REQUIRE_EMULATORS=1 but {var} is not set");
            Evidence::new(SUITE, &format!("e2e-{provider}")).provider(provider, Target::Emulator).skipped(format!("{var} not set"));
            None
        }
    }
}

fn upstream(url: &str) -> SocketAddr {
    let rest = url.trim_start_matches("http://").trim_end_matches('/');
    let hostport = rest.split('/').next().unwrap();
    let hostport = hostport.replace("localhost", "127.0.0.1");
    hostport.parse().expect("emulator endpoint must be ip:port on loopback")
}

fn record(provider: &str, id: &str, expected: &str, ok: bool, actual: String) -> bool {
    Evidence::new(SUITE, &format!("{id}-{provider}"))
        .controls(CONTROLS)
        .provider(provider, Target::Emulator)
        .expected(expected)
        .limitations("emulator broker; functional evidence only")
        .outcome(ok, actual.clone());
    println!("{id}-{provider}: {} {actual}", if ok { "PASS" } else { "FAIL" });
    ok
}

fn ctx(t: Uuid) -> TenantContext {
    TenantContext::new(TenantId::from_uuid(t), "svc", ActorType::Service, "corr-e2e")
}

async fn business_write(db: &TestDb, t: Uuid, key: &str) {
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
            payload: serde_json::json!({ "id": ty }),
            idempotency_key: key.into(),
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

/// Drain up to `want` messages (acking each), within `budget`.
async fn drain(q: &dyn MessageQueueProvider, queue: &str, want: usize, budget: Duration) -> Vec<EventEnvelope> {
    let start = Instant::now();
    let mut out = Vec::new();
    while out.len() < want && start.elapsed() < budget {
        match q.receive(queue, 10, Duration::from_secs(30)).await {
            Ok(msgs) if !msgs.is_empty() => {
                for m in msgs {
                    if let Ok(e) = serde_json::from_slice::<EventEnvelope>(&m.body) {
                        out.push(e);
                    }
                    let _ = q.ack(queue, &m.receipt).await;
                }
            }
            _ => tokio::time::sleep(Duration::from_millis(250)).await,
        }
    }
    out
}

/// Consumer: apply each envelope inside a tenant transaction; count first-time effects.
async fn consume(db: &TestDb, envs: &[EventEnvelope]) -> usize {
    let mut effects = 0;
    for e in envs {
        let mut tx = db.begin(&TenantContext::new(TenantId::from_uuid(e.tenant_id), "consumer", ActorType::Service, "c")).await.unwrap();
        if mark_processed(&mut tx, "projection-v1", e.event_id).await.unwrap() {
            effects += 1;
        }
        tx.commit().await.unwrap();
    }
    effects
}

async fn scenario<Q: MessageQueueProvider + 'static>(provider: &str, proxy: FaultProxy, make: impl Fn(&str) -> Q) {
    let db = TestDb::create().await;
    let t = db.provision_tenant("e2e").await;
    let queue_name = format!("axiom-e2e-{}", &Uuid::now_v7().simple().to_string()[20..]);
    let consumer = make(&proxy.url());
    consumer.ensure_queue(&queue_name).await.expect("ensure queue");
    let publisher = QueuePublisher { queue: make(&proxy.url()), queue_name: queue_name.clone() };
    let relay = OutboxRelay::new(
        db.relay.clone(),
        RelayConfig {
            lease: Duration::from_millis(800),
            base_backoff: Duration::from_millis(100),
            max_backoff: Duration::from_millis(400),
            max_attempts: 5,
            batch_size: 50,
        },
    );
    let mut ok = true;

    // E2E-01
    business_write(&db, t, "k-happy").await;
    let s = relay.run_once(&publisher).await.unwrap();
    let got = drain(&consumer, &queue_name, 1, Duration::from_secs(15)).await;
    let effects = consume(&db, &got).await;
    ok &= record(
        provider,
        "E2E-01-outbox-to-queue",
        "committed event relayed to the cloud queue and applied once",
        s.published == 1 && got.len() == 1 && got[0].tenant_id == t && effects == 1,
        format!("stats={s:?} received={} effects={effects}", got.len()),
    );

    // E2E-02
    business_write(&db, t, "k-outage").await;
    proxy.cut();
    // Let the proxy tear down pooled keep-alive connections before publishing.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let s1 = relay.run_once(&publisher).await.unwrap();
    proxy.restore();
    tokio::time::sleep(Duration::from_millis(600)).await;
    let mut s2 = relay.run_once(&publisher).await.unwrap();
    for _ in 0..5 {
        if s2.published > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        s2 = relay.run_once(&publisher).await.unwrap();
    }
    let got = drain(&consumer, &queue_name, 1, Duration::from_secs(15)).await;
    let effects = consume(&db, &got).await;
    ok &= record(
        provider,
        "E2E-02-broker-outage-retry",
        "publish during outage fails and is retried; delivered once broker is back; nothing lost",
        s1.retried == 1 && s1.published == 0 && s2.published == 1 && got.len() == 1 && effects == 1,
        format!("during_outage={s1:?} after={s2:?} received={} effects={effects}", got.len()),
    );

    // E2E-03
    business_write(&db, t, "k-crash").await;
    let claimed = relay.claim().await.unwrap();
    for e in &claimed {
        publisher.publish(e).await.unwrap(); // published, then the relay "dies" before mark_published
    }
    tokio::time::sleep(Duration::from_millis(1000)).await;
    let s3 = relay.run_once(&publisher).await.unwrap();
    let got = drain(&consumer, &queue_name, 2, Duration::from_secs(20)).await;
    let effects = consume(&db, &got).await;
    let same = got.iter().all(|e| claimed.first().is_some_and(|c| c.event_id == e.event_id));
    ok &= record(
        provider,
        "E2E-03-crash-replay-idempotent",
        "event re-published after lease expiry (2 deliveries); consumer applies it exactly once",
        claimed.len() == 1 && s3.published == 1 && got.len() == 2 && same && effects == 1,
        format!("claimed={} replay={s3:?} deliveries={} same_event={same} effects={effects}", claimed.len(), got.len()),
    );
    assert!(ok, "{provider}: end-to-end outbox scenario failed (see evidence)");
}

#[tokio::test]
async fn outbox_to_gcp_pubsub() {
    let Some(ep) = endpoint("AXIOM_TEST_GCP_ENDPOINT", "gcp-pubsub") else { return };
    let proxy = FaultProxy::start(upstream(&ep)).await.unwrap();
    scenario("gcp-pubsub", proxy, |url| axiom_cloud_gcp::GcpEmulator::loopback(url, "axiom-ci-tenant-a").unwrap().pubsub().unwrap()).await;
}

#[tokio::test]
async fn outbox_to_azure_storage_queue() {
    let Some(ep) = endpoint("AXIOM_TEST_AZURE_ENDPOINT", "azure-queue-floci") else { return };
    let proxy = FaultProxy::start(upstream(&ep)).await.unwrap();
    scenario("azure-queue-floci", proxy, |url| {
        axiom_cloud_azure::StorageQueue::new(&format!("{url}/devstoreaccount1-queue"), axiom_cloud_azure::Auth::EmulatorNone).unwrap()
    })
    .await;
}

#[tokio::test]
async fn outbox_to_aws_sqs() {
    let Some(ep) = endpoint("AXIOM_TEST_AWS_ENDPOINT", "aws-sqs") else { return };
    let proxy = FaultProxy::start(upstream(&ep)).await.unwrap();
    scenario("aws-sqs", proxy, |url| {
        axiom_cloud_aws::SqsQueue::from_client(axiom_cloud_aws::EmulatorEndpoint::loopback(url, "us-east-1").unwrap().sqs())
    })
    .await;
}
