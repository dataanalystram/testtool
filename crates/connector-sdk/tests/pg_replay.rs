//! Durable webhook replay guard against real PostgreSQL 18 (CI): a delivery is accepted once,
//! a replay is refused by a second guard instance (another replica / after restart), an
//! expired record is taken over, concurrent duplicates accept exactly once, and the records are
//! tenant-isolated by RLS with no DELETE grant. Synthetic keys only.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

use axiom_connector_sdk::pg_replay::PgReplayGuard;
use axiom_connector_sdk::webhook::{ReplayGuard, delivery_key};
use axiom_tenancy::{ActorType, TenantContext, TenantId};
use axiom_testkit::TestDb;
use chrono::{DateTime, Utc};
use uuid::Uuid;

fn ctx(t: Uuid) -> TenantContext {
    TenantContext::new(TenantId::from_uuid(t), "webhook-receiver", ActorType::Service, "corr-webhook-test")
}

#[tokio::test]
async fn pg_replay_guard_is_durable_expiring_concurrent_safe_and_tenant_isolated() {
    let db = TestDb::create().await;
    let a = db.provision_tenant("whk-a").await;
    let b = db.provision_tenant("whk-b").await;
    let t0 = DateTime::<Utc>::from_timestamp(1_800_000_000, 0).unwrap();
    let key = delivery_key("hubspot", "c2lnbmF0dXJlLXN5bnRoZXRpYw==", "1800000000000");

    let g1 = PgReplayGuard::new(db.tdb.clone(), ctx(a), "hubspot", Duration::from_secs(600)).unwrap();
    g1.check_and_record(&key, t0).await.unwrap();
    // A different guard instance (another replica, or after a restart) still refuses the replay.
    let g2 = PgReplayGuard::new(db.tdb.clone(), ctx(a), "hubspot", Duration::from_secs(600)).unwrap();
    assert!(g2.check_and_record(&key, t0 + chrono::Duration::seconds(30)).await.is_err());
    // After retention the record is taken over (the delivery's own timestamp check rejects it anyway).
    g2.check_and_record(&key, t0 + chrono::Duration::seconds(601)).await.unwrap();
    assert!(g1.check_and_record(&key, t0 + chrono::Duration::seconds(602)).await.is_err());

    // Retention below the minimum is raised: a 1 s retention still refuses a replay at +5 min.
    let short = PgReplayGuard::new(db.tdb.clone(), ctx(a), "hubspot", Duration::from_secs(1)).unwrap();
    let k2 = delivery_key("hubspot", "b3RoZXItc2lnbmF0dXJl", "1800000000000");
    short.check_and_record(&k2, t0).await.unwrap();
    assert!(short.check_and_record(&k2, t0 + chrono::Duration::seconds(300)).await.is_err());

    // Concurrent duplicates: exactly one is accepted.
    let k3 = delivery_key("hubspot", "Y29uY3VycmVudA==", "1800000000000");
    let mut handles = Vec::new();
    for _ in 0..8 {
        let g = PgReplayGuard::new(db.tdb.clone(), ctx(a), "hubspot", Duration::from_secs(600)).unwrap();
        let k = k3.clone();
        handles.push(tokio::spawn(async move { g.check_and_record(&k, t0).await.is_ok() }));
    }
    let mut accepted = 0;
    for h in handles {
        if h.await.unwrap() {
            accepted += 1;
        }
    }
    assert_eq!(accepted, 1, "exactly one concurrent duplicate may be accepted");

    // Tenant B: its own namespace (same key accepted once), and A's rows are invisible.
    let gb = PgReplayGuard::new(db.tdb.clone(), ctx(b), "hubspot", Duration::from_secs(600)).unwrap();
    gb.check_and_record(&key, t0).await.unwrap();
    let mut tx = db.begin(&ctx(b)).await.unwrap();
    let visible: i64 = sqlx::query_scalar("SELECT count(*) FROM axiom.connector_webhook_deliveries").fetch_one(tx.conn()).await.unwrap();
    let updated =
        sqlx::query("UPDATE axiom.connector_webhook_deliveries SET expires_at = expires_at + interval '1 day' WHERE delivery_key <> $1")
            .bind(&key)
            .execute(tx.conn())
            .await
            .unwrap();
    tx.rollback().await.unwrap();
    assert_eq!(visible, 1, "tenant B sees only its own record");
    assert_eq!(updated.rows_affected(), 0, "tenant B cannot touch tenant A's records");

    // A forged cross-tenant insert is refused; malformed keys are refused; DELETE is not granted.
    let mut tx = db.begin(&ctx(b)).await.unwrap();
    let forged = sqlx::query(
        "INSERT INTO axiom.connector_webhook_deliveries (tenant_id, connector, delivery_key, received_at, expires_at)
         VALUES ($1, 'hubspot', $2, now(), now() + interval '10 minutes')",
    )
    .bind(a)
    .bind(delivery_key("hubspot", "Zm9yZ2Vk", "1"))
    .execute(tx.conn())
    .await;
    tx.rollback().await.unwrap();
    assert!(forged.is_err(), "cross-tenant insert must fail");
    let bad = PgReplayGuard::new(db.tdb.clone(), ctx(a), "hubspot", Duration::from_secs(600)).unwrap();
    assert!(bad.check_and_record("not-a-delivery-key", t0).await.is_err());
    let mut tx = db.begin(&ctx(a)).await.unwrap();
    let del = sqlx::query("DELETE FROM axiom.connector_webhook_deliveries").execute(tx.conn()).await;
    tx.rollback().await.unwrap();
    assert!(del.is_err(), "DELETE must be refused");
}
