//! M0.4 durable principal status (disabled / offboarded) and subject-scoped, non-expiring
//! revocation marks (migration 20261231000012) against REAL PostgreSQL (testkit database,
//! migrations applied as axiom_migrator, runtime as axiom_app). Synthetic principals only.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use axiom_authorization::principals::{
    PRINCIPAL_ADMIN_CAPABILITY, PrincipalStatus, PrincipalStoreError, is_inactive, set_status, status, status_changes_since,
    subject_revoked_since,
};
use axiom_evidence::Evidence;
use axiom_tenancy::{ActorType, BoundPrincipal, TenantContext, TenantId, TenantTx};
use axiom_testkit::TestDb;
use chrono::{Duration, Utc};
use uuid::Uuid;

const SUITE: &str = "authz-m04-principal-status";
const CONTROLS: &[&str] = &["DIRECTIVE-M0.4-AUTHZ", "SOC2-CC6.2", "SOC2-CC6.3", "ISO27001-A.5.18", "ISO27001-A.8.2", "OWASP-A01"];

fn record(id: &str, expected: &str, ok: bool, actual: String) {
    Evidence::new(SUITE, id).controls(CONTROLS).expected(expected).outcome(ok, actual.clone());
    assert!(ok, "{id}: expected {expected}; actual {actual}");
}

async fn begin(db: &TestDb, tenant: Uuid, id: &str, kind: ActorType, mfa: bool, caps: &[&str]) -> TenantTx {
    let ctx = TenantContext::new(TenantId::from_uuid(tenant), id, kind, format!("m04-{}", Uuid::new_v4().simple()));
    let mut p = BoundPrincipal::new(id, kind, mfa);
    for c in caps {
        p = p.with_capability(c);
    }
    db.tdb.begin_as(&ctx, &p).await.expect("tenant-bound transaction")
}

type Writer<'a> = (&'a str, ActorType, bool, &'a [&'a str]);

async fn try_set(db: &TestDb, tenant: Uuid, w: Writer<'_>, subject: &str, s: PrincipalStatus) -> Result<i64, PrincipalStoreError> {
    let mut tx = begin(db, tenant, w.0, w.1, w.2, w.3).await;
    let r = set_status(&mut tx, subject, s, "synthetic offboarding test").await;
    if r.is_ok() {
        tx.commit().await.unwrap();
    } else {
        tx.rollback().await.unwrap();
    }
    r
}

async fn inactive(db: &TestDb, tenant: Uuid, subject: &str) -> bool {
    let mut tx = begin(db, tenant, "svc:reader", ActorType::Service, false, &[]).await;
    let v = is_inactive(&mut tx, subject).await.unwrap();
    tx.rollback().await.unwrap();
    v
}

#[tokio::test]
async fn principal_status_is_durable_tenant_scoped_and_admin_only() {
    let db = TestDb::create().await;
    let alpha = db.provision_tenant("alpha").await;
    let beta = db.provision_tenant("beta").await;
    let cap = [PRINCIPAL_ADMIN_CAPABILITY];

    // Writers: only an MFA human with the capability, never for itself.
    let no_cap = try_set(&db, alpha, ("ada", ActorType::Human, true, &[]), "carol", PrincipalStatus::Disabled).await;
    let no_mfa = try_set(&db, alpha, ("ada", ActorType::Human, false, &cap), "carol", PrincipalStatus::Disabled).await;
    let agent = try_set(&db, alpha, ("agent.x", ActorType::Agent, true, &cap), "carol", PrincipalStatus::Disabled).await;
    let service = try_set(&db, alpha, ("svc:x", ActorType::Service, true, &cap), "carol", PrincipalStatus::Disabled).await;
    let own = try_set(&db, alpha, ("ada", ActorType::Human, true, &cap), "ada", PrincipalStatus::Active).await;
    let before = inactive(&db, alpha, "carol").await;
    let ok_set = try_set(&db, alpha, ("ada", ActorType::Human, true, &cap), "carol", PrincipalStatus::Offboarded).await;
    let after = inactive(&db, alpha, "carol").await;
    let other_tenant = inactive(&db, beta, "carol").await;
    let mut tx = begin(&db, alpha, "ada", ActorType::Human, true, &[]).await;
    let cur = status(&mut tx, "carol").await.unwrap();
    tx.rollback().await.unwrap();

    // Append-only, even for the owner role through the runtime path.
    let upd = sqlx::query("UPDATE axiom.principal_status_events SET status = 'active'").execute(&db.app).await;
    let del = sqlx::query("DELETE FROM axiom.principal_status_events").execute(&db.app).await;

    // Unbound transaction context: fails closed (no tenant -> inactive).
    let unbound: bool = sqlx::query_scalar("SELECT axiom.principal_inactive('nobody')").fetch_one(&db.app).await.unwrap();

    // Re-activation by an MFA admin lifts it.
    let react = try_set(&db, alpha, ("ada", ActorType::Human, true, &cap), "carol", PrincipalStatus::Active).await;
    let reactivated = !inactive(&db, alpha, "carol").await;

    // Feed for API instances: tenant + subject + status only, ordered.
    let feed = status_changes_since(&db.app, 0).await.unwrap();
    let feed_ok = feed.len() == 2
        && feed[0].tenant_id == alpha
        && feed[0].subject == "carol"
        && feed[0].status == PrincipalStatus::Offboarded
        && feed[1].status == PrincipalStatus::Active
        && status_changes_since(&db.app, feed[1].seq).await.unwrap().is_empty();
    let direct_feed = sqlx::query("SELECT * FROM axiom.principal_status_feed").fetch_all(&db.app).await;

    let ok = matches!(no_cap, Err(PrincipalStoreError::Forbidden))
        && matches!(no_mfa, Err(PrincipalStoreError::Forbidden))
        && matches!(agent, Err(PrincipalStoreError::Forbidden))
        && matches!(service, Err(PrincipalStoreError::Forbidden))
        && matches!(own, Err(PrincipalStoreError::Forbidden))
        && !before
        && ok_set.is_ok()
        && after
        && !other_tenant
        && cur.as_ref().is_some_and(|(s, _, by)| *s == PrincipalStatus::Offboarded && by == "ada")
        && upd.is_err()
        && del.is_err()
        && unbound
        && react.is_ok()
        && reactivated
        && feed_ok
        && direct_feed.is_err();
    record(
        "M04-PS-001-principal-status",
        "only an MFA human with principals.administer sets another principal's status (agent/service/no-MFA/no-cap/self refused); newest row wins; tenant-scoped; append-only; unbound fails closed; feed carries tenant+subject+status and is unreadable directly",
        ok,
        format!(
            "no_cap={no_cap:?} no_mfa={no_mfa:?} agent={agent:?} service={service:?} own={own:?} before={before} set={ok_set:?} after={after} beta={other_tenant} cur={cur:?} upd_err={} del_err={} unbound={unbound} react={react:?} reactivated={reactivated} feed={feed:?} direct_feed_err={}",
            upd.is_err(),
            del.is_err(),
            direct_feed.is_err()
        ),
    );
}

#[tokio::test]
async fn subject_revocation_marks_outlive_the_revocation_ttl() {
    let db = TestDb::create().await;
    let alpha = db.provision_tenant("alpha").await;
    let attested_at = Utc::now() - Duration::minutes(10);
    let issued = Utc::now() - Duration::minutes(5);
    let _: Option<i64> = sqlx::query_scalar("SELECT axiom.record_session_revocation($1, NULL, $2, $3, $4, 60)")
        .bind("https://idp.example.test/realms/axiom")
        .bind("olga")
        .bind(format!("jti-{}", Uuid::new_v4()))
        .bind(issued)
        .fetch_one(&db.app)
        .await
        .unwrap();
    // A sid-only logout carries no subject: it never marks a subject.
    let _: Option<i64> = sqlx::query_scalar("SELECT axiom.record_session_revocation($1, 'sid-1', NULL, $2, $3, 60)")
        .bind("https://idp.example.test/realms/axiom")
        .bind(format!("jti-{}", Uuid::new_v4()))
        .bind(issued)
        .fetch_one(&db.app)
        .await
        .unwrap();
    // Simulate the TTL lapsing: the revocation rows are gone (admin connection, tamper-only path).
    sqlx::query("DELETE FROM axiom.session_revocations").execute(&db.admin).await.unwrap();
    let mut tx = begin(&db, alpha, "svc:reader", ActorType::Service, false, &[]).await;
    let after_attest = subject_revoked_since(&mut tx, "olga", attested_at).await.unwrap();
    let reattested_later = subject_revoked_since(&mut tx, "olga", Utc::now()).await.unwrap();
    let other = subject_revoked_since(&mut tx, "bob", attested_at).await.unwrap();
    tx.rollback().await.unwrap();
    let direct = sqlx::query("SELECT * FROM axiom.subject_revocation_marks").fetch_all(&db.app).await;
    let ok = after_attest && !reattested_later && !other && direct.is_err();
    record(
        "M04-PS-002-durable-subject-revocation",
        "a subject logout issued after an attestation still counts after the revocation row expired (only a later attestation clears it); other subjects unaffected; marks table unreadable by the runtime role",
        ok,
        format!("after_attest={after_attest} later={reattested_later} other={other} direct_err={}", direct.is_err()),
    );
}
