//! M0.2: a back-channel logout received by ONE API instance reaches every instance through
//! PostgreSQL (migration 20261231000009). Real PostgreSQL via testkit; each "instance" has its
//! own pool and its own in-process RevocationSet. Synthetic sessions only.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use axiom_api::RevocationHub;
use axiom_evidence::Evidence;
use axiom_identity::{LogoutEvent, RevocationList, RevocationSet};
use axiom_testkit::TestDb;

const SUITE: &str = "api-session-revocation";
const CONTROLS: &[&str] = &["DIRECTIVE-6.2", "SOC2-CC6.2", "ISO27001-A.5.18", "OWASP-A07"];

fn record(id: &str, expected: &str, ok: bool, actual: String) {
    Evidence::new(SUITE, id).controls(CONTROLS).expected(expected).outcome(ok, actual.clone());
    assert!(ok, "{id}: expected {expected}; actual {actual}");
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

#[tokio::test]
async fn logout_on_one_instance_revokes_everywhere() {
    let db = TestDb::create().await;
    let a = RevocationHub::new(Arc::new(RevocationSet::new()), vec!["axiom-web".into()], 900)
        .with_store(db.pool_for("axiom_app", 2, None).await);
    let b = RevocationHub::new(Arc::new(RevocationSet::new()), vec!["axiom-web".into()], 900)
        .with_store(db.pool_for("axiom_app", 2, None).await);
    let iss = "https://id.test.invalid/realms/axiom".to_string();
    let ev = LogoutEvent {
        issuer: iss.clone(),
        session_id: Some("sid-p1".into()),
        subject: Some("u1".into()),
        token_id: "jti-p1".into(),
        issued_at: now(),
    };
    let sub_only =
        LogoutEvent { issuer: iss.clone(), session_id: None, subject: Some("u2".into()), token_id: "jti-p2".into(), issued_at: now() };

    let b_before = b.set().is_revoked(Some("sid-p1"), None);
    a.record(&ev).await.unwrap();
    a.record(&sub_only).await.unwrap();
    a.record(&ev).await.unwrap(); // the IdP retried: de-duplicated by (iss, jti)
    let a_local = a.set().is_revoked(Some("sid-p1"), None);
    let polled = b.poll_once().await.unwrap();
    let polled_again = b.poll_once().await.unwrap();
    let b_after = b.set().is_revoked(Some("sid-p1"), None);
    let b_sub_old = b.set().is_subject_revoked("u2", Some(now() - 10));
    let b_sub_new = b.set().is_subject_revoked("u2", Some(now() + 10));
    let b_other = b.set().is_revoked(Some("sid-other"), None);
    let ok = !b_before && a_local && polled == 2 && polled_again == 0 && b_after && b_sub_old && !b_sub_new && !b_other;
    record(
        "REV-001-cross-instance-propagation",
        "logout recorded by instance A is applied by instance B on its next poll (sid and sub-only), retries de-duplicated, unrelated sessions untouched",
        ok,
        format!(
            "b_before={b_before} a_local={a_local} polled={polled} again={polled_again} b_after={b_after} sub_old={b_sub_old} sub_new={b_sub_new} other={b_other}"
        ),
    );

    // REV-002: the table is owner-locked; the runtime role reaches it only through the functions.
    let app = db.pool_for("axiom_app", 1, None).await;
    let direct_read = sqlx::query("SELECT count(*) FROM axiom.session_revocations").fetch_one(&app).await;
    let direct_write = sqlx::query(
        "INSERT INTO axiom.session_revocations (issuer, session_id, token_id, issued_at, expires_at) VALUES ('x', 's', 'j', now(), now() + interval '1 hour')",
    )
    .execute(&app)
    .await;
    let bad_ttl: Result<Option<i64>, _> =
        sqlx::query_scalar("SELECT axiom.record_session_revocation('x', 's', NULL, 'j2', now(), 999999)").fetch_one(&app).await;
    let code = |e: &sqlx::Error| e.as_database_error().and_then(|d| d.code()).map(|c| c.to_string()).unwrap_or_default();
    let ok = direct_read.as_ref().err().map(code).as_deref() == Some("42501")
        && direct_write.as_ref().err().map(code).as_deref() == Some("42501")
        && bad_ttl.as_ref().err().map(code).as_deref() == Some("22023");
    record(
        "REV-002-store-owner-locked",
        "runtime role: direct SELECT/INSERT on session_revocations denied (42501); out-of-range lifetime refused (22023)",
        ok,
        format!(
            "read={:?} write={:?} ttl={:?}",
            direct_read.err().map(|e| code(&e)),
            direct_write.err().map(|e| code(&e)),
            bad_ttl.err().map(|e| code(&e))
        ),
    );
}
