//! Audit immutability and tamper detection against real PostgreSQL.

// Integration-test helpers outside #[test] fns: panicking on setup failure is the intent.
#![allow(clippy::unwrap_used)]

use axiom_audit::{AuditEvent, Decision, Outcome, append, append_standalone, verify_chain, verify_in_db};
use axiom_evidence::Evidence;
use axiom_tenancy::{ActorType, TenantContext, TenantId};
use axiom_testkit::TestDb;
use uuid::Uuid;

const SUITE: &str = "audit-integrity";
const CONTROLS: &[&str] = &["DIRECTIVE-6.7", "SOC2-CC7.2", "ISO27001-A.8.15", "ISO42001-A.6.2.8"];

fn ctx(t: Uuid, actor: &str) -> TenantContext {
    TenantContext::new(TenantId::from_uuid(t), actor, ActorType::Human, format!("corr-{actor}"))
}

fn ev(i: usize) -> AuditEvent {
    AuditEvent::new("entity", Some(format!("e-{i}")), "update", Decision::Allow, Outcome::Success)
        .policy("role:analyst")
        .prev_state(format!("before-{i}").as_bytes())
        .result_state(format!("after-{i}").as_bytes())
}

fn record(id: &str, expected: &str, ok: bool, actual: String) {
    Evidence::new(SUITE, id).controls(CONTROLS).expected(expected).outcome(ok, actual);
    assert!(ok, "{id}");
}

#[tokio::test]
async fn audit_chain_integrity() {
    let db = TestDb::create().await;
    let a = db.provision_tenant("audit-a").await;
    let b = db.provision_tenant("audit-b").await;

    // AU-001 concurrent appends produce one contiguous, valid chain.
    let mut handles = Vec::new();
    for i in 0..50 {
        let tdb = db.tdb.clone();
        handles.push(tokio::spawn(async move { append_standalone(&tdb, &ctx(a, &format!("user-{}", i % 5)), &ev(i)).await.unwrap() }));
    }
    let mut seqs: Vec<i64> = Vec::new();
    for h in handles {
        seqs.push(h.await.unwrap());
    }
    seqs.sort_unstable();
    let contiguous = seqs == (1..=50).collect::<Vec<i64>>();
    let mut tx = db.begin(&ctx(a, "verifier")).await.unwrap();
    let in_db = verify_in_db(&mut tx).await.unwrap();
    let independent = verify_chain(&mut tx).await.unwrap();
    tx.rollback().await.unwrap();
    record(
        "AU-001-concurrent-append-valid-chain",
        "50 contiguous seqs; SQL and independent Rust verification both ok",
        contiguous && in_db.ok && independent.ok && independent.checked == 50,
        format!("contiguous={contiguous} sql={in_db:?} rust={independent:?}"),
    );

    // AU-002 the runtime role cannot UPDATE/DELETE/TRUNCATE audit rows.
    let mut blocked = Vec::new();
    for stmt in ["UPDATE axiom.audit_events SET action = 'x'", "DELETE FROM axiom.audit_events", "TRUNCATE axiom.audit_events"] {
        let mut tx = db.begin(&ctx(a, "attacker")).await.unwrap();
        let r = sqlx::raw_sql(sqlx::AssertSqlSafe(stmt.to_string())).execute(tx.conn()).await;
        blocked.push(r.is_err());
        let _ = tx.rollback().await;
    }
    record("AU-002-runtime-role-cannot-mutate", "all three statements rejected", blocked.iter().all(|b| *b), format!("{blocked:?}"));

    // AU-003 even a superuser is stopped by the append-only trigger.
    let r1 = sqlx::query("UPDATE axiom.audit_events SET action = 'x' WHERE seq = 3").execute(&db.admin).await;
    let r2 = sqlx::query("DELETE FROM axiom.audit_events WHERE seq = 3").execute(&db.admin).await;
    let r3 = sqlx::query("TRUNCATE axiom.audit_events").execute(&db.admin).await;
    record(
        "AU-003-trigger-blocks-owner-and-superuser",
        "update/delete/truncate rejected by trigger",
        r1.is_err() && r2.is_err() && r3.is_err(),
        format!("{} {} {}", r1.is_err(), r2.is_err(), r3.is_err()),
    );

    // AU-004 tampering that bypasses the trigger is detected by both verifiers.
    sqlx::raw_sql(
        "ALTER TABLE axiom.audit_events DISABLE TRIGGER audit_events_append_only;
         SET row_security = off;
         UPDATE axiom.audit_events SET outcome = 'failure' WHERE seq = 17;
         ALTER TABLE axiom.audit_events ENABLE TRIGGER audit_events_append_only;",
    )
    .execute(&db.admin)
    .await
    .unwrap();
    let mut tx = db.begin(&ctx(a, "verifier")).await.unwrap();
    let in_db = verify_in_db(&mut tx).await.unwrap();
    let independent = verify_chain(&mut tx).await.unwrap();
    tx.rollback().await.unwrap();
    record(
        "AU-004-tamper-detected",
        "both verifiers report first_bad_seq = 17",
        !in_db.ok && !independent.ok && in_db.first_bad_seq == Some(17) && independent.first_bad_seq == Some(17),
        format!("sql={in_db:?} rust={independent:?}"),
    );

    // AU-005 deletion that bypasses the trigger is detected (gap in sequence).
    sqlx::raw_sql(
        "ALTER TABLE axiom.audit_events DISABLE TRIGGER audit_events_append_only;
         UPDATE axiom.audit_events SET outcome = 'success' WHERE seq = 17;
         DELETE FROM axiom.audit_events WHERE seq = 30;
         ALTER TABLE axiom.audit_events ENABLE TRIGGER audit_events_append_only;",
    )
    .execute(&db.admin)
    .await
    .unwrap();
    let mut tx = db.begin(&ctx(a, "verifier")).await.unwrap();
    let independent = verify_chain(&mut tx).await.unwrap();
    let in_db = verify_in_db(&mut tx).await.unwrap();
    tx.rollback().await.unwrap();
    record(
        "AU-005-deletion-detected",
        "verifiers report the break at seq 31 (row 30 missing)",
        independent.first_bad_seq == Some(31) && in_db.first_bad_seq == Some(31),
        format!("sql={in_db:?} rust={independent:?}"),
    );

    // AU-006 tenant B can neither read A's audit records nor write into A's chain.
    let mut tx = db.begin(&ctx(b, "user-b")).await.unwrap();
    let visible: i64 = sqlx::query_scalar("SELECT count(*) FROM axiom.audit_events").fetch_one(tx.conn()).await.unwrap();
    let seq = append(&mut tx, &ev(999)).await.unwrap();
    let tenant_of_new: Uuid =
        sqlx::query_scalar("SELECT tenant_id FROM axiom.audit_events WHERE seq = $1").bind(seq).fetch_one(tx.conn()).await.unwrap();
    tx.commit().await.unwrap();
    record(
        "AU-006-audit-tenant-isolation",
        "B sees 0 of A's rows; B's append starts B's own chain at seq 1",
        visible == 0 && seq == 1 && tenant_of_new == b,
        format!("visible={visible} new_seq={seq} tenant={tenant_of_new}"),
    );

    // AU-007 no context => append refused.
    let r =
        sqlx::query("SELECT axiom.append_audit(gen_random_uuid(),'x','human','r',null,'a','allow',null,'c',null,null,null,'success',null)")
            .execute(&db.app)
            .await;
    record("AU-007-append-requires-context", "append without tenant context raises", r.is_err(), format!("err={}", r.is_err()));

    // AU-008 records contain no payload columns: only hashes/refs (schema check).
    let cols: Vec<String> = sqlx::query_scalar(
        "SELECT column_name::text FROM information_schema.columns WHERE table_schema = 'axiom' AND table_name = 'audit_events' ORDER BY ordinal_position",
    )
    .fetch_all(&db.admin)
    .await
    .unwrap();
    let payloadish: Vec<&String> = cols.iter().filter(|c| c.contains("payload") || c.contains("body") || c.contains("data")).collect();
    record("AU-008-no-payload-columns", "no payload/body/data columns in audit_events", payloadish.is_empty(), format!("columns={cols:?}"));
}
