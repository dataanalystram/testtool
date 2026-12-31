//! M0.1 audit & policy protection against real PostgreSQL:
//! checkpoints detect truncation and consistent rewrites that self-verification cannot;
//! denial evidence survives a rolled-back business transaction; policy approvals and
//! acknowledgements are bound to the authenticated principal.

// Integration-test helpers outside #[test] fns: panicking on setup failure is the intent.
#![allow(clippy::unwrap_used)]

use axiom_audit::{
    AuditError, AuditEvent, CheckpointSigner, Decision, Outcome, append, append_standalone, checkpoint, verify_against_checkpoints,
    verify_chain,
};
use axiom_evidence::Evidence;
use axiom_tenancy::{ActorType, BoundPrincipal, TenancyError, TenantContext, TenantId};
use axiom_testkit::TestDb;
use uuid::Uuid;

const SUITE: &str = "audit-m01";
const CONTROLS: &[&str] = &["DIRECTIVE-M0.1-AUDIT", "SOC2-CC7.2", "SOC2-CC4.1", "ISO27001-A.8.15", "ISO27001-A.5.33", "ISO42001-A.6.2.8"];
const PA_SUITE: &str = "policy-approvals";
const PA_CONTROLS: &[&str] = &["DIRECTIVE-M0.1-POLICY", "SOC2-CC1.4", "SOC2-CC5.3", "ISO27001-A.5.1", "ISO27001-A.5.4"];

fn ctx(t: Uuid, actor: &str) -> TenantContext {
    TenantContext::new(TenantId::from_uuid(t), actor, ActorType::Human, format!("corr-{actor}"))
}

fn ev(i: usize) -> AuditEvent {
    AuditEvent::new("entity", Some(format!("e-{i}")), "update", Decision::Allow, Outcome::Success).policy("role:analyst")
}

fn record(suite: &str, controls: &[&str], id: &str, expected: &str, ok: bool, actual: String) {
    Evidence::new(suite, id).controls(controls).expected(expected).outcome(ok, actual.clone());
    assert!(ok, "{id}: expected {expected}; actual {actual}");
}

async fn append_n(db: &TestDb, t: Uuid, n: usize) {
    for i in 0..n {
        append_standalone(&db.tdb, &ctx(t, "writer"), &ev(i)).await.unwrap();
    }
}

async fn admin_sql(db: &TestDb, sql: String) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql)).execute(&db.admin).await.unwrap();
}

#[tokio::test]
async fn checkpoints_detect_what_the_chain_cannot() {
    let db = TestDb::create().await;
    let a = db.provision_tenant("cp-a").await;
    let c = db.provision_tenant("cp-c").await;
    let e = db.provision_tenant("cp-e").await;
    let (signer, _pkcs8) = CheckpointSigner::generate("audit-cp-1").unwrap();
    let verifier = signer.verifier();

    // AU-101 checkpoint of an intact chain verifies.
    append_n(&db, a, 5).await;
    let mut tx = db.begin(&ctx(a, "verifier")).await.unwrap();
    let cp1 = checkpoint(&mut tx, &signer).await.unwrap();
    let st = verify_against_checkpoints(&mut tx, &verifier, std::slice::from_ref(&cp1)).await.unwrap();
    tx.rollback().await.unwrap();
    record(
        SUITE,
        CONTROLS,
        "AU-101-checkpoint-verifies",
        "seq 5 checkpoint verifies",
        st.ok && cp1.seq == 5,
        format!("cp={cp1:?} st={st:?}"),
    );

    // AU-102 tail truncation by a superuser (triggers disabled, chain head rewound): the chain
    // still self-verifies (tamper-EVIDENT limit), the checkpoint detects the missing tail.
    append_n(&db, a, 3).await;
    let mut tx = db.begin(&ctx(a, "verifier")).await.unwrap();
    let cp2 = checkpoint(&mut tx, &signer).await.unwrap();
    tx.rollback().await.unwrap();
    admin_sql(
        &db,
        format!(
            "ALTER TABLE axiom.audit_events DISABLE TRIGGER audit_events_append_only;
             DELETE FROM axiom.audit_events WHERE tenant_id = '{a}' AND seq > 6;
             UPDATE axiom.audit_chain_heads h SET last_seq = 6, last_hash = e.hash FROM axiom.audit_events e
              WHERE h.tenant_id = '{a}' AND e.tenant_id = '{a}' AND e.seq = 6;
             ALTER TABLE axiom.audit_events ENABLE TRIGGER audit_events_append_only;"
        ),
    )
    .await;
    let mut tx = db.begin(&ctx(a, "verifier")).await.unwrap();
    let self_check = verify_chain(&mut tx).await.unwrap();
    let st = verify_against_checkpoints(&mut tx, &verifier, &[cp1.clone(), cp2.clone()]).await.unwrap();
    tx.rollback().await.unwrap();
    let ok = cp2.seq == 8 && self_check.ok && self_check.checked == 6 && !st.ok && st.problems.iter().any(|p| p.contains("seq 8 missing"));
    record(
        SUITE,
        CONTROLS,
        "AU-102-truncation-detected-by-checkpoint",
        "chain self-verifies after truncation to 6; checkpoint at seq 8 reports it missing",
        ok,
        format!("self={self_check:?} st={st:?}"),
    );

    // AU-103 consistent rewrite: a superuser edits row 2 and recomputes every later hash and the
    // chain head. Self-verification passes; the checkpoint detects the rewrite.
    append_n(&db, c, 4).await;
    let mut tx = db.begin(&ctx(c, "verifier")).await.unwrap();
    let cp_c = checkpoint(&mut tx, &signer).await.unwrap();
    tx.rollback().await.unwrap();
    admin_sql(
        &db,
        format!(
            "ALTER TABLE axiom.audit_events DISABLE TRIGGER audit_events_append_only;
             UPDATE axiom.audit_events SET action = 'forged' WHERE tenant_id = '{c}' AND seq = 2;
             DO $$
             DECLARE r axiom.audit_events; v_prev bytea := axiom.audit_genesis('{c}'::uuid);
             BEGIN
               FOR r IN SELECT * FROM axiom.audit_events WHERE tenant_id = '{c}' ORDER BY seq LOOP
                 r.prev_hash := v_prev;
                 r.hash := sha256(v_prev || convert_to(axiom.audit_canonical(r), 'UTF8'));
                 UPDATE axiom.audit_events SET prev_hash = r.prev_hash, hash = r.hash WHERE tenant_id = r.tenant_id AND seq = r.seq;
                 v_prev := r.hash;
               END LOOP;
               UPDATE axiom.audit_chain_heads SET last_hash = v_prev WHERE tenant_id = '{c}';
             END $$;
             ALTER TABLE axiom.audit_events ENABLE TRIGGER audit_events_append_only;"
        ),
    )
    .await;
    let mut tx = db.begin(&ctx(c, "verifier")).await.unwrap();
    let self_check = verify_chain(&mut tx).await.unwrap();
    let st = verify_against_checkpoints(&mut tx, &verifier, std::slice::from_ref(&cp_c)).await.unwrap();
    tx.rollback().await.unwrap();
    let ok = self_check.ok && !st.ok && st.problems.iter().any(|p| p.contains("rewritten"));
    record(
        SUITE,
        CONTROLS,
        "AU-103-consistent-rewrite-detected-by-checkpoint",
        "self-verification passes after a full recompute; checkpoint reports seq 4 rewritten",
        ok,
        format!("self={self_check:?} st={st:?}"),
    );

    // AU-104 checkpoints cannot be forged: another key, an edited seq, or another tenant's checkpoint.
    let (other, _) = CheckpointSigner::generate("audit-cp-1").unwrap();
    let mut edited = cp1.clone();
    edited.seq = 3;
    let mut tx = db.begin(&ctx(a, "verifier")).await.unwrap();
    let wrong_key = verify_against_checkpoints(&mut tx, &other.verifier(), std::slice::from_ref(&cp1)).await.unwrap();
    let edited_st = verify_against_checkpoints(&mut tx, &verifier, std::slice::from_ref(&edited)).await.unwrap();
    let foreign = verify_against_checkpoints(&mut tx, &verifier, std::slice::from_ref(&cp_c)).await.unwrap();
    tx.rollback().await.unwrap();
    let ok = !wrong_key.ok && !edited_st.ok && !foreign.ok && !verifier.verify(&edited);
    record(
        SUITE,
        CONTROLS,
        "AU-104-checkpoint-forgery-rejected",
        "wrong key, edited checkpoint and another tenant's checkpoint all rejected",
        ok,
        format!("wrong_key={:?} edited={:?} foreign={:?}", wrong_key.problems, edited_st.problems, foreign.problems),
    );

    // AU-105 the signer refuses to checkpoint a chain that is already broken.
    append_n(&db, e, 2).await;
    admin_sql(
        &db,
        format!(
            "ALTER TABLE axiom.audit_events DISABLE TRIGGER audit_events_append_only;
             UPDATE axiom.audit_events SET outcome = 'failure' WHERE tenant_id = '{e}' AND seq = 1;
             ALTER TABLE axiom.audit_events ENABLE TRIGGER audit_events_append_only;"
        ),
    )
    .await;
    let mut tx = db.begin(&ctx(e, "verifier")).await.unwrap();
    let refused = checkpoint(&mut tx, &signer).await;
    tx.rollback().await.unwrap();
    record(
        SUITE,
        CONTROLS,
        "AU-105-no-checkpoint-of-broken-chain",
        "ChainBroken(Some(1))",
        matches!(refused, Err(AuditError::ChainBroken(Some(1)))),
        format!("{refused:?}"),
    );

    // AU-106 concurrent writers while checkpoints are taken: every checkpoint verifies afterwards.
    let f = db.provision_tenant("cp-f").await;
    let mut handles = Vec::new();
    for i in 0..40 {
        let tdb = db.tdb.clone();
        handles.push(tokio::spawn(async move { append_standalone(&tdb, &ctx(f, &format!("w{}", i % 4)), &ev(i)).await.unwrap() }));
    }
    let mut cps = Vec::new();
    for _ in 0..3 {
        let mut tx = db.begin(&ctx(f, "verifier")).await.unwrap();
        cps.push(checkpoint(&mut tx, &signer).await.unwrap());
        tx.rollback().await.unwrap();
    }
    for h in handles {
        h.await.unwrap();
    }
    let mut tx = db.begin(&ctx(f, "verifier")).await.unwrap();
    let st = verify_against_checkpoints(&mut tx, &verifier, &cps).await.unwrap();
    tx.rollback().await.unwrap();
    record(
        SUITE,
        CONTROLS,
        "AU-106-concurrent-writes-with-checkpoints",
        "40 concurrent appends, 3 interleaved checkpoints, all verify against the final chain of 40",
        st.ok && st.chain.checked == 40,
        format!("cps={:?} st={st:?}", cps.iter().map(|c| c.seq).collect::<Vec<_>>()),
    );
}

#[tokio::test]
async fn denial_evidence_survives_business_rollback() {
    let db = TestDb::create().await;
    let t = db.provision_tenant("deny-ev").await;
    // A business transaction does work, then a security check denies the next step.
    let mut biz = db.begin(&ctx(t, "mallory")).await.unwrap();
    sqlx::query("INSERT INTO axiom.object_types (api_name, display_name) VALUES ('doomed', 'Doomed')").execute(biz.conn()).await.unwrap();
    // The denial is written through a separate tenant-bound transaction that commits on its own.
    append_standalone(
        &db.tdb,
        &ctx(t, "mallory"),
        &AuditEvent::new("entity", Some("e2".into()), "delete", Decision::Deny, Outcome::Denied).policy("NoMatchingGrant"),
    )
    .await
    .unwrap();
    // The business transaction's own audit row (appended after the denial: the chain-head row lock
    // it takes would otherwise serialise the standalone denial behind it) rolls back with it.
    append(&mut biz, &AuditEvent::new("entity", Some("e1".into()), "update", Decision::Allow, Outcome::Success)).await.unwrap();
    biz.rollback().await.unwrap();
    let mut tx = db.begin(&ctx(t, "auditor")).await.unwrap();
    let types: i64 =
        sqlx::query_scalar("SELECT count(*) FROM axiom.object_types WHERE api_name = 'doomed'").fetch_one(tx.conn()).await.unwrap();
    let rows: Vec<(String, String, String)> =
        sqlx::query_as("SELECT action, decision, outcome FROM axiom.audit_events ORDER BY seq").fetch_all(tx.conn()).await.unwrap();
    let chain = verify_chain(&mut tx).await.unwrap();
    tx.rollback().await.unwrap();
    let ok = types == 0 && rows == vec![("delete".to_string(), "deny".to_string(), "denied".to_string())] && chain.ok;
    record(
        SUITE,
        CONTROLS,
        "AU-107-denial-survives-rollback",
        "business write and its in-transaction audit row rolled back; the standalone denial row persists; chain intact",
        ok,
        format!("types={types} rows={rows:?} chain={chain:?}"),
    );
}

fn code(e: &sqlx::Error) -> String {
    e.as_database_error().and_then(|d| d.code()).map(|c| c.to_string()).unwrap_or_default()
}

const APPROVE_SQL: &str = "SELECT axiom.approve_policy_document('pol-isp', $1, 'Information Security Policy', repeat('a', 64), 'compliance/policies/POL-ISP.md', current_date)";

#[tokio::test]
async fn policy_approvals_bound_to_principals() {
    let db = TestDb::create().await;
    let t = db.provision_tenant("policy").await;
    let approver = BoundPrincipal::new("alice@customer", ActorType::Human, true).with_capability("policy.approve");

    // PA-001 the runtime role can no longer insert approvals or acknowledgements directly.
    let mut tx = db.begin(&ctx(t, "alice@customer")).await.unwrap();
    let direct = sqlx::query(
        "INSERT INTO axiom.policy_documents (policy_key, version, title, content_sha256, source_ref, approved_by, approved_at, approval_ref, effective_from)
         VALUES ('pol-x', '1', 'x', repeat('a', 64), 'x', 'ceo', now(), 'fake', current_date)",
    )
    .execute(tx.conn())
    .await;
    tx.rollback().await.unwrap();
    let mut tx = db.begin(&ctx(t, "alice@customer")).await.unwrap();
    let direct_ack =
        sqlx::query("INSERT INTO axiom.policy_acknowledgements (policy_document_id, principal_id) VALUES (gen_random_uuid(), 'bob')")
            .execute(tx.conn())
            .await;
    tx.rollback().await.unwrap();
    let ok = direct.as_ref().err().map(code).as_deref() == Some("42501") && direct_ack.as_ref().err().map(code).as_deref() == Some("42501");
    record(
        PA_SUITE,
        PA_CONTROLS,
        "PA-001-no-direct-inserts",
        "42501 for both",
        ok,
        format!("doc={:?} ack={:?}", direct.err().map(|e| code(&e)), direct_ack.err().map(|e| code(&e))),
    );

    // PA-002 approval without, or with an insufficient, bound principal is refused.
    let mut results = Vec::new();
    let mut tx = db.begin(&ctx(t, "alice@customer")).await.unwrap();
    results.push(("no-principal", sqlx::query(APPROVE_SQL).bind("0").execute(tx.conn()).await.err().map(|e| code(&e))));
    tx.rollback().await.unwrap();
    for (label, p) in [
        ("no-mfa", BoundPrincipal::new("alice@customer", ActorType::Human, false).with_capability("policy.approve")),
        ("no-capability", BoundPrincipal::new("alice@customer", ActorType::Human, true)),
        ("agent", BoundPrincipal::new("alice@customer", ActorType::Agent, true).with_capability("policy.approve")),
    ] {
        let mut tx = db.tdb.begin_as(&ctx(t, "alice@customer"), &p).await.unwrap();
        results.push((label, sqlx::query(APPROVE_SQL).bind("0").execute(tx.conn()).await.err().map(|e| code(&e))));
        tx.rollback().await.unwrap();
    }
    let ok = results.iter().all(|(_, c)| c.as_deref() == Some("42501"));
    record(PA_SUITE, PA_CONTROLS, "PA-002-approval-needs-mfa-human-with-capability", "42501 for each", ok, format!("{results:?}"));

    // PA-003 a proper approval records the bound principal, not a parameter.
    let mut tx = db.tdb.begin_as(&ctx(t, "alice@customer"), &approver).await.unwrap();
    let doc: Uuid = sqlx::query_scalar(APPROVE_SQL).bind("1").fetch_one(tx.conn()).await.unwrap();
    let row: (String, Option<String>, Option<bool>, String) =
        sqlx::query_as("SELECT approved_by, approver_kind, approver_mfa, approval_ref FROM axiom.policy_documents WHERE id = $1")
            .bind(doc)
            .fetch_one(tx.conn())
            .await
            .unwrap();
    tx.commit().await.unwrap();
    let ok = row.0 == "alice@customer" && row.1.as_deref() == Some("human") && row.2 == Some(true) && row.3.starts_with("pa_");
    record(PA_SUITE, PA_CONTROLS, "PA-003-approval-identity-from-binding", "approved_by = bound principal", ok, format!("{row:?}"));

    // PA-004 acknowledgements record the bound human only.
    let bob = BoundPrincipal::new("bob@customer", ActorType::Human, false);
    let mut tx = db.tdb.begin_as(&ctx(t, "bob@customer"), &bob).await.unwrap();
    let ack: Uuid = sqlx::query_scalar("SELECT axiom.acknowledge_policy($1)").bind(doc).fetch_one(tx.conn()).await.unwrap();
    let who: String = sqlx::query_scalar("SELECT principal_id FROM axiom.policy_acknowledgements WHERE id = $1")
        .bind(ack)
        .fetch_one(tx.conn())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let svc = BoundPrincipal::new("svc-1", ActorType::Service, false);
    let mut tx = db.tdb.begin_as(&ctx(t, "svc-1"), &svc).await.unwrap();
    let svc_ack = sqlx::query("SELECT axiom.acknowledge_policy($1)").bind(doc).execute(tx.conn()).await.err().map(|e| code(&e));
    tx.rollback().await.unwrap();
    let ok = who == "bob@customer" && svc_ack.as_deref() == Some("42501");
    record(
        PA_SUITE,
        PA_CONTROLS,
        "PA-004-acknowledgement-identity-from-binding",
        "ack by bob recorded as bob; service refused",
        ok,
        format!("who={who} svc={svc_ack:?}"),
    );

    // PA-005 principal tokens cannot be moved or doubled.
    let mut problems = Vec::new();
    // another transaction id
    let mut tx = db.begin(&ctx(t, "alice@customer")).await.unwrap();
    let x = tx.xact().await.unwrap();
    let tok = db.binder.mint_principal(TenantId::from_uuid(t), x + 1, &approver).unwrap();
    let r = sqlx::query("SELECT axiom.bind_principal($1)").bind(&tok).execute(tx.conn()).await.err().map(|e| code(&e));
    tx.rollback().await.unwrap();
    if r.as_deref() != Some("42501") {
        problems.push(format!("other xact: {r:?}"));
    }
    // another tenant
    let other = db.provision_tenant("policy-other").await;
    let mut tx = db.begin(&ctx(t, "alice@customer")).await.unwrap();
    let x = tx.xact().await.unwrap();
    let tok = db.binder.mint_principal(TenantId::from_uuid(other), x, &approver).unwrap();
    let r = sqlx::query("SELECT axiom.bind_principal($1)").bind(&tok).execute(tx.conn()).await.err().map(|e| code(&e));
    tx.rollback().await.unwrap();
    if r.as_deref() != Some("42501") {
        problems.push(format!("other tenant: {r:?}"));
    }
    // no tenant binding at all
    let mut raw = db.app.begin().await.unwrap();
    let x: i64 = sqlx::query_scalar("SELECT pg_current_xact_id()::text::bigint").fetch_one(&mut *raw).await.unwrap();
    let tok = db.binder.mint_principal(TenantId::from_uuid(t), x, &approver).unwrap();
    let r = sqlx::query("SELECT axiom.bind_principal($1)").bind(&tok).execute(&mut *raw).await.err().map(|e| code(&e));
    raw.rollback().await.unwrap();
    if r.as_deref() != Some("42501") {
        problems.push(format!("unbound: {r:?}"));
    }
    // twice
    let mut tx = db.tdb.begin_as(&ctx(t, "alice@customer"), &approver).await.unwrap();
    let again = tx.bind_principal(&db.binder, &approver).await;
    tx.rollback().await.unwrap();
    if !matches!(&again, Err(TenancyError::PrincipalRejected(m)) if m.contains("already bound")) {
        problems.push(format!("twice: {again:?}"));
    }
    // principal different from the authenticated context actor (refused before the database)
    let mismatch = db.tdb.begin_as(&ctx(t, "mallory"), &approver).await;
    if !matches!(mismatch, Err(TenancyError::InvalidPrincipal)) {
        problems.push(format!("actor mismatch: {:?}", mismatch.err()));
    }
    // forged signature
    let mut tx = db.begin(&ctx(t, "alice@customer")).await.unwrap();
    let x = tx.xact().await.unwrap();
    let mut tok = db.binder.mint_principal(TenantId::from_uuid(t), x, &approver).unwrap();
    let last = tok.pop().unwrap();
    tok.push(if last == '0' { '1' } else { '0' });
    let r = sqlx::query("SELECT axiom.bind_principal($1)").bind(&tok).execute(tx.conn()).await.err().map(|e| code(&e));
    tx.rollback().await.unwrap();
    if r.as_deref() != Some("42501") {
        problems.push(format!("forged: {r:?}"));
    }
    record(
        PA_SUITE,
        PA_CONTROLS,
        "PA-005-principal-token-bound-to-transaction-and-tenant",
        "42501 for other xact / other tenant / unbound / forged; second bind and actor mismatch refused",
        problems.is_empty(),
        format!("{problems:?}"),
    );
}
