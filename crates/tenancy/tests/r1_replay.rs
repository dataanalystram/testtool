//! R1 (M0.1): a tenant-binding token can never bind twice - not after a commit, a full rollback,
//! a savepoint rollback, a killed backend, or concurrently - and it binds only in the deployment,
//! isolation mode, database and login it was minted for. Token expiry and binding lifetime have
//! explicit, tested semantics. See ADR-007 and migrations/20261231000005_r1_transaction_bound_binding.sql.

// Integration-test helpers outside #[test] fns: panicking on setup failure is the intent.
#![allow(clippy::unwrap_used)]

use std::time::{Duration, SystemTime};

use axiom_evidence::Evidence;
use axiom_tenancy::{ActorType, BindingScope, Isolation, TenancyError, TenantBinder, TenantContext, TenantId, TenantTx};
use axiom_testkit::{TEST_DEPLOYMENT, TestDb, TokenSpec, current_xact};
use sqlx::PgConnection;
use uuid::Uuid;

const SUITE: &str = "tenant-binding-r1";
const CONTROLS: &[&str] = &["DIRECTIVE-M0.1-R1", "SOC2-CC6.1", "ISO27001-A.8.3", "ISO27001-A.8.5", "CWE-294", "CWE-613"];

fn ctx(t: Uuid) -> TenantContext {
    TenantContext::new(TenantId::from_uuid(t), "r1-test", ActorType::Service, "corr-r1")
}

fn record(id: &str, expected: &str, ok: bool, actual: String) {
    Evidence::new(SUITE, id).controls(CONTROLS).version("bind-tenant-v2").expected(expected).outcome(ok, actual.clone());
    assert!(ok, "{id}: expected {expected}; actual {actual}");
}

/// Ok(tenant) or Err((sqlstate, message)).
async fn bind(conn: &mut PgConnection, token: &str) -> Result<Uuid, (String, String)> {
    sqlx::query_scalar::<_, Uuid>("SELECT axiom.bind_tenant($1)").bind(token).fetch_one(&mut *conn).await.map_err(|e| {
        match e.as_database_error() {
            Some(d) => (d.code().map(|c| c.to_string()).unwrap_or_default(), d.message().to_string()),
            None => (String::new(), e.to_string()),
        }
    })
}

async fn try_bind(db: &TestDb, token: &str) -> Result<Uuid, (String, String)> {
    let mut tx = db.app.begin().await.unwrap();
    let r = bind(&mut tx, token).await;
    let _ = tx.rollback().await;
    r
}

fn rejected(r: &Result<Uuid, (String, String)>, reason: &str) -> bool {
    matches!(r, Err((code, msg)) if code == "42501" && msg.contains(reason))
}

async fn count_entities(conn: &mut PgConnection) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM axiom.entities").fetch_one(&mut *conn).await.unwrap()
}

async fn seed(db: &TestDb, t: Uuid, n: i32) {
    let mut tx = db.begin(&ctx(t)).await.unwrap();
    let ty: Uuid = sqlx::query_scalar("INSERT INTO axiom.object_types (api_name, display_name) VALUES ('r1', 'R1') RETURNING id")
        .fetch_one(tx.conn())
        .await
        .unwrap();
    sqlx::query("INSERT INTO axiom.entities (object_type_id) SELECT $1 FROM generate_series(1, $2)")
        .bind(ty)
        .bind(n)
        .execute(tx.conn())
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn binding_tokens_cannot_be_replayed_or_moved() {
    let db = TestDb::create().await;
    let a = db.provision_tenant("r1-a").await;
    let b = db.provision_tenant("r1-b").await;
    seed(&db, a, 2).await;
    seed(&db, b, 3).await;
    let another = "another transaction";

    // R1-001 full rollback: the token dies with its transaction, on the same and on other connections.
    let single = db.pool_for("axiom_app", 1, None).await;
    let mut conn = single.acquire().await.unwrap();
    let mut tx = sqlx::Connection::begin(&mut *conn).await.unwrap();
    let x = current_xact(&mut tx).await;
    let token = db.token(a, x).craft();
    let first = bind(&mut tx, &token).await;
    let seen = count_entities(&mut tx).await;
    tx.rollback().await.unwrap();
    let mut tx = sqlx::Connection::begin(&mut *conn).await.unwrap();
    let same_conn = bind(&mut tx, &token).await;
    tx.rollback().await.unwrap();
    drop(conn);
    let other_conn = try_bind(&db, &token).await;
    let ok = first == Ok(a) && seen == 2 && rejected(&same_conn, another) && rejected(&other_conn, another);
    record(
        "R1-001-replay-after-full-rollback",
        "first bind ok; replay after ROLLBACK rejected on the same and another connection",
        ok,
        format!("first={first:?} seen={seen} same_conn={same_conn:?} other_conn={other_conn:?}"),
    );

    // R1-002 savepoint rollback: rolling back to a savepoint before the bind leaves no tenant;
    // the token stays useless to any other transaction. Re-binding the SAME token inside the SAME
    // transaction is the only thing that can work (same tenant, same authenticated context).
    let mut tx = db.app.begin().await.unwrap();
    let x = current_xact(&mut tx).await;
    let token = db.token(a, x).craft();
    sqlx::raw_sql("SAVEPOINT s1").execute(&mut *tx).await.unwrap();
    let inner = bind(&mut tx, &token).await;
    sqlx::raw_sql("ROLLBACK TO SAVEPOINT s1").execute(&mut *tx).await.unwrap();
    let after_sp: Option<Uuid> = sqlx::query_scalar("SELECT axiom.current_tenant()").fetch_one(&mut *tx).await.unwrap();
    let rows_after_sp = count_entities(&mut tx).await;
    let elsewhere = try_bind(&db, &token).await;
    let same_tx_again = bind(&mut tx, &token).await;
    let rows_rebound = count_entities(&mut tx).await;
    tx.rollback().await.unwrap();
    let after_full = try_bind(&db, &token).await;
    let ok = inner == Ok(a)
        && after_sp.is_none()
        && rows_after_sp == 0
        && rejected(&elsewhere, another)
        && same_tx_again == Ok(a)
        && rows_rebound == 2
        && rejected(&after_full, another);
    record(
        "R1-002-savepoint-rollback",
        "no tenant after ROLLBACK TO SAVEPOINT; token rejected in every other transaction before and after; same-transaction re-bind binds only the token's own tenant",
        ok,
        format!(
            "inner={inner:?} after_sp={after_sp:?} rows_after_sp={rows_after_sp} elsewhere={elsewhere:?} same_tx_again={same_tx_again:?} rows_rebound={rows_rebound} after_full={after_full:?}"
        ),
    );

    // R1-003 concurrent replay: 24 transactions race the token while its own transaction is open,
    // and 24 more after it commits. Only the transaction it names can bind it.
    let pool = db.pool_for("axiom_app", 8, None).await;
    let mut own = pool.begin().await.unwrap();
    let x = current_xact(&mut own).await;
    let token = db.token(b, x).craft();
    let race = |token: String, pool: sqlx::PgPool| async move {
        let mut handles = Vec::new();
        for _ in 0..24 {
            let token = token.clone();
            let pool = pool.clone();
            handles.push(tokio::spawn(async move {
                let mut tx = pool.begin().await.unwrap();
                let r = bind(&mut tx, &token).await;
                let _ = tx.rollback().await;
                r
            }));
        }
        let mut out = Vec::new();
        for h in handles {
            out.push(h.await.unwrap());
        }
        out
    };
    let during = race(token.clone(), pool.clone()).await;
    let own_bind = bind(&mut own, &token).await;
    let own_rows = count_entities(&mut own).await;
    own.commit().await.unwrap();
    let after = race(token.clone(), pool.clone()).await;
    let bad_during = during.iter().filter(|r| !rejected(r, another)).count();
    let bad_after = after.iter().filter(|r| !rejected(r, another)).count();
    let ok = bad_during == 0 && bad_after == 0 && own_bind == Ok(b) && own_rows == 3;
    record(
        "R1-003-concurrent-replay",
        "48/48 concurrent replays rejected; only the named transaction binds",
        ok,
        format!("bad_during={bad_during} bad_after={bad_after} own={own_bind:?} own_rows={own_rows}"),
    );

    // R1-004 process failure: the backend is killed after binding (and, separately, after the
    // token was minted but before binding). The token cannot be used from another connection.
    let mut problems = Vec::new();
    for bind_first in [true, false] {
        let victim_pool = db.pool_for("axiom_app", 1, None).await;
        let mut victim = victim_pool.acquire().await.unwrap().detach();
        let mut tx = sqlx::Connection::begin(&mut victim).await.unwrap();
        let x = current_xact(&mut tx).await;
        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()").fetch_one(&mut *tx).await.unwrap();
        let token = db.token(a, x).craft();
        if bind_first {
            let r = bind(&mut tx, &token).await;
            if r != Ok(a) {
                problems.push(format!("victim bind failed: {r:?}"));
            }
        }
        let killed: bool = sqlx::query_scalar("SELECT pg_terminate_backend($1, 5000)").bind(pid).fetch_one(&db.admin).await.unwrap();
        drop(tx);
        drop(victim);
        let replay = try_bind(&db, &token).await;
        if !killed || !rejected(&replay, another) {
            problems.push(format!("bind_first={bind_first} killed={killed} replay={replay:?}"));
        }
    }
    record(
        "R1-004-backend-killed",
        "pg_terminate_backend succeeds; token rejected afterwards in both orders",
        problems.is_empty(),
        format!("problems={problems:?}"),
    );

    // R1-005 scope binding: deployment, isolation mode, database and login are all signed in.
    let scoped = [
        ("deployment", "another deployment", TokenSpec { deployment: "other-deployment".into(), ..db.token(a, 0) }),
        ("isolation", "another deployment", TokenSpec { isolation: "silo".into(), ..db.token(a, 0) }),
        ("database", "another database", TokenSpec { database: "axiom_t_other".into(), ..db.token(a, 0) }),
        ("role", "another database role", TokenSpec { role: "axiom_relay".into(), ..db.token(a, 0) }),
    ];
    let mut problems = Vec::new();
    for (label, reason, spec) in scoped {
        let mut tx = db.app.begin().await.unwrap();
        let x = current_xact(&mut tx).await;
        let r = bind(&mut tx, &TokenSpec { xact: x, ..spec }.craft()).await;
        tx.rollback().await.unwrap();
        if !rejected(&r, reason) {
            problems.push(format!("{label}: {r:?}"));
        }
    }
    // A token minted for a different (future or past) transaction id.
    let mut tx = db.app.begin().await.unwrap();
    let x = current_xact(&mut tx).await;
    let future = bind(&mut tx, &db.token(a, x + 1).craft()).await;
    tx.rollback().await.unwrap();
    if !rejected(&future, another) {
        problems.push(format!("xact+1: {future:?}"));
    }
    record(
        "R1-005-token-bound-to-scope",
        "42501 for a token naming another deployment, isolation mode, database, login or transaction",
        problems.is_empty(),
        format!("{problems:?}"),
    );

    // R1-006 explicit lifetimes. (a) The token's expiry governs binding only: a token that expires
    // DURING its transaction keeps the binding. (b) The binding itself is capped by
    // max_binding_seconds: after the cap the open transaction sees no tenant and 0 rows.
    let mut tx = db.app.begin().await.unwrap();
    let x = current_xact(&mut tx).await;
    let short = db.binder.mint_for_at(TenantId::from_uuid(a), x, SystemTime::now() + Duration::from_secs(2));
    let short_bind = bind(&mut tx, &short).await;
    tokio::time::sleep(Duration::from_millis(3100)).await;
    let rows_after_token_expiry = count_entities(&mut tx).await;
    tx.rollback().await.unwrap();
    sqlx::query("SELECT axiom.configure_deployment($1, 'pooled', 1)").bind(TEST_DEPLOYMENT).execute(&db.admin).await.unwrap();
    let mut tx = db.begin(&ctx(a)).await.unwrap();
    let rows_fresh = count_entities(tx.conn()).await;
    tokio::time::sleep(Duration::from_millis(1600)).await;
    let rows_after_cap = count_entities(tx.conn()).await;
    let tenant_after_cap: Option<Uuid> = sqlx::query_scalar("SELECT axiom.current_tenant()").fetch_one(tx.conn()).await.unwrap();
    let insert_after_cap =
        sqlx::query("INSERT INTO axiom.object_types (api_name, display_name) VALUES ('late', 'Late')").execute(tx.conn()).await;
    tx.rollback().await.unwrap();
    sqlx::query("SELECT axiom.configure_deployment($1, 'pooled', 300)").bind(TEST_DEPLOYMENT).execute(&db.admin).await.unwrap();
    let ok = short_bind == Ok(a)
        && rows_after_token_expiry == 2
        && rows_fresh == 2
        && rows_after_cap == 0
        && tenant_after_cap.is_none()
        && insert_after_cap.is_err();
    record(
        "R1-006-token-expiry-vs-binding-lifetime",
        "token expiry mid-transaction keeps the binding (2 rows); after max_binding_seconds the transaction sees no tenant, 0 rows, and writes fail",
        ok,
        format!(
            "short_bind={short_bind:?} rows_after_token_expiry={rows_after_token_expiry} rows_fresh={rows_fresh} rows_after_cap={rows_after_cap} tenant_after_cap={tenant_after_cap:?} insert_after_cap_err={}",
            insert_after_cap.is_err()
        ),
    );

    // R1-007 key rotation: a second key works alongside the first; retiring the first stops its
    // tokens immediately; the runtime role cannot rotate keys itself.
    let key2 = vec![0x5au8; 32];
    sqlx::query("SELECT axiom.install_binding_key('key-2', $1)").bind(&key2).execute(&db.admin).await.unwrap();
    let scope = BindingScope::new(TEST_DEPLOYMENT, Isolation::Pooled, &db.name, "axiom_app").unwrap();
    let binder2 = TenantBinder::new("key-2", key2, scope).unwrap();
    let both_1 = TenantTx::begin(&db.app, &db.binder, &ctx(a)).await.map(|_| ());
    let both_2 = TenantTx::begin(&db.app, &binder2, &ctx(a)).await.map(|_| ());
    sqlx::query("SELECT axiom.retire_binding_key('test-key')").execute(&db.admin).await.unwrap();
    let retired = TenantTx::begin(&db.app, &db.binder, &ctx(a)).await.map(|_| ());
    let new_only = TenantTx::begin(&db.app, &binder2, &ctx(a)).await.map(|_| ());
    let runtime_retire = sqlx::query("SELECT axiom.retire_binding_key('key-2')").execute(&db.app).await;
    let runtime_code =
        runtime_retire.as_ref().err().and_then(|e| e.as_database_error()).and_then(|d| d.code()).map(|c| c.to_string()).unwrap_or_default();
    sqlx::query("SELECT axiom.install_binding_key('test-key', $1)").bind(&db.binding_key).execute(&db.admin).await.unwrap();
    let ok = both_1.is_ok()
        && both_2.is_ok()
        && matches!(retired, Err(TenancyError::TenantRejected))
        && new_only.is_ok()
        && runtime_code == "42501";
    record(
        "R1-007-key-rotation",
        "old+new keys both bind during overlap; retired key rejected; runtime role cannot retire keys (42501)",
        ok,
        format!("both_1={both_1:?} both_2={both_2:?} retired={retired:?} new_only={new_only:?} runtime_retire={runtime_code}"),
    );

    // R1-008 deployment identity is owner-only: the runtime role cannot read or reconfigure it.
    let mut problems = Vec::new();
    for stmt in [
        "SELECT * FROM axiom.deployment_identity",
        "UPDATE axiom.deployment_identity SET isolation = 'silo'",
        "SELECT axiom.configure_deployment('evil', 'pooled', 3600)",
    ] {
        let r = sqlx::raw_sql(sqlx::AssertSqlSafe(stmt.to_string())).execute(&db.app).await;
        let code = r.as_ref().err().and_then(|e| e.as_database_error()).and_then(|d| d.code()).map(|c| c.to_string());
        if code.as_deref() != Some("42501") {
            problems.push(format!("{stmt}: {code:?}"));
        }
    }
    record("R1-008-deployment-identity-owner-only", "42501 for every runtime access", problems.is_empty(), format!("{problems:?}"));
}
