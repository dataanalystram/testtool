//! Connection-pool isolation: tenant context must never survive a transaction boundary,
//! including under concurrency and after rollbacks. Optionally repeats the check through
//! PgBouncer in transaction-pooling mode when `AXIOM_TEST_PGBOUNCER_PORT` is set (required in CI:
//! `AXIOM_REQUIRE_INTEGRATION=1` turns a missing PgBouncer into a failure).

// Integration-test helpers outside #[test] fns: panicking on setup failure is the intent.
#![allow(clippy::unwrap_used)]

use axiom_evidence::Evidence;
use axiom_tenancy::{ActorType, TenantBinder, TenantContext, TenantId, TenantTx};
use axiom_testkit::TestDb;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

const SUITE: &str = "pool-isolation";
const CONTROLS: &[&str] = &["DIRECTIVE-6.4", "SOC2-CC6.1", "ISO27001-A.8.3"];

fn ctx(t: Uuid) -> TenantContext {
    TenantContext::new(TenantId::from_uuid(t), "pool-test", ActorType::Service, "corr-pool")
}

async fn seed(db: &TestDb, t: Uuid) {
    let mut tx = db.begin(&ctx(t)).await.unwrap();
    let ty: Uuid = sqlx::query_scalar("INSERT INTO axiom.object_types (api_name, display_name) VALUES ('thing', 'Thing') RETURNING id")
        .fetch_one(tx.conn())
        .await
        .unwrap();
    sqlx::query("INSERT INTO axiom.entities (object_type_id) SELECT $1 FROM generate_series(1, 3)")
        .bind(ty)
        .execute(tx.conn())
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

async fn context_after_commit(pool: &PgPool, binder: &TenantBinder, t: Uuid) -> (String, i64) {
    let mut tx = TenantTx::begin(pool, binder, &ctx(t)).await.unwrap();
    let _: i64 = sqlx::query_scalar("SELECT count(*) FROM axiom.entities").fetch_one(tx.conn()).await.unwrap();
    tx.commit().await.unwrap();
    let setting: Option<Uuid> = sqlx::query_scalar("SELECT axiom.current_tenant()").fetch_one(pool).await.unwrap();
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM axiom.entities").fetch_one(pool).await.unwrap();
    (setting.map(|u| u.to_string()).unwrap_or_default(), rows)
}

async fn concurrent_check(pool: &PgPool, binder: &TenantBinder, tenants: &[Uuid], iterations: usize) -> Vec<String> {
    let mut handles = Vec::new();
    for i in 0..iterations {
        let pool = pool.clone();
        let binder = binder.clone();
        let t = tenants[i % tenants.len()];
        handles.push(tokio::spawn(async move {
            // Before binding: a fresh transaction must carry no tenant.
            let mut raw = pool.begin().await.unwrap();
            let pre: Option<Uuid> = sqlx::query_scalar("SELECT axiom.current_tenant()").fetch_one(&mut *raw).await.unwrap();
            raw.rollback().await.unwrap();
            let mut tx = TenantTx::begin(&pool, &binder, &ctx(t)).await.unwrap();
            let seen: Vec<Uuid> = sqlx::query_scalar("SELECT DISTINCT tenant_id FROM axiom.entities").fetch_all(tx.conn()).await.unwrap();
            if i % 7 == 0 {
                tx.rollback().await.unwrap();
            } else {
                tx.commit().await.unwrap();
            }
            let mut problems = Vec::new();
            if pre.is_some() {
                problems.push(format!("iteration {i}: leaked pre-context {pre:?}"));
            }
            if seen != vec![t] {
                problems.push(format!("iteration {i}: tenant {t} saw {seen:?}"));
            }
            problems
        }));
    }
    let mut all = Vec::new();
    for h in handles {
        all.extend(h.await.unwrap());
    }
    all
}

#[tokio::test]
async fn no_context_leak_across_pooled_connections() {
    let db = TestDb::create().await;
    let a = db.provision_tenant("pool-a").await;
    let b = db.provision_tenant("pool-b").await;
    seed(&db, a).await;
    seed(&db, b).await;

    // PI-001 single-connection pool: after commit the connection carries no tenant.
    let single = db.pool_for("axiom_app", 1, None).await;
    let (setting, rows) = context_after_commit(&single, &db.binder, a).await;
    let ok = setting.is_empty() && rows == 0;
    Evidence::new(SUITE, "PI-001-context-cleared-after-commit")
        .controls(CONTROLS)
        .expected("empty tenant setting and 0 visible rows on the reused connection")
        .outcome(ok, format!("setting='{setting}' rows={rows}"));
    assert!(ok);

    // PI-002 rollback path also clears context.
    let mut tx = TenantTx::begin(&single, &db.binder, &ctx(b)).await.unwrap();
    let _ = sqlx::query("SELECT 1/0").execute(tx.conn()).await; // aborts the transaction
    tx.rollback().await.unwrap();
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM axiom.entities").fetch_one(&single).await.unwrap();
    Evidence::new(SUITE, "PI-002-context-cleared-after-rollback")
        .controls(CONTROLS)
        .expected("0 rows")
        .outcome(rows == 0, format!("rows={rows}"));
    assert_eq!(rows, 0);

    // PI-003 the old hazard (a SESSION-level set_config leaking to the next borrower) is gone:
    // the variable is never consulted, so even a deliberate session SET exposes nothing.
    sqlx::query("SELECT set_config('axiom.tenant_id', $1, false)").bind(a.to_string()).execute(&single).await.unwrap();
    let leaked: i64 = sqlx::query_scalar("SELECT count(*) FROM axiom.entities").fetch_one(&single).await.unwrap();
    Evidence::new(SUITE, "PI-003-session-set-does-not-leak")
        .controls(CONTROLS)
        .expected("0 rows: session-level SET of the tenant variable grants nothing")
        .outcome(leaked == 0, format!("rows visible to next borrower without binding={leaked}"));
    assert_eq!(leaked, 0, "session variable must not grant tenant access");
    single.close().await;

    // PI-004 concurrency: 400 interleaved tenant transactions over a 4-connection pool.
    let pool4 = db.pool_for("axiom_app", 4, None).await;
    let problems = concurrent_check(&pool4, &db.binder, &[a, b], 400).await;
    Evidence::new(SUITE, "PI-004-concurrent-interleaving")
        .controls(CONTROLS)
        .expected("400/400 transactions saw only their own tenant and no pre-existing context")
        .outcome(problems.is_empty(), format!("problems={}: {:?}", problems.len(), problems.iter().take(3).collect::<Vec<_>>()));
    assert!(problems.is_empty(), "{problems:?}");

    // PI-005 PgBouncer transaction pooling (optional; needs a running pgbouncer).
    match std::env::var("AXIOM_TEST_PGBOUNCER_PORT").ok().and_then(|p| p.parse::<u16>().ok()) {
        None => {
            Evidence::new(SUITE, "PI-005-pgbouncer-transaction-mode")
                .controls(CONTROLS)
                .dependency_missing("AXIOM_TEST_PGBOUNCER_PORT not set");
        }
        Some(port) => {
            let opts = db.connect_options("axiom_app").host("127.0.0.1").port(port);
            let bouncer = PgPoolOptions::new().max_connections(8).connect_with(opts).await.expect("connect via pgbouncer");
            let problems = concurrent_check(&bouncer, &db.binder, &[a, b], 400).await;
            let (setting, rows) = context_after_commit(&bouncer, &db.binder, a).await;
            let ok = problems.is_empty() && setting.is_empty() && rows == 0;
            Evidence::new(SUITE, "PI-005-pgbouncer-transaction-mode")
                .controls(CONTROLS)
                .expected("no leak through PgBouncer pool_mode=transaction")
                .outcome(ok, format!("problems={} after-commit setting='{setting}' rows={rows}", problems.len()));
            assert!(ok, "{problems:?}");
        }
    }
}
