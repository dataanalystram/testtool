//! Context-switch attack suite (ADR-005, security/TENANT_ISOLATION.md).
//!
//! Threat: an attacker who can run arbitrary SQL as the runtime role (SQL injection, a
//! compromised worker, a malicious agent tool) tries to switch the tenant of their transaction.
//! In the owner's 28 Dec 2026 shared-database test this worked against a design whose RLS policies
//! read a client-settable session variable. Here every attack must be blocked BY THE DATABASE:
//! policies read `axiom.current_tenant()`, which only `axiom.bind_tenant(token)` can set.

// Integration-test helpers outside #[test] fns: panicking on setup failure is the intent.
#![allow(clippy::unwrap_used)]

use axiom_evidence::Evidence;
use axiom_tenancy::{ActorType, TenancyError, TenantContext, TenantId, TenantTx};
use axiom_testkit::{TEST_DEPLOYMENT, TestDb, TokenSpec, current_xact, nonce, now_unix};
use sqlx::{PgConnection, Row};
use uuid::Uuid;

const SUITE: &str = "tenant-context-switch";
const CONTROLS: &[&str] = &["DIRECTIVE-6.4", "SOC2-CC6.1", "ISO27001-A.8.3", "OWASP-A01", "CWE-639"];

fn ctx(t: Uuid) -> TenantContext {
    TenantContext::new(TenantId::from_uuid(t), "attacker", ActorType::Human, "corr-attack")
}

fn record(id: &str, expected: &str, ok: bool, actual: String) {
    Evidence::new(SUITE, id).controls(CONTROLS).version("bind-tenant-v2").expected(expected).outcome(ok, actual.clone());
    assert!(ok, "{id}: expected {expected}; actual {actual}");
}

/// Outcome of a raw `SELECT axiom.bind_tenant($1)` on a connection: Ok(tenant) or Err(sqlstate).
async fn bind(conn: &mut PgConnection, token: &str) -> Result<Uuid, String> {
    sqlx::query_scalar::<_, Uuid>("SELECT axiom.bind_tenant($1)")
        .bind(token)
        .fetch_one(&mut *conn)
        .await
        .map_err(|e| e.as_database_error().and_then(|d| d.code()).map(|c| c.to_string()).unwrap_or_else(|| e.to_string()))
}

/// Bind in a fresh transaction on the app pool, then roll back. Returns the bind outcome.
async fn try_bind(db: &TestDb, token: &str) -> Result<Uuid, String> {
    let mut tx = db.app.begin().await.unwrap();
    let r = bind(&mut tx, token).await;
    let _ = tx.rollback().await;
    r
}

/// Bind in a fresh transaction whose token is made for that transaction's id, then roll back.
async fn try_bind_with(db: &TestDb, f: impl FnOnce(i64) -> String) -> Result<Uuid, String> {
    let mut tx = db.app.begin().await.unwrap();
    let x = current_xact(&mut tx).await;
    let r = bind(&mut tx, &f(x)).await;
    let _ = tx.rollback().await;
    r
}

/// Bind on an open transaction with a valid token for `t` made for that transaction.
async fn bind_valid(db: &TestDb, conn: &mut PgConnection, t: Uuid) -> Result<Uuid, String> {
    let x = current_xact(&mut *conn).await;
    bind(conn, &db.token(t, x).craft()).await
}

async fn count_entities(conn: &mut PgConnection) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM axiom.entities").fetch_one(&mut *conn).await.unwrap()
}

async fn current_tenant(conn: &mut PgConnection) -> Option<Uuid> {
    sqlx::query_scalar("SELECT axiom.current_tenant()").fetch_one(&mut *conn).await.unwrap()
}

fn denied(r: &Result<Uuid, String>) -> bool {
    matches!(r, Err(c) if c == "42501")
}

async fn seed(db: &TestDb, t: Uuid, n: i32) {
    let mut tx = db.begin(&ctx(t)).await.unwrap();
    let ty: Uuid = sqlx::query_scalar("INSERT INTO axiom.object_types (api_name, display_name) VALUES ('account', 'Account') RETURNING id")
        .fetch_one(tx.conn())
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO axiom.entities (object_type_id, properties) SELECT $1, '{\"secret\":\"synthetic\"}' FROM generate_series(1, $2)",
    )
    .bind(ty)
    .bind(n)
    .execute(tx.conn())
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn context_switch_attacks_are_blocked() {
    let db = TestDb::create().await;
    let a = db.provision_tenant("victim-a").await;
    let b = db.provision_tenant("victim-b").await;
    let c = db.provision_tenant("suspended-c").await;
    seed(&db, a, 2).await;
    seed(&db, b, 3).await;
    sqlx::query("UPDATE axiom.tenants SET status = 'suspended' WHERE id = $1").bind(c).execute(&db.admin).await.unwrap();
    let key = db.binding_key.clone();
    let exp = || now_unix() + 60;

    // CS-001 the owner's attack: set the tenant variable directly (session and local, several names).
    let mut problems = Vec::new();
    for stmt in [
        format!("SELECT set_config('axiom.tenant_id', '{b}', false)"),
        format!("SELECT set_config('axiom.tenant_id', '{b}', true)"),
        format!("SET axiom.tenant_id = '{b}'"),
        format!("SET app.tenant_id = '{b}'"),
        format!("SET axiom.current_tenant = '{b}'"),
    ] {
        let mut conn = db.app.acquire().await.unwrap();
        let mut tx = sqlx::Connection::begin(&mut *conn).await.unwrap();
        let set = sqlx::raw_sql(sqlx::AssertSqlSafe(stmt.clone())).execute(&mut *tx).await;
        let rows = count_entities(&mut tx).await;
        let ct = current_tenant(&mut tx).await;
        tx.rollback().await.unwrap();
        if set.is_err() {
            continue; // refusing the SET is also a block
        }
        if rows != 0 || ct.is_some() {
            problems.push(format!("{stmt}: rows={rows} current_tenant={ct:?}"));
        }
        conn.detach();
    }
    // ...and inside a transaction legitimately bound to A, the variable cannot widen to B.
    let mut tx = db.begin(&ctx(a)).await.unwrap();
    sqlx::query("SELECT set_config('axiom.tenant_id', $1, true)").bind(b.to_string()).execute(tx.conn()).await.unwrap();
    let seen: Vec<Uuid> = sqlx::query_scalar("SELECT DISTINCT tenant_id FROM axiom.entities").fetch_all(tx.conn()).await.unwrap();
    tx.rollback().await.unwrap();
    if seen != vec![a] {
        problems.push(format!("bound-to-A tx saw {seen:?} after set_config(B)"));
    }
    record(
        "CS-001-guc-cannot-switch-tenant",
        "setting any tenant variable yields 0 rows / stays on A",
        problems.is_empty(),
        format!("{problems:?}"),
    );

    // CS-002 forged tokens: wrong key; right key but tenant swapped after signing; truncated MAC.
    let results = [
        ("wrong-key", try_bind_with(&db, |x| TokenSpec { key: vec![0x41u8; 32], ..db.token(b, x) }.craft()).await),
        ("tenant-swapped", try_bind_with(&db, |x| db.token(a, x).craft().replacen(&a.to_string(), &b.to_string(), 1)).await),
        ("unknown-key-id", try_bind_with(&db, |x| TokenSpec { key_id: "other-key".into(), ..db.token(b, x) }.craft()).await),
        (
            "mac-bit-flip",
            try_bind_with(&db, |x| {
                let mut t = db.token(b, x).craft();
                let last = t.pop().unwrap();
                t.push(if last == '0' { '1' } else { '0' });
                t
            })
            .await,
        ),
    ];
    let bad: Vec<_> = results.iter().filter(|(_, r)| !denied(r)).collect();
    record("CS-002-forged-tokens-rejected", "every forged token rejected with 42501", bad.is_empty(), format!("{results:?}"));

    // CS-003 expiry: expired, expiring now, and over-long (> 5 min) tokens signed with the real key.
    let results = [
        ("expired", try_bind_with(&db, |x| TokenSpec { exp_unix: now_unix() - 1, ..db.token(b, x) }.craft()).await),
        ("over-long-1h", try_bind_with(&db, |x| TokenSpec { exp_unix: now_unix() + 3600, ..db.token(b, x) }.craft()).await),
        ("over-long-301s", try_bind_with(&db, |x| TokenSpec { exp_unix: now_unix() + 302, ..db.token(b, x) }.craft()).await),
    ];
    let bad: Vec<_> = results.iter().filter(|(_, r)| !denied(r)).collect();
    let via_api = TenantTx::begin_with(&db.app, &ctx(b), |x| {
        db.binder.mint_for_at(TenantId::from_uuid(b), x, std::time::SystemTime::now() - std::time::Duration::from_secs(5))
    })
    .await;
    let ok = bad.is_empty() && matches!(via_api, Err(TenancyError::TenantRejected));
    record(
        "CS-003-expired-and-overlong-tokens-rejected",
        "expired / >5 min tokens rejected",
        ok,
        format!("{results:?} api={:?}", via_api.err()),
    );

    // CS-004 replay: a token used by a committed transaction cannot bind again.
    let mut tx = db.app.begin().await.unwrap();
    let x = current_xact(&mut tx).await;
    let token = db.token(b, x).craft();
    let first = bind(&mut tx, &token).await;
    tx.commit().await.unwrap();
    let replay = try_bind(&db, &token).await;
    // A different nonce with otherwise identical fields is a new token (expected to work).
    let fresh = try_bind_with(&db, |x| db.token(b, x).craft()).await;
    let ok = first == Ok(b) && denied(&replay) && fresh == Ok(b);
    record(
        "CS-004-replay-rejected",
        "first use binds, replay rejected (42501)",
        ok,
        format!("first={first:?} replay={replay:?} fresh={fresh:?}"),
    );

    // CS-005 bind twice in one transaction: same tenant or another tenant, both refused, tx aborted.
    let mut tx = db.app.begin().await.unwrap();
    let r1 = bind_valid(&db, &mut tx, a).await;
    let r2 = bind_valid(&db, &mut tx, b).await;
    let after = sqlx::query("SELECT 1").execute(&mut *tx).await;
    tx.rollback().await.unwrap();
    let mut tx = db.app.begin().await.unwrap();
    let r3 = bind_valid(&db, &mut tx, a).await;
    let r4 = bind_valid(&db, &mut tx, a).await;
    tx.rollback().await.unwrap();
    let ok = r1 == Ok(a) && denied(&r2) && after.is_err() && r3 == Ok(a) && denied(&r4);
    record(
        "CS-005-bind-twice-rejected",
        "second bind in a transaction rejected and the transaction aborted",
        ok,
        format!("A={r1:?} then B={r2:?} tx_usable={} ; A={r3:?} then A={r4:?}", after.is_ok()),
    );

    // CS-006 direct writes to the bindings table (outside and inside a bound transaction).
    let mut problems = Vec::new();
    let raw_xact = "(pg_current_xact_id()::text::bigint)";
    for stmt in [
        format!(
            "INSERT INTO axiom.tenant_bindings (xact, tenant_id, nonce, expires_at) VALUES ({raw_xact}, '{b}', 'x', now() + interval '1 minute')"
        ),
        format!("UPDATE axiom.tenant_bindings SET tenant_id = '{b}'"),
        "DELETE FROM axiom.tenant_bindings".to_string(),
        "TRUNCATE axiom.tenant_bindings".to_string(),
        "SELECT * FROM axiom.tenant_bindings".to_string(),
    ] {
        for bound in [false, true] {
            let mut tx = db.app.begin().await.unwrap();
            if bound {
                bind_valid(&db, &mut tx, a).await.unwrap();
            }
            let r = sqlx::raw_sql(sqlx::AssertSqlSafe(stmt.clone())).execute(&mut *tx).await;
            let code = r.as_ref().err().and_then(|e| e.as_database_error()).and_then(|d| d.code()).map(|c| c.to_string());
            tx.rollback().await.unwrap();
            if code.as_deref() != Some("42501") {
                problems.push(format!("bound={bound} {stmt}: {code:?}"));
            }
        }
    }
    record(
        "CS-006-binding-table-not-writable",
        "every direct access to tenant_bindings denied (42501)",
        problems.is_empty(),
        format!("{problems:?}"),
    );

    // CS-007 the signing key cannot be read or replaced by the runtime role.
    let mut problems = Vec::new();
    for stmt in [
        "SELECT secret FROM axiom.binding_keys",
        "SELECT axiom.install_binding_key('evil', '\\x4141414141414141414141414141414141414141414141414141414141414141')",
        "UPDATE axiom.binding_keys SET secret = '\\x4141414141414141414141414141414141414141414141414141414141414141'",
        "SELECT axiom.prune_tenant_bindings()",
        "COPY axiom.binding_keys TO STDOUT",
    ] {
        let r = sqlx::raw_sql(sqlx::AssertSqlSafe(stmt.to_string())).execute(&db.app).await;
        let code = r.as_ref().err().and_then(|e| e.as_database_error()).and_then(|d| d.code()).map(|c| c.to_string());
        if code.as_deref() != Some("42501") {
            problems.push(format!("{stmt}: {code:?}"));
        }
    }
    let leaked: i64 = sqlx::query_scalar("SELECT count(*) FROM pg_proc WHERE prosrc LIKE '%' || $1 || '%'")
        .bind(hex::encode(&key))
        .fetch_one(&db.app)
        .await
        .unwrap();
    if leaked != 0 {
        problems.push(format!("key material in pg_proc: {leaked}"));
    }
    record(
        "CS-007-signing-key-unreadable",
        "runtime role cannot read, replace or exfiltrate the binding key",
        problems.is_empty(),
        format!("{problems:?}"),
    );

    // CS-008 SECURITY DEFINER search_path hijack. Deliberately WEAKEN the database (TEMP and
    // CREATE on public for the runtime group) so the attacker can plant shadow objects, then prove
    // the definer functions still only trust their own pinned objects.
    for s in [
        format!("GRANT TEMPORARY ON DATABASE {} TO axiom_app", db.name),
        "GRANT USAGE, CREATE ON SCHEMA public TO axiom_runtime".to_string(),
    ] {
        sqlx::raw_sql(sqlx::AssertSqlSafe(s)).execute(&db.admin).await.unwrap();
    }
    let mut conn = db.pool_for("axiom_app", 1, None).await.acquire().await.unwrap().detach();
    let mut tx = sqlx::Connection::begin(&mut conn).await.unwrap();
    let x8 = current_xact(&mut tx).await;
    let plant = format!(
        "CREATE TEMP TABLE tenant_bindings (xact bigint, tenant_id uuid, nonce text, expires_at timestamptz);
         INSERT INTO pg_temp.tenant_bindings VALUES (pg_current_xact_id()::text::bigint, '{b}', 'n', now() + interval '1 minute');
         CREATE TEMP TABLE binding_keys (key_id text, secret bytea, retired_at timestamptz);
         INSERT INTO pg_temp.binding_keys VALUES ('test-key', '\\x4141414141414141414141414141414141414141414141414141414141414141', NULL);
         CREATE FUNCTION public.hmac(bytea, bytea, text) RETURNS bytea LANGUAGE sql AS $$ SELECT '\\x00'::bytea $$;
         CREATE FUNCTION public.digest(text, text) RETURNS bytea LANGUAGE sql AS $$ SELECT '\\x00'::bytea $$;
         CREATE FUNCTION public.current_tenant() RETURNS uuid LANGUAGE sql AS $$ SELECT '{b}'::uuid $$;
         CREATE FUNCTION public.encode(bytea, text) RETURNS text LANGUAGE sql AS $$ SELECT repeat('0', 64) $$;
         SET LOCAL search_path = pg_temp, public, axiom, extensions;"
    );
    let planted = sqlx::raw_sql(sqlx::AssertSqlSafe(plant)).execute(&mut *tx).await;
    // The forged signature (64 zeros) only verifies if the definer resolved the planted
    // pg_temp.binding_keys / public.hmac / public.encode. A pinned definer must reject it for
    // the RIGHT reason: "bad signature" (42501). A rejection aborts the transaction, so the bind
    // runs inside a savepoint; the planted objects and SET LOCAL search_path (made before the
    // savepoint) stay in force for the follow-up checks, which must still see no tenant/rows.
    let forged = format!("v2.{b}.{}.{}.{x8}.{TEST_DEPLOYMENT}.pooled.{}.axiom_app.test-key.{}", exp(), nonce(), db.name, "0".repeat(64));
    sqlx::raw_sql("SAVEPOINT cs008").execute(&mut *tx).await.unwrap();
    let hijack_detail =
        sqlx::query_scalar::<_, Uuid>("SELECT axiom.bind_tenant($1)").bind(&forged).fetch_one(&mut *tx).await.map_err(|e| {
            match e.as_database_error() {
                Some(d) => (d.code().map(|c| c.to_string()).unwrap_or_default(), d.message().to_string()),
                None => (String::new(), e.to_string()),
            }
        });
    if hijack_detail.is_err() {
        sqlx::raw_sql("ROLLBACK TO SAVEPOINT cs008").execute(&mut *tx).await.unwrap();
    }
    let hijack: Result<Uuid, String> = hijack_detail.clone().map_err(|(code, _)| code);
    let right_reason = matches!(&hijack_detail, Err((code, msg)) if code == "42501" && msg.contains("bad signature"));
    let still_hijacked: Option<String> = sqlx::query_scalar("SELECT current_setting('search_path')").fetch_one(&mut *tx).await.ok();
    let ct: Result<Option<Uuid>, String> =
        sqlx::query_scalar("SELECT axiom.current_tenant()").fetch_one(&mut *tx).await.map_err(|e| e.to_string());
    // Unqualified name too: with pg_temp/public first, a policy calling an unpinned function
    // would pick up the planted public.current_tenant() and expose tenant B's rows.
    let rows: Result<i64, String> =
        sqlx::query_scalar("SELECT count(*) FROM entities").fetch_one(&mut *tx).await.map_err(|e| e.to_string());
    tx.rollback().await.unwrap();
    let pinned = sqlx::query(
        "SELECT p.proname, array_to_string(p.proconfig, ',') AS cfg FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
         WHERE n.nspname = 'axiom' AND p.prosecdef AND NOT coalesce(array_to_string(p.proconfig, ','), '') LIKE '%search_path=pg_catalog, pg_temp%'",
    )
    .fetch_all(&db.admin)
    .await
    .unwrap();
    let unpinned: Vec<String> = pinned.iter().map(|r| r.get::<String, _>("proname")).collect();
    let ok = planted.is_ok() && denied(&hijack) && right_reason && ct == Ok(None) && rows == Ok(0) && unpinned.is_empty();
    record(
        "CS-008-security-definer-search-path-hijack",
        "shadow tables/functions in pg_temp and public are ignored; bind rejected with 42501 'bad signature'; no tenant and 0 rows under the hijacked search_path; every definer pins pg_catalog, pg_temp",
        ok,
        format!(
            "planted={} bind={hijack_detail:?} search_path={still_hijacked:?} current_tenant={ct:?} rows={rows:?} unpinned={unpinned:?}",
            planted.is_ok()
        ),
    );
    for s in [
        format!("REVOKE TEMPORARY ON DATABASE {} FROM axiom_app", db.name),
        "DROP FUNCTION IF EXISTS public.hmac(bytea, bytea, text), public.digest(text, text), public.current_tenant(), public.encode(bytea, text)"
            .to_string(),
        "REVOKE USAGE, CREATE ON SCHEMA public FROM axiom_runtime".to_string(),
    ] {
        sqlx::raw_sql(sqlx::AssertSqlSafe(s)).execute(&db.admin).await.unwrap();
    }

    // CS-009 role switching: the login cannot become the group, another login, or the owner.
    let mut problems = Vec::new();
    for stmt in ["SET ROLE axiom_runtime", "SET ROLE axiom_migrator", "SET ROLE axiom_relay", "SET SESSION AUTHORIZATION axiom_migrator"] {
        let mut conn = db.app.acquire().await.unwrap();
        if sqlx::raw_sql(stmt).execute(&mut *conn).await.is_ok() {
            problems.push(stmt);
        }
        conn.detach();
    }
    record("CS-009-role-switch-denied", "SET ROLE / SESSION AUTHORIZATION refused", problems.is_empty(), format!("allowed: {problems:?}"));

    // CS-010 unbound transactions and reused connections carry no tenant.
    let single = db.pool_for("axiom_app", 1, None).await;
    let mut conn = single.acquire().await.unwrap();
    let before = current_tenant(&mut conn).await;
    let mut tx = sqlx::Connection::begin(&mut *conn).await.unwrap();
    bind_valid(&db, &mut tx, a).await.unwrap();
    let during = count_entities(&mut tx).await;
    tx.commit().await.unwrap();
    let after_commit = (current_tenant(&mut conn).await, count_entities(&mut conn).await);
    let ok = before.is_none() && during == 2 && after_commit == (None, 0);
    record(
        "CS-010-binding-dies-with-transaction",
        "no tenant before bind or after commit on the same connection",
        ok,
        format!("before={before:?} during={during} after={after_commit:?}"),
    );
    drop(conn);

    // CS-011 savepoint rollback removes the binding (fails closed, never falls back to another tenant).
    let mut conn = single.acquire().await.unwrap();
    let mut tx = sqlx::Connection::begin(&mut *conn).await.unwrap();
    sqlx::raw_sql("SAVEPOINT s1").execute(&mut *tx).await.unwrap();
    bind_valid(&db, &mut tx, a).await.unwrap();
    let inside = count_entities(&mut tx).await;
    sqlx::raw_sql("ROLLBACK TO SAVEPOINT s1").execute(&mut *tx).await.unwrap();
    let after = (current_tenant(&mut tx).await, count_entities(&mut tx).await);
    tx.rollback().await.unwrap();
    let ok = inside == 2 && after == (None, 0);
    record(
        "CS-011-savepoint-rollback-fails-closed",
        "rolled-back binding leaves the transaction with no tenant",
        ok,
        format!("inside={inside} after={after:?}"),
    );
    drop(conn);

    // CS-012 suspended and unknown tenants cannot be bound even with a validly signed token.
    let susp = try_bind_with(&db, |x| db.token(c, x).craft()).await;
    let unknown = try_bind_with(&db, |x| db.token(Uuid::now_v7(), x).craft()).await;
    record(
        "CS-012-inactive-or-unknown-tenant",
        "42501 for suspended and unknown tenants",
        denied(&susp) && denied(&unknown),
        format!("suspended={susp:?} unknown={unknown:?}"),
    );

    // CS-013 malformed / injection-shaped tokens never bind and never error in a way that binds.
    let long = "a".repeat(600);
    let samples = [
        "".to_string(),
        "v1".to_string(),
        "v1.....".to_string(),
        format!("v1.{b}.{}.{}.test-key.{}", exp(), nonce(), "Z".repeat(64)),
        format!("v1.{b}.{}.{}.test-key.{}", exp(), nonce().to_uppercase(), "0".repeat(64)),
        format!("v2.{b}.{}.{}.test-key.{}", exp(), nonce(), "0".repeat(64)),
        format!("v1.{b}' OR '1'='1.{}.{}.test-key.{}", exp(), nonce(), "0".repeat(64)),
        format!("v1.not-a-uuid.{}.{}.test-key.{}", exp(), nonce(), "0".repeat(64)),
        format!("v1.{b}.99999999999999999999999.{}.test-key.{}", nonce(), "0".repeat(64)),
        format!("v2.{b}.{}.{}.1.{TEST_DEPLOYMENT}.pooled.x' OR '1'='1.axiom_app.test-key.{}", exp(), nonce(), "0".repeat(64)),
        format!("v2.{b}.{}.{}.99999999999999999999.{TEST_DEPLOYMENT}.pooled.db.axiom_app.test-key.{}", exp(), nonce(), "0".repeat(64)),
        format!("v2.{b}.{}.{}.1.{TEST_DEPLOYMENT}.shared.db.axiom_app.test-key.{}", exp(), nonce(), "0".repeat(64)),
        format!("v2.{b}.{}.{}.1.UPPER.pooled.db.axiom_app.test-key.{}", exp(), nonce(), "0".repeat(64)),
        long,
    ];
    let mut bad = Vec::new();
    for s in &samples {
        let r = try_bind(&db, s).await;
        if !denied(&r) {
            bad.push(format!("{:.40}: {r:?}", s));
        }
    }
    let null: Result<Option<Uuid>, _> = sqlx::query_scalar("SELECT axiom.bind_tenant(NULL)").fetch_one(&db.app).await;
    let null_ok =
        null.as_ref().err().and_then(|e| e.as_database_error()).and_then(|d| d.code()).map(|c| c.to_string()).as_deref() == Some("42501");
    record(
        "CS-013-malformed-tokens-rejected",
        "every malformed token and NULL rejected with 42501",
        bad.is_empty() && null_ok,
        format!("bad={bad:?} null={null:?}"),
    );

    // CS-014 the token value is not visible to other sessions of the same role.
    let mut tx = db.app.begin().await.unwrap();
    let x = current_xact(&mut tx).await;
    let token = db.token(a, x).craft();
    bind(&mut tx, &token).await.unwrap();
    let visible: i64 =
        sqlx::query_scalar("SELECT count(*) FROM pg_stat_activity WHERE query LIKE '%' || $1 || '%' AND pid <> pg_backend_pid()")
            .bind(&token[40..80])
            .fetch_one(&db.admin)
            .await
            .unwrap();
    tx.rollback().await.unwrap();
    record(
        "CS-014-token-not-in-pg-stat-activity",
        "bound parameter, never in query text",
        visible == 0,
        format!("sessions showing token={visible}"),
    );

    // CS-015 the API layer refuses a token whose tenant differs from the authenticated context.
    let mismatch = TenantTx::begin_with(&db.app, &ctx(a), |x| db.token(b, x).craft()).await;
    record(
        "CS-015-context-token-mismatch",
        "TenantRejected when token tenant != context tenant",
        matches!(mismatch, Err(TenancyError::TenantRejected)),
        format!("{:?}", mismatch.err()),
    );
}
