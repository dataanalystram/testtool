//! Schema conformance: structural guarantees that every future migration must keep.
//! Reads the PostgreSQL catalog so a new table without RLS fails CI.

// Integration-test helpers outside #[test] fns: panicking on setup failure is the intent.
#![allow(clippy::unwrap_used)]

use axiom_evidence::Evidence;
use axiom_testkit::TestDb;
use sqlx::Row;

const SUITE: &str = "schema-conformance";
const CONTROLS: &[&str] = &["DIRECTIVE-6.4", "SOC2-CC8.1", "ISO27001-A.8.25"];

#[tokio::test]
async fn every_tenant_table_is_protected() {
    let db = TestDb::create().await;

    // SC-001 every table in the axiom schema is discovered from the catalog (no fixed list or
    // count, so any workstream may add tables) and must have RLS enabled + FORCE + a restrictive
    // guard policy; a table with a tenant_id column must also have a policy whose expression
    // references tenant_id, unless it is owner-locked (only axiom_migrator passes the guard).
    let rows = sqlx::query(
        r#"
        SELECT c.relname,
               c.relrowsecurity AS rls,
               c.relforcerowsecurity AS force,
               EXISTS (SELECT 1 FROM pg_policy p WHERE p.polrelid = c.oid AND NOT p.polpermissive) AS restrictive,
               EXISTS (SELECT 1 FROM pg_attribute a
                       WHERE a.attrelid = c.oid AND a.attname = 'tenant_id' AND a.attnum > 0 AND NOT a.attisdropped) AS has_tenant_col,
               EXISTS (SELECT 1 FROM pg_policy p
                       WHERE p.polrelid = c.oid
                         AND (coalesce(pg_get_expr(p.polqual, p.polrelid), '') LIKE '%tenant_id%'
                              OR coalesce(pg_get_expr(p.polwithcheck, p.polrelid), '') LIKE '%tenant_id%')) AS tenant_policy,
               EXISTS (SELECT 1 FROM pg_policy p
                       WHERE p.polrelid = c.oid AND NOT p.polpermissive
                         AND coalesce(pg_get_expr(p.polqual, p.polrelid), '') ~* '^\(?current_user = ''axiom_migrator''(::name)?\)?$') AS owner_locked
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'axiom' AND c.relkind IN ('r', 'p')
          AND c.relname <> '_sqlx_migrations'
        ORDER BY 1"#,
    )
    .fetch_all(&db.admin)
    .await
    .unwrap();
    let unprotected: Vec<String> = rows
        .iter()
        .filter(|r| {
            let base = r.get::<bool, _>("rls") && r.get::<bool, _>("force") && r.get::<bool, _>("restrictive");
            // Owner-locked tables (restrictive guard admits only the migration owner) are
            // unreadable by every runtime role, so they need no tenant predicate.
            let tenant_ok = !r.get::<bool, _>("has_tenant_col") || r.get::<bool, _>("tenant_policy") || r.get::<bool, _>("owner_locked");
            !(base && tenant_ok)
        })
        .map(|r| r.get::<String, _>("relname"))
        .collect();
    let tenant_tables = rows.iter().filter(|r| r.get::<bool, _>("has_tenant_col")).count();
    // Sanity only (the catalog query must see the schema); no upper bound and no exact count.
    let ok = unprotected.is_empty() && !rows.is_empty();
    Evidence::new(SUITE, "SC-001-rls-force-restrictive-everywhere")
        .controls(CONTROLS)
        .expected("every axiom table (discovered): RLS enabled, FORCE, restrictive policy; tenant_id tables have a tenant_id policy")
        .outcome(ok, format!("tables={} tenant_tables={tenant_tables} unprotected={unprotected:?}", rows.len()));
    assert!(ok, "unprotected tables: {unprotected:?}");

    // SC-002 every FK between tenant tables is tenant-composite (includes tenant_id).
    let fks = sqlx::query(
        r#"
        SELECT con.conname, cl.relname AS tbl, fcl.relname AS ftbl,
               EXISTS (SELECT 1 FROM unnest(con.conkey) k JOIN pg_attribute a ON a.attrelid = con.conrelid AND a.attnum = k WHERE a.attname = 'tenant_id') AS has_tenant
        FROM pg_constraint con
        JOIN pg_class cl ON cl.oid = con.conrelid
        JOIN pg_class fcl ON fcl.oid = con.confrelid
        JOIN pg_namespace n ON n.oid = cl.relnamespace
        WHERE con.contype = 'f' AND n.nspname = 'axiom' AND fcl.relname <> 'tenants'"#,
    )
    .fetch_all(&db.admin)
    .await
    .unwrap();
    let bad: Vec<String> = fks.iter().filter(|r| !r.get::<bool, _>("has_tenant")).map(|r| r.get::<String, _>("conname")).collect();
    let ok = bad.is_empty() && !fks.is_empty();
    Evidence::new(SUITE, "SC-002-tenant-composite-foreign-keys")
        .controls(CONTROLS)
        .expected("every inter-table FK includes tenant_id")
        .outcome(ok, format!("fks={} non-composite={bad:?}", fks.len()));
    assert!(ok);

    // SC-003 every SECURITY DEFINER function pins search_path (no search_path hijacking).
    let defs = sqlx::query(
        r#"SELECT p.proname, coalesce(array_to_string(p.proconfig, ','), '') AS cfg
           FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
           WHERE n.nspname = 'axiom' AND p.prosecdef"#,
    )
    .fetch_all(&db.admin)
    .await
    .unwrap();
    let bad: Vec<String> = defs
        .iter()
        .filter(|r| !r.get::<String, _>("cfg").contains("search_path=pg_catalog, pg_temp"))
        .map(|r| r.get::<String, _>("proname"))
        .collect();
    let ok = bad.is_empty() && defs.len() >= 2;
    Evidence::new(SUITE, "SC-003-security-definer-search-path")
        .controls(CONTROLS)
        .expected("all SECURITY DEFINER functions set search_path")
        .outcome(ok, format!("definer functions={} missing search_path={bad:?}", defs.len()));
    assert!(ok);

    // SC-004 the runtime role owns nothing and has no CREATE on any schema.
    let owns: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_class c JOIN pg_roles r ON r.oid = c.relowner WHERE r.rolname IN ('axiom_app','axiom_runtime','axiom_relay','axiom_provisioner')",
    )
    .fetch_one(&db.admin)
    .await
    .unwrap();
    let create: bool = sqlx::query_scalar(
        "SELECT has_schema_privilege('axiom_app', 'axiom', 'CREATE') OR has_schema_privilege('axiom_app', 'public', 'CREATE') OR has_database_privilege('axiom_app', current_database(), 'TEMPORARY') OR has_database_privilege('axiom_runtime', current_database(), 'CONNECT')",
    )
    .fetch_one(&db.admin)
    .await
    .unwrap();
    let ok = owns == 0 && !create;
    Evidence::new(SUITE, "SC-004-runtime-role-owns-nothing")
        .controls(CONTROLS)
        .expected("runtime roles own 0 relations, cannot CREATE in axiom/public or TEMP, and the runtime group has no CONNECT")
        .outcome(ok, format!("owned={owns} create={create}"));
    assert!(ok);
}
