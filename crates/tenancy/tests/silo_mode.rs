//! Silo mode (ADR-005): one database + one login + one binding key per tenant, behind the same
//! `TenantDb` API the pooled mode uses. Proves that application code is mode-agnostic and that
//! silo boundaries hold at the connection layer, with RLS + binding kept as defence in depth.

// Integration-test helpers outside #[test] fns: panicking on setup failure is the intent.
#![allow(clippy::unwrap_used)]

use std::collections::HashMap;

use axiom_evidence::Evidence;
use axiom_tenancy::{ActorType, SiloTarget, TenancyError, TenantContext, TenantDb, TenantId, TenantTx};
use axiom_testkit::{TestDb, TokenSpec};
use uuid::Uuid;

const SUITE: &str = "tenant-silo-mode";
const CONTROLS: &[&str] = &["DIRECTIVE-6.4", "SOC2-CC6.1", "ISO27001-A.8.3", "ISO27001-A.8.22"];

fn ctx(t: Uuid) -> TenantContext {
    TenantContext::new(TenantId::from_uuid(t), "silo-test", ActorType::Service, "corr-silo")
}

fn record(id: &str, expected: &str, ok: bool, actual: String) {
    Evidence::new(SUITE, id).controls(CONTROLS).version("silo-v1").expected(expected).outcome(ok, actual.clone());
    assert!(ok, "{id}: expected {expected}; actual {actual}");
}

/// Mode-agnostic application code: write one entity, return how many entities the tenant sees.
async fn write_and_count(tdb: &TenantDb, t: Uuid, label: &str) -> Result<i64, TenancyError> {
    let mut tx = tdb.begin(&ctx(t)).await?;
    let ty: Uuid = sqlx::query_scalar(
        "INSERT INTO axiom.object_types (api_name, display_name) VALUES ('item', 'Item')
         ON CONFLICT (tenant_id, api_name, version) DO UPDATE SET display_name = EXCLUDED.display_name RETURNING id",
    )
    .fetch_one(tx.conn())
    .await?;
    sqlx::query("INSERT INTO axiom.entities (object_type_id, properties) VALUES ($1, jsonb_build_object('label', $2::text))")
        .bind(ty)
        .bind(label)
        .execute(tx.conn())
        .await?;
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM axiom.entities").fetch_one(tx.conn()).await?;
    tx.commit().await?;
    Ok(n)
}

fn sqlstate(e: &sqlx::Error) -> String {
    e.as_database_error().and_then(|d| d.code()).map(|c| c.to_string()).unwrap_or_else(|| e.to_string())
}

#[tokio::test]
async fn pooled_and_silo_modes() {
    let pooled = TestDb::create().await;
    let silo_a = TestDb::create().await;
    let silo_b = TestDb::create().await;
    let p1 = pooled.provision_tenant("pooled-1").await;
    let p2 = pooled.provision_tenant("pooled-2").await;
    let ta = silo_a.provision_tenant("silo-a").await;
    let tb = silo_b.provision_tenant("silo-b").await;
    let (login_a, pool_a) = silo_a.make_silo().await;
    let (login_b, pool_b) = silo_b.make_silo().await;

    let silo = TenantDb::silo(HashMap::from([
        (TenantId::from_uuid(ta), SiloTarget { pool: pool_a.clone(), binder: silo_a.silo_binder(&login_a) }),
        (TenantId::from_uuid(tb), SiloTarget { pool: pool_b.clone(), binder: silo_b.silo_binder(&login_b) }),
    ]));

    // SM-001 identical application code in both modes; each tenant sees only its own rows.
    let r = (
        write_and_count(&pooled.tdb, p1, "p1").await.ok(),
        write_and_count(&pooled.tdb, p2, "p2").await.ok(),
        write_and_count(&pooled.tdb, p2, "p2b").await.ok(),
        write_and_count(&silo, ta, "a").await.ok(),
        write_and_count(&silo, tb, "b").await.ok(),
        write_and_count(&silo, tb, "b2").await.ok(),
    );
    let ok =
        r == (Some(1), Some(1), Some(2), Some(1), Some(1), Some(2)) && pooled.tdb.mode_name() == "pooled" && silo.mode_name() == "silo";
    record("SM-001-same-code-both-modes", "pooled p1=1 p2=1,2; silo a=1 b=1,2", ok, format!("{r:?}"));

    // SM-002 routing refuses tenants the silo map does not serve, before opening a connection.
    let unknown = silo.begin(&ctx(p1)).await;
    let random = silo.begin(&ctx(Uuid::now_v7())).await;
    let ok = matches!(unknown, Err(TenancyError::UnknownTenant)) && matches!(random, Err(TenancyError::UnknownTenant));
    record(
        "SM-002-silo-routing-refuses-unknown-tenant",
        "UnknownTenant",
        ok,
        format!("pooled-tenant={:?} random={:?}", unknown.err(), random.err()),
    );

    // SM-003 connection-layer isolation: each login reaches only its own database.
    let attempts = [
        (login_a.as_str(), silo_b.name.as_str(), "silo-a login -> silo-b db"),
        (login_a.as_str(), pooled.name.as_str(), "silo-a login -> pooled db"),
        (login_b.as_str(), silo_a.name.as_str(), "silo-b login -> silo-a db"),
        ("axiom_app", silo_a.name.as_str(), "pooled login -> silo-a db"),
        ("axiom_app", silo_b.name.as_str(), "pooled login -> silo-b db"),
    ];
    let mut leaks = Vec::new();
    for (role, dbname, label) in attempts {
        match pooled.try_connect(role, dbname).await {
            Ok(_) => leaks.push(format!("{label}: CONNECTED")),
            Err(e) if sqlstate(&e) == "42501" => {}
            Err(e) => leaks.push(format!("{label}: unexpected {}", sqlstate(&e))),
        }
    }
    let own = pooled.try_connect(&login_a, &silo_a.name).await.is_ok();
    record(
        "SM-003-login-reaches-only-its-database",
        "42501 for every cross-silo connection; own database reachable",
        leaks.is_empty() && own,
        format!("leaks={leaks:?} own_ok={own}"),
    );

    // SM-004 tokens do not travel between silos: B's tenant/key are meaningless in A.
    // B's key and B's scope, presented to A's pool.
    let r1 = TenantTx::begin_with(&pool_a, &ctx(tb), |x| {
        TokenSpec { isolation: "silo".into(), role: login_b.clone(), ..silo_b.token(tb, x) }.craft()
    })
    .await;
    // A's key and A's scope, for B's tenant (unknown in A).
    let r2 = TenantTx::begin_with(&pool_a, &ctx(tb), |x| {
        TokenSpec { isolation: "silo".into(), role: login_a.clone(), ..silo_a.token(tb, x) }.craft()
    })
    .await;
    let misrouted = TenantTx::begin(&pool_a, &silo_b.silo_binder(&login_b), &ctx(tb)).await;
    let ok = [&r1, &r2, &misrouted].iter().all(|r| matches!(r, Err(TenancyError::TenantRejected)));
    record(
        "SM-004-cross-silo-tokens-rejected",
        "TenantRejected for B's token in A (B's key, A's key, and a mis-routed pool)",
        ok,
        format!("b_key={:?} a_key={:?} misrouted={:?}", r1.err(), r2.err(), misrouted.err()),
    );

    // SM-005 defence in depth inside a silo: no binding => 0 rows, the tenant variable is inert,
    // and the silo login cannot assume the runtime group or another role.
    let unbound: i64 = sqlx::query_scalar("SELECT count(*) FROM axiom.entities").fetch_one(&pool_a).await.unwrap();
    let mut conn = pool_a.acquire().await.unwrap();
    sqlx::query("SELECT set_config('axiom.tenant_id', $1, false)").bind(ta.to_string()).execute(&mut *conn).await.unwrap();
    let guc: i64 = sqlx::query_scalar("SELECT count(*) FROM axiom.entities").fetch_one(&mut *conn).await.unwrap();
    let set_role = sqlx::raw_sql("SET ROLE axiom_runtime").execute(&mut *conn).await.is_err();
    conn.detach();
    let ok = unbound == 0 && guc == 0 && set_role;
    record(
        "SM-005-rls-still-enforced-in-silo",
        "0 rows unbound and after set_config; SET ROLE refused",
        ok,
        format!("unbound={unbound} guc={guc} set_role_refused={set_role}"),
    );

    // SM-006 silo login attributes: not superuser / BYPASSRLS, CONNECT only on its own database.
    let row: (bool, bool, bool, bool) = sqlx::query_as(
        "SELECT r.rolsuper, r.rolbypassrls, has_database_privilege($1, $2, 'CONNECT'), has_database_privilege($1, $3, 'CONNECT')
         FROM pg_roles r WHERE r.rolname = $1",
    )
    .bind(&login_a)
    .bind(&silo_a.name)
    .bind(&silo_b.name)
    .fetch_one(&pooled.admin)
    .await
    .unwrap();
    let ok = row == (false, false, true, false);
    record("SM-006-silo-login-attributes", "super=false bypassrls=false connect(own)=true connect(other)=false", ok, format!("{row:?}"));
}
