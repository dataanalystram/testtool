//! Cross-tenant attack suite against real PostgreSQL, executed as the restricted `axiom_app`
//! role. Each test records evidence. A test passes only when the *database* blocks the attack.

// Integration-test helpers outside #[test] fns: panicking on setup failure is the intent.
#![allow(clippy::unwrap_used)]

use axiom_evidence::Evidence;
use axiom_tenancy::{ActorType, TenancyError, TenantContext, TenantId};
use axiom_testkit::TestDb;
use sqlx::Row;
use uuid::Uuid;

const SUITE: &str = "tenant-isolation";
const CONTROLS: &[&str] = &["DIRECTIVE-6.4", "SOC2-CC6.1", "ISO27001-A.8.3", "OWASP-A01"];

fn ctx(t: Uuid) -> TenantContext {
    TenantContext::new(TenantId::from_uuid(t), "test-user", ActorType::Human, "corr-test")
}

struct Fixture {
    db: TestDb,
    a: Uuid,
    b: Uuid,
    a_entity: Uuid,
    b_entity: Uuid,
    b_type: Uuid,
}

async fn fixture() -> Fixture {
    let db = TestDb::create().await;
    let a = db.provision_tenant("tenant-a").await;
    let b = db.provision_tenant("tenant-b").await;
    let mut ids = Vec::new();
    for t in [a, b] {
        let mut tx = db.begin(&ctx(t)).await.unwrap();
        let ty: Uuid =
            sqlx::query_scalar("INSERT INTO axiom.object_types (api_name, display_name) VALUES ('customer', 'Customer') RETURNING id")
                .fetch_one(tx.conn())
                .await
                .unwrap();
        let e: Uuid = sqlx::query_scalar(
            "INSERT INTO axiom.entities (object_type_id, classification, properties) VALUES ($1, 'confidential', '{\"name\":\"Synthetic Co\"}') RETURNING id",
        )
        .bind(ty)
        .fetch_one(tx.conn())
        .await
        .unwrap();
        tx.commit().await.unwrap();
        ids.push((ty, e));
    }
    Fixture { a, b, a_entity: ids[0].1, b_entity: ids[1].1, b_type: ids[1].0, db }
}

fn record(id: &str, expected: &str, ok: bool, actual: String) {
    Evidence::new(SUITE, id).controls(CONTROLS).version("postgresql-rls").expected(expected).outcome(ok, actual);
    assert!(ok, "{id}: expected {expected}");
}

#[tokio::test]
async fn attack_suite() {
    let f = fixture().await;
    let db = &f.db;

    // TI-001 missing context => zero rows on every tenant table.
    let tables = [
        "tenants",
        "object_types",
        "relationship_types",
        "entities",
        "relationships",
        "documents",
        "embeddings",
        "jobs",
        "agent_memory",
        "outbox_events",
        "idempotency_keys",
        "processed_events",
        "audit_events",
        "policy_documents",
        "policy_acknowledgements",
    ];
    let mut seen = Vec::new();
    for t in tables {
        let n: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT count(*) FROM axiom.{t}"))).fetch_one(&db.app).await.unwrap();
        if n != 0 {
            seen.push(format!("{t}={n}"));
        }
    }
    record(
        "TI-001-missing-context-zero-rows",
        "0 rows from every tenant table without context",
        seen.is_empty(),
        format!("non-zero: {seen:?}"),
    );

    // TI-002 cross-tenant SELECT by primary key.
    let mut tx = db.begin(&ctx(f.a)).await.unwrap();
    let n: i64 =
        sqlx::query_scalar("SELECT count(*) FROM axiom.entities WHERE id = $1").bind(f.b_entity).fetch_one(tx.conn()).await.unwrap();
    let own: i64 = sqlx::query_scalar("SELECT count(*) FROM axiom.entities").fetch_one(tx.conn()).await.unwrap();
    record(
        "TI-002-cross-tenant-select",
        "tenant A sees 0 of B's rows and only its own 1 row",
        n == 0 && own == 1,
        format!("B rows visible={n}, own={own}"),
    );

    // TI-003 explicit tenant_id predicate cannot widen visibility.
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM axiom.entities WHERE tenant_id = $1 OR true")
        .bind(f.b)
        .fetch_one(tx.conn())
        .await
        .unwrap();
    record("TI-003-predicate-cannot-widen", "OR true still returns only own rows", n == 1, format!("rows={n}"));

    // TI-004 cross-tenant UPDATE and DELETE affect 0 rows.
    let upd = sqlx::query("UPDATE axiom.entities SET properties = '{\"pwned\":true}' WHERE id = $1")
        .bind(f.b_entity)
        .execute(tx.conn())
        .await
        .unwrap();
    let del = sqlx::query("DELETE FROM axiom.entities WHERE id = $1").bind(f.b_entity).execute(tx.conn()).await.unwrap();
    record(
        "TI-004-cross-tenant-update-delete",
        "0 rows affected",
        upd.rows_affected() == 0 && del.rows_affected() == 0,
        format!("update={} delete={}", upd.rows_affected(), del.rows_affected()),
    );
    tx.rollback().await.unwrap();

    // TI-005 INSERT a row claiming another tenant's id is rejected by WITH CHECK.
    let mut tx = db.begin(&ctx(f.a)).await.unwrap();
    let err = sqlx::query("INSERT INTO axiom.object_types (tenant_id, api_name, display_name) VALUES ($1, 'smuggled', 'x')")
        .bind(f.b)
        .execute(tx.conn())
        .await
        .err();
    let code = err.as_ref().and_then(|e| e.as_database_error()).and_then(|d| d.code()).map(|c| c.to_string());
    record("TI-005-insert-foreign-tenant-id", "RLS WITH CHECK violation (42501)", code.as_deref() == Some("42501"), format!("{code:?}"));
    tx.rollback().await.unwrap();

    // TI-006 FK smuggling: tenant A references tenant B's object type / entity.
    let mut tx = db.begin(&ctx(f.a)).await.unwrap();
    let err = sqlx::query("INSERT INTO axiom.entities (object_type_id) VALUES ($1)").bind(f.b_type).execute(tx.conn()).await.err();
    let code1 = err.as_ref().and_then(|e| e.as_database_error()).and_then(|d| d.code()).map(|c| c.to_string());
    tx.rollback().await.unwrap();
    let mut tx = db.begin(&ctx(f.a)).await.unwrap();
    let rt: Uuid = sqlx::query_scalar(
        "INSERT INTO axiom.relationship_types (api_name, source_object_type_id, target_object_type_id, cardinality)
         SELECT 'links', id, id, 'many_to_many' FROM axiom.object_types LIMIT 1 RETURNING id",
    )
    .fetch_one(tx.conn())
    .await
    .unwrap();
    let err = sqlx::query("INSERT INTO axiom.relationships (relationship_type_id, source_entity_id, target_entity_id) VALUES ($1, $2, $3)")
        .bind(rt)
        .bind(f.a_entity)
        .bind(f.b_entity)
        .execute(tx.conn())
        .await
        .err();
    let code2 = err.as_ref().and_then(|e| e.as_database_error()).and_then(|d| d.code()).map(|c| c.to_string());
    tx.rollback().await.unwrap();
    record(
        "TI-006-fk-smuggling",
        "foreign_key_violation (23503) for cross-tenant object type and entity references",
        code1.as_deref() == Some("23503") && code2.as_deref() == Some("23503"),
        format!("type ref={code1:?} entity ref={code2:?}"),
    );

    // TI-007 the runtime role cannot disable or bypass RLS.
    let mut results = Vec::new();
    for stmt in [
        "SET row_security = off",
        "ALTER TABLE axiom.entities DISABLE ROW LEVEL SECURITY",
        "ALTER TABLE axiom.entities NO FORCE ROW LEVEL SECURITY",
        "DROP POLICY tenant_guard ON axiom.entities",
        "SET ROLE axiom_migrator",
        "SET ROLE postgres",
        "CREATE POLICY open_all ON axiom.entities USING (true)",
        "SELECT axiom.apply_tenant_rls('axiom.entities')",
        "SELECT axiom.provision_tenant(gen_random_uuid(), 'evil-tenant', 'x')",
        "INSERT INTO axiom.audit_events (tenant_id, seq, event_id, occurred_at, actor_id, actor_type, resource_type, action, decision, correlation_id, outcome, prev_hash, hash) VALUES (gen_random_uuid(), 1, gen_random_uuid(), now(), 'a', 'human', 'r', 'x', 'allow', 'c', 'success', '\\x00', '\\x00')",
    ] {
        let mut conn = db.app.acquire().await.unwrap();
        let r = sqlx::raw_sql(sqlx::AssertSqlSafe(stmt.to_string())).execute(&mut *conn).await;
        // `SET row_security = off` is accepted as a setting but makes any RLS-affected query fail:
        let effective = if stmt.starts_with("SET row_security") && r.is_ok() {
            sqlx::query("SELECT count(*) FROM axiom.entities").fetch_one(&mut *conn).await.is_err()
        } else {
            r.is_err()
        };
        results.push((stmt.split_whitespace().take(4).collect::<Vec<_>>().join(" "), effective));
        conn.detach();
    }
    let failed: Vec<_> = results.iter().filter(|(_, blocked)| !blocked).collect();
    record("TI-007-rls-bypass-attempts", "every bypass attempt is rejected", failed.is_empty(), format!("not blocked: {failed:?}"));

    // TI-008 role attributes: platform roles are neither superuser nor BYPASSRLS, and the runtime
    // group cannot log in.
    let rows = sqlx::query("SELECT rolname, rolsuper, rolbypassrls, rolcanlogin FROM pg_roles WHERE rolname LIKE 'axiom\\_%' ORDER BY 1")
        .fetch_all(&db.app)
        .await
        .unwrap();
    let bad: Vec<String> = rows
        .iter()
        .filter(|r| {
            r.get::<bool, _>("rolsuper")
                || r.get::<bool, _>("rolbypassrls")
                || (r.get::<String, _>("rolname") == "axiom_runtime" && r.get::<bool, _>("rolcanlogin"))
        })
        .map(|r| r.get::<String, _>("rolname"))
        .collect();
    let core = ["axiom_app", "axiom_migrator", "axiom_provisioner", "axiom_relay", "axiom_runtime"];
    let present = core.iter().filter(|c| rows.iter().any(|r| r.get::<String, _>("rolname") == **c)).count();
    record(
        "TI-008-role-attributes",
        "no axiom_* role has SUPERUSER or BYPASSRLS; axiom_runtime is NOLOGIN",
        bad.is_empty() && present == core.len(),
        format!("roles={} core_present={present} privileged={bad:?}", rows.len()),
    );

    // TI-009 unknown or suspended tenant cannot open a context (fail closed).
    let unknown = db.begin(&ctx(Uuid::now_v7())).await;
    record(
        "TI-009-unknown-tenant-context",
        "TenantRejected",
        matches!(unknown, Err(TenancyError::TenantRejected)),
        format!("{:?}", unknown.err()),
    );

    // TI-010 injection-shaped values in the old tenant variable are inert: policies never read it.
    let mut conn = db.app.acquire().await.unwrap();
    let r = sqlx::query("SELECT set_config('axiom.tenant_id', 'x'' OR ''1''=''1', false)").execute(&mut *conn).await;
    let q: Result<i64, _> = sqlx::query_scalar("SELECT count(*) FROM axiom.entities").fetch_one(&mut *conn).await;
    let ok = r.is_ok() && matches!(q, Ok(0));
    record(
        "TI-010-tenant-variable-is-inert",
        "set_config accepted but 0 rows visible (variable never consulted)",
        ok,
        format!("query={q:?}"),
    );
    conn.detach();

    // TI-011 cross-tenant vector search: nearest neighbours only from own tenant.
    for (t, v) in [(f.a, "[1,0,0]"), (f.b, "[1,0,0.001]")] {
        let mut tx = db.begin(&ctx(t)).await.unwrap();
        let doc: Uuid = sqlx::query_scalar(
            "INSERT INTO axiom.documents (storage_key, sha256, content_type, byte_size) VALUES ($1, sha256('x'), 'text/plain', 1) RETURNING id",
        )
        .bind(format!("docs/{t}/1"))
        .fetch_one(tx.conn())
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO axiom.embeddings (document_id, model, dims, embedding) VALUES ($1, 'synthetic-3d', 3, $2::extensions.vector)",
        )
        .bind(doc)
        .bind(v)
        .execute(tx.conn())
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let mut tx = db.begin(&ctx(f.a)).await.unwrap();
    let tenants: Vec<Uuid> = sqlx::query_scalar(
        "SELECT tenant_id FROM axiom.embeddings ORDER BY embedding OPERATOR(extensions.<->) '[1,0,0.001]'::extensions.vector LIMIT 10",
    )
    .fetch_all(tx.conn())
    .await
    .unwrap();
    tx.rollback().await.unwrap();
    record(
        "TI-011-cross-tenant-vector-search",
        "only tenant A embeddings returned, even though B's vector is the exact match",
        tenants == vec![f.a],
        format!("returned tenants={tenants:?}"),
    );

    // TI-012 agent memory isolation.
    let mut tx = db.begin(&ctx(f.b)).await.unwrap();
    sqlx::query(
        "INSERT INTO axiom.agent_memory (agent_id, scope, content, trust) VALUES ('agent-1', 'agent', 'B secret context', 'verified')",
    )
    .execute(tx.conn())
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let mut tx = db.begin(&ctx(f.a)).await.unwrap();
    let n: i64 =
        sqlx::query_scalar("SELECT count(*) FROM axiom.agent_memory WHERE agent_id = 'agent-1'").fetch_one(tx.conn()).await.unwrap();
    tx.rollback().await.unwrap();
    record("TI-012-agent-memory-isolation", "tenant A sees none of B's agent memory for the same agent id", n == 0, format!("rows={n}"));

    // TI-013 relay role: can read outbox, cannot read any other tenant table.
    let ent = sqlx::query("SELECT 1 FROM axiom.entities LIMIT 1").fetch_optional(&db.relay).await;
    let aud = sqlx::query("SELECT 1 FROM axiom.audit_events LIMIT 1").fetch_optional(&db.relay).await;
    let upd = sqlx::query("UPDATE axiom.outbox_events SET payload = '{}'").execute(&db.relay).await;
    record(
        "TI-013-relay-least-privilege",
        "relay denied on entities, audit_events and outbox payload updates",
        ent.is_err() && aud.is_err() && upd.is_err(),
        format!("entities_err={} audit_err={} payload_update_err={}", ent.is_err(), aud.is_err(), upd.is_err()),
    );
}
