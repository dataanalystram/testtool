//! PostgreSQL source connector against real PostgreSQL 18 (CI service). Builds a throwaway
//! source database with synthetic rows and a SELECT-only login, then checks discovery through
//! information_schema, keys and foreign keys, keyset paging, incremental reads, and that a
//! writable, superuser, BYPASSRLS or REPLICATION login is refused. With AXIOM_REQUIRE_INTEGRATION=1 a missing database
//! is a failure, never a skip.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::str::FromStr;

use axiom_connector_sdk::ConnectionId;
use axiom_connector_sdk::connector::{Connector, ReadRequest};
use axiom_connector_sdk::incremental::Watermark;
use axiom_connector_sdk::runner::{EVENT_RECORD_UPSERTED, SyncOptions, sync_object};
use axiom_connector_sdk::schema::Cardinality;
use axiom_connectors_builtin::postgres::{PgSourceConfig, PostgresConnector};
use common::{Sink, Store};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};

const SETUP: &str = r#"
CREATE TABLE public.accounts (id bigint PRIMARY KEY, name text NOT NULL, change_seq bigint NOT NULL);
CREATE TABLE public.contacts (
    id uuid PRIMARY KEY,
    account_id bigint NOT NULL REFERENCES public.accounts (id),
    email text,
    updated_at timestamptz NOT NULL
);
CREATE TABLE public.no_key (v text);
CREATE SCHEMA hidden;
CREATE TABLE hidden.secrets (id int PRIMARY KEY, v text);
INSERT INTO public.accounts VALUES (1, 'Example Alpha', 10), (2, 'Example Beta', 11), (3, 'Example Gamma', 12), (4, 'Example Delta', 13), (5, 'Example Epsilon', 14);
INSERT INTO public.contacts VALUES
  ('00000000-0000-4000-8000-000000000001', 1, 'a@example.invalid', '2026-12-01T00:00:00Z'),
  ('00000000-0000-4000-8000-000000000002', 2, 'b@example.invalid', '2026-12-02T00:00:00Z');
"#;

fn admin_url() -> Option<String> {
    match std::env::var("AXIOM_TEST_ADMIN_URL") {
        Ok(u) => Some(u),
        Err(_) if std::env::var("AXIOM_REQUIRE_INTEGRATION").as_deref() == Ok("1") => {
            panic!("AXIOM_TEST_ADMIN_URL is required when AXIOM_REQUIRE_INTEGRATION=1")
        }
        Err(_) => None,
    }
}

#[tokio::test]
async fn postgres_source_read_only_discovery_keyset_and_incremental() {
    let Some(url) = admin_url() else {
        eprintln!("SKIP: AXIOM_TEST_ADMIN_URL not set");
        return;
    };
    let base = PgConnectOptions::from_str(&url).unwrap();
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let db = format!("axiom_d_src_{suffix}");
    let role = format!("axiom_d_reader_{}", &suffix[..12]);
    let pw = uuid::Uuid::new_v4().simple().to_string();

    let server = PgPoolOptions::new().max_connections(1).connect_with(base.clone()).await.unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE DATABASE {db}"))).execute(&server).await.unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE ROLE {role} LOGIN PASSWORD '{pw}'"))).execute(&server).await.unwrap();

    let admin = PgPoolOptions::new().max_connections(1).connect_with(base.clone().database(&db)).await.unwrap();
    sqlx::raw_sql(SETUP).execute(&admin).await.unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "GRANT USAGE ON SCHEMA public TO {role}; GRANT SELECT ON ALL TABLES IN SCHEMA public TO {role}; REVOKE CREATE ON SCHEMA public FROM PUBLIC;"
    )))
    .execute(&admin)
    .await
    .unwrap();

    let reader =
        PgPoolOptions::new().max_connections(2).connect_with(base.clone().database(&db).username(&role).password(&pw)).await.unwrap();
    let mut cfg = PgSourceConfig::default();
    cfg.cursors.insert("public.accounts".into(), "change_seq".into());
    cfg.cursors.insert("public.contacts".into(), "updated_at".into());

    // The superuser admin login is refused as a source login.
    assert!(PostgresConnector::connect(admin.clone(), cfg.clone()).await.is_err(), "superuser must be refused");

    let pg = PostgresConnector::connect(reader.clone(), cfg.clone()).await.unwrap();
    let names: Vec<_> = pg.discover_objects().await.unwrap().into_iter().map(|o| o.name).collect();
    assert_eq!(names, vec!["public.accounts", "public.contacts", "public.no_key"], "hidden schema not exposed");

    let contacts = pg.describe_object("public.contacts").await.unwrap();
    assert_eq!(contacts.primary_key, vec!["id"]);
    assert_eq!(contacts.field("account_id").unwrap().references, vec!["public.accounts"]);
    assert!(contacts.relationships.iter().any(|r| r.to_object == "public.accounts" && r.cardinality == Cardinality::ManyToOne));
    assert_eq!(contacts.field("updated_at").unwrap().data_type, "timestamp with time zone");
    assert!(contacts.field("email").unwrap().nullable);
    assert!(pg.describe_object("hidden.secrets").await.is_err(), "outside configured schemas");

    // Keyset paging (page size 2 over 5 rows) through the runner, with reconciliation.
    let (sink, store) = (Sink::default(), Store::default());
    let mut opts = SyncOptions::new(ConnectionId::new("pg-synthetic").unwrap(), "run-1");
    opts.page_size = 2;
    let r = sync_object(&pg, &sink, &store, "tenant-synthetic", &opts, "public.accounts").await.unwrap();
    assert_eq!((r.records, r.pages), (5, 3));
    assert!(r.reconciliation.reconciled());
    assert_eq!(r.watermark, Some(Watermark::Integer(14)));

    // Incremental: a changed row and a new row since the watermark.
    sqlx::raw_sql("UPDATE public.accounts SET name = 'Example Beta (renamed)', change_seq = 15 WHERE id = 2; INSERT INTO public.accounts VALUES (6, 'Example Zeta', 16);")
        .execute(&admin)
        .await
        .unwrap();
    opts.run_id = "run-2".into();
    let r2 = sync_object(&pg, &sink, &store, "tenant-synthetic", &opts, "public.accounts").await.unwrap();
    // >= watermark re-reads the boundary row (seq 14); its idempotency key is unchanged.
    assert_eq!(r2.records, 3);
    assert_eq!(sink.of_type(EVENT_RECORD_UPSERTED).len(), 7, "5 + renamed + new; boundary row de-duplicated");
    assert_eq!(r2.watermark, Some(Watermark::Integer(16)));

    // Timestamp cursor (token watermark) and composite-free keyset on uuid.
    let page = pg.read_page(&ReadRequest { object: "public.contacts".into(), watermark: None, page: None, page_size: 10 }).await.unwrap();
    assert_eq!(page.items.len(), 2);
    let tok = page.items[1].watermark.clone().unwrap();
    let inc =
        pg.read_page(&ReadRequest { object: "public.contacts".into(), watermark: Some(tok), page: None, page_size: 10 }).await.unwrap();
    assert_eq!(inc.items.len(), 1);
    assert_eq!(inc.items[0].fields["email"], "b@example.invalid");

    // No primary key => keyset read refused, not guessed.
    assert!(pg.read_page(&ReadRequest { object: "public.no_key".into(), watermark: None, page: None, page_size: 10 }).await.is_err());

    // BYPASSRLS and REPLICATION logins are refused even with SELECT-only grants.
    for attr in ["BYPASSRLS", "REPLICATION"] {
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!("ALTER ROLE {role} {attr}"))).execute(&server).await.unwrap();
        let fresh =
            PgPoolOptions::new().max_connections(1).connect_with(base.clone().database(&db).username(&role).password(&pw)).await.unwrap();
        assert!(PostgresConnector::connect(fresh.clone(), cfg.clone()).await.is_err(), "{attr} login must be refused");
        fresh.close().await;
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!("ALTER ROLE {role} NO{attr}"))).execute(&server).await.unwrap();
    }

    // A login that can write is refused.
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("GRANT INSERT ON public.accounts TO {role}"))).execute(&admin).await.unwrap();
    assert!(PostgresConnector::connect(reader.clone(), cfg).await.is_err(), "writable login must be refused");

    reader.close().await;
    admin.close().await;
    let _ = sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP DATABASE {db} WITH (FORCE)"))).execute(&server).await;
    let _ = sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP ROLE {role}"))).execute(&server).await;
}
