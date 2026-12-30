//! Test support: an isolated, fully provisioned PostgreSQL database per test binary.
//!
//! Requires `AXIOM_TEST_ADMIN_URL` (a superuser/admin URL, e.g.
//! `postgres://postgres:postgres@127.0.0.1:5432/postgres`). The kit:
//!   1. creates a fresh database `axiom_t_<random>`;
//!   2. runs `deployment/postgres/bootstrap.sql` as admin (roles, extensions, schema);
//!   3. runs every migration as `axiom_migrator` (NOT superuser);
//!   4. returns pools for the restricted runtime roles.
//!
//! Tests that need the database FAIL (not skip) when the variable is missing, so a
//! misconfigured CI job cannot silently pass the security suite.

use std::str::FromStr;
use std::time::Duration;

use sha2::{Digest, Sha256};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use uuid::Uuid;

use axiom_tenancy::{BindingScope, Isolation, TenancyError, TenantBinder, TenantContext, TenantDb, TenantTx};
use hmac::{Hmac, Mac};
use rand::RngCore;

pub const BOOTSTRAP_SQL: &str = include_str!("../../../deployment/postgres/bootstrap.sql");

/// Deployment id every test database is configured with (`axiom.configure_deployment`).
pub const TEST_DEPLOYMENT: &str = "axiom-test";

/// Advisory-lock key serialising cluster-wide role setup across concurrent test processes.
const ROLE_SETUP_LOCK: i64 = 0x6178_696f_6d5f_726f; // "axiom_ro"

pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

#[derive(Debug, Clone)]
pub struct TestDb {
    pub name: String,
    /// Admin connection to the test database (superuser) - for tamper simulation only.
    pub admin: PgPool,
    /// `axiom_app`: the restricted runtime role used by the API.
    pub app: PgPool,
    /// `axiom_relay`: outbox relay role.
    pub relay: PgPool,
    /// `axiom_provisioner`: tenant provisioning role.
    pub provisioner: PgPool,
    /// Binder whose key is installed in this database.
    pub binder: TenantBinder,
    /// The raw binding key (tests only: lets attack tests craft tampered tokens).
    pub binding_key: Vec<u8>,
    /// Pooled-mode handle over `app`.
    pub tdb: TenantDb,
    base: PgConnectOptions,
    role_password: String,
}

pub fn admin_url() -> String {
    std::env::var("AXIOM_TEST_ADMIN_URL")
        .unwrap_or_else(|_| panic!("AXIOM_TEST_ADMIN_URL must be set to a PostgreSQL admin URL for database tests (see Makefile `test`)"))
}

impl TestDb {
    pub async fn create() -> TestDb {
        let admin_url = admin_url();
        let base = PgConnectOptions::from_str(&admin_url).expect("valid AXIOM_TEST_ADMIN_URL");
        // Same password across concurrently running test binaries (roles are cluster-wide).
        let role_password = hex::encode(Sha256::digest(format!("axiom-test-roles:{admin_url}").as_bytes()));
        let name = format!("axiom_t_{}", Uuid::new_v4().simple());

        let server = PgPoolOptions::new().max_connections(1).connect_with(base.clone()).await.expect("connect admin");
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}"))).execute(&server).await.expect("create test database");
        server.close().await;

        let admin = PgPoolOptions::new().max_connections(2).connect_with(base.clone().database(&name)).await.expect("connect test db");
        // Roles are cluster-wide and nextest runs each test in its own process, so concurrent
        // test binaries race on CREATE ROLE / ALTER ROLE (PostgreSQL reports XX000 "tuple
        // concurrently updated" for simultaneous catalog updates of the same role). Serialise the
        // cluster-wide part with a session-level advisory lock held on ONE connection. Advisory
        // locks are scoped per database, so take it on the admin URL's database (the shared
        // maintenance database every test binary connects to), not on the per-test database.
        let mut gate = {
            use sqlx::ConnectOptions;
            base.clone().connect().await.expect("connect admin (role gate)")
        };
        sqlx::query("SELECT pg_advisory_lock($1)").bind(ROLE_SETUP_LOCK).execute(&mut gate).await.expect("take role-setup lock");
        let setup = async {
            let mut attempt = 0;
            loop {
                attempt += 1;
                match sqlx::raw_sql(BOOTSTRAP_SQL).execute(&admin).await {
                    Ok(_) => break,
                    Err(e) if attempt < 5 => {
                        eprintln!("bootstrap attempt {attempt} failed ({e}); retrying");
                        tokio::time::sleep(Duration::from_millis(200 * attempt)).await;
                    }
                    Err(e) => panic!("bootstrap.sql failed: {e}"),
                }
            }
            for role in ["axiom_migrator", "axiom_app", "axiom_relay", "axiom_provisioner"] {
                let stmt = format!("ALTER ROLE {role} PASSWORD '{role_password}'");
                sqlx::raw_sql(sqlx::AssertSqlSafe(stmt)).execute(&admin).await.expect("set role password");
            }
        };
        setup.await;
        sqlx::query("SELECT pg_advisory_unlock($1)").bind(ROLE_SETUP_LOCK).execute(&mut gate).await.expect("release role-setup lock");
        {
            use sqlx::Connection;
            let _ = gate.close().await;
        }

        let mut key = vec![0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut key);
        let scope = BindingScope::new(TEST_DEPLOYMENT, Isolation::Pooled, &name, "axiom_app").expect("scope");
        let binder = TenantBinder::new("test-key", key.clone(), scope).expect("binder");
        let lazy = PgPool::connect_lazy_with(base.clone());
        let db = TestDb {
            binding_key: key.clone(),
            binder: binder.clone(),
            tdb: TenantDb::pooled(lazy, binder.clone()),
            name: name.clone(),
            admin,
            app: PgPool::connect_lazy_with(base.clone()),
            relay: PgPool::connect_lazy_with(base.clone()),
            provisioner: PgPool::connect_lazy_with(base.clone()),
            base,
            role_password,
        };
        let migrator = db.pool_for("axiom_migrator", 2, Some("axiom")).await;
        MIGRATOR.run(&migrator).await.expect("migrations as axiom_migrator");
        sqlx::query("SELECT axiom.install_binding_key($1, $2)")
            .bind("test-key")
            .bind(&key)
            .execute(&migrator)
            .await
            .expect("install binding key");
        sqlx::query("SELECT axiom.configure_deployment($1, 'pooled', 300)")
            .bind(TEST_DEPLOYMENT)
            .execute(&migrator)
            .await
            .expect("configure deployment identity");
        migrator.close().await;

        let app = db.pool_for("axiom_app", 8, None).await;
        TestDb {
            tdb: TenantDb::pooled(app.clone(), db.binder.clone()),
            app,
            relay: db.pool_for("axiom_relay", 2, None).await,
            provisioner: db.pool_for("axiom_provisioner", 1, None).await,
            ..db
        }
    }

    pub fn connect_options(&self, role: &str) -> PgConnectOptions {
        self.base.clone().database(&self.name).username(role).password(&self.role_password)
    }

    /// A pool for `role` with `max` connections.
    pub async fn pool_for(&self, role: &str, max: u32, search_path: Option<&str>) -> PgPool {
        let mut opts = self.connect_options(role);
        if let Some(sp) = search_path {
            opts = opts.options([("search_path", sp)]);
        }
        PgPoolOptions::new()
            .max_connections(max)
            .acquire_timeout(Duration::from_secs(10))
            .connect_with(opts)
            .await
            .unwrap_or_else(|e| panic!("connect as {role}: {e}"))
    }

    /// Begin a tenant-bound transaction on the pooled app pool.
    pub async fn begin(&self, ctx: &TenantContext) -> Result<TenantTx, TenancyError> {
        self.tdb.begin(ctx).await
    }

    /// Turn this database into a tenant silo: a dedicated login that inherits `axiom_runtime`
    /// grants (no SET ROLE) and holds CONNECT on this database only. The shared pooled login
    /// loses CONNECT here. Returns the login name and a pool for it.
    pub async fn make_silo(&self) -> (String, PgPool) {
        let login = format!("axiom_silo_{}", &Uuid::new_v4().simple().to_string()[..12]);
        let stmts = [
            format!("REVOKE CONNECT ON DATABASE {} FROM axiom_app", self.name),
            format!(
                "CREATE ROLE {login} LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '{}'",
                self.role_password
            ),
            format!("GRANT axiom_runtime TO {login} WITH INHERIT TRUE, SET FALSE, ADMIN FALSE"),
            format!("ALTER ROLE {login} SET statement_timeout = '15s'"),
            format!("GRANT CONNECT ON DATABASE {} TO {login}", self.name),
        ];
        for s in stmts {
            sqlx::raw_sql(sqlx::AssertSqlSafe(s)).execute(&self.admin).await.expect("silo setup");
        }
        sqlx::query("SELECT axiom.configure_deployment($1, 'silo', 300)")
            .bind(TEST_DEPLOYMENT)
            .execute(&self.admin)
            .await
            .expect("configure silo deployment identity");
        let pool = self.pool_for(&login, 4, None).await;
        (login, pool)
    }

    /// The binder for a silo login created by [`TestDb::make_silo`] (same key, silo scope).
    pub fn silo_binder(&self, login: &str) -> TenantBinder {
        self.binder.with_scope(BindingScope::new(TEST_DEPLOYMENT, Isolation::Silo, &self.name, login).expect("silo scope"))
    }

    /// A token spec for `tenant` and transaction `xact` with this database's valid defaults
    /// (pooled scope, `axiom_app`, key `test-key`, 60 s expiry, fresh nonce). Tests mutate fields.
    pub fn token(&self, tenant: Uuid, xact: i64) -> TokenSpec {
        TokenSpec {
            key: self.binding_key.clone(),
            tenant: tenant.to_string(),
            exp_unix: now_unix() + 60,
            nonce: nonce(),
            xact,
            deployment: TEST_DEPLOYMENT.into(),
            isolation: "pooled".into(),
            database: self.name.clone(),
            role: "axiom_app".into(),
            key_id: "test-key".into(),
        }
    }

    /// Try to open a single connection as `role` to database `database` (for negative tests).
    pub async fn try_connect(&self, role: &str, database: &str) -> Result<sqlx::PgConnection, sqlx::Error> {
        use sqlx::ConnectOptions;
        self.base.clone().database(database).username(role).password(&self.role_password).connect().await
    }

    /// Provision a synthetic tenant through the control-plane function.
    pub async fn provision_tenant(&self, slug: &str) -> Uuid {
        let id = Uuid::now_v7();
        sqlx::query("SELECT axiom.provision_tenant($1, $2, $3)")
            .bind(id)
            .bind(format!("{slug}-{}", &id.simple().to_string()[24..]))
            .bind(format!("Synthetic {slug}"))
            .execute(&self.provisioner)
            .await
            .expect("provision tenant");
        id
    }
}

/// Explicit parts of a v2 binding token (attack tests only).
/// Mirrors `v2.<tenant>.<exp>.<nonce>.<xact>.<deployment>.<isolation>.<database>.<role>.<key id>.<hmac>`.
#[derive(Debug, Clone)]
pub struct TokenSpec {
    pub key: Vec<u8>,
    pub tenant: String,
    pub exp_unix: i64,
    pub nonce: String,
    pub xact: i64,
    pub deployment: String,
    pub isolation: String,
    pub database: String,
    pub role: String,
    pub key_id: String,
}

impl TokenSpec {
    /// Sign the spec with `self.key`.
    pub fn craft(&self) -> String {
        let body = format!(
            "v2|{}|{}|{}|{}|{}|{}|{}|{}|{}",
            self.tenant, self.exp_unix, self.nonce, self.xact, self.deployment, self.isolation, self.database, self.role, self.key_id
        );
        let mut m = <Hmac<Sha256> as Mac>::new_from_slice(&self.key).expect("hmac key");
        m.update(body.as_bytes());
        format!("{}.{}", body.replace('|', "."), hex::encode(m.finalize().into_bytes()))
    }
}

/// The current transaction id on `conn` (assigns one if needed).
pub async fn current_xact(conn: &mut sqlx::PgConnection) -> i64 {
    sqlx::query_scalar("SELECT pg_current_xact_id()::text::bigint").fetch_one(conn).await.expect("pg_current_xact_id")
}

/// Is `AXIOM_REQUIRE_INTEGRATION=1` set (CI)? Then a missing dependency is a failure, not a skip.
pub fn integration_required() -> bool {
    std::env::var("AXIOM_REQUIRE_INTEGRATION").as_deref() == Ok("1")
}

/// Current unix time in seconds.
pub fn now_unix() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or_default()
}

/// A fresh random 32-hex-char nonce.
pub fn nonce() -> String {
    let mut n = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut n);
    hex::encode(n)
}
