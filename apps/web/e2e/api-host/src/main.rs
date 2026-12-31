//! CI-only host that serves the real `axiom_api::router` for the frontend Playwright suite.
//! Configuration comes only from environment variables set by .github/workflows/frontend.yml:
//!   AXIOM_TEST_ADMIN_URL   PostgreSQL admin URL (axiom-testkit creates a fresh database + roles + migrations)
//!   AXIOM_E2E_ISSUER       Keycloak issuer, e.g. http://127.0.0.1:8080/realms/axiom
//!   AXIOM_E2E_TENANT       synthetic tenant UUID carried by the e2e user's token (provisioned here)
//!   AXIOM_E2E_API_ADDR     loopback listen address (default 127.0.0.1:8901)
//!
//! The host declares the LOCAL deployment profile (`Profile::LocalCore`) so the local-only synthetic
//! demo seed route is mounted for the e2e suite; staging, production and BYOC never mount it.
//! At start-up it also writes a small synthetic catalog (catalog_seed.rs) through the public
//! catalog-store-pg API as a synthetic data-steward principal (no route, no product code change), and the
//! synthetic dataset, agent policy and one agent draft through public store/runtime APIs (agents_seed.rs).
//!   AXIOM_E2E_ADMIN_SUB    Keycloak subject of the e2e admin (requester of the seeded agent draft)
use std::sync::Arc;

use axiom_api::{AppState, RateLimits, serve};
use axiom_authorization::Enforcer;
use axiom_config::Profile;
use axiom_identity::{InMemoryRevocations, RemoteJwks, TokenValidator, ValidatorConfig};
use axiom_testkit::TestDb;

mod agents_seed;
mod catalog_seed;

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| {
        eprintln!("api-host: {name} must be set");
        std::process::exit(2)
    })
}

#[tokio::main]
async fn main() {
    let issuer = env("AXIOM_E2E_ISSUER");
    let tenant = env("AXIOM_E2E_TENANT");
    let addr = std::env::var("AXIOM_E2E_API_ADDR").unwrap_or_else(|_| "127.0.0.1:8901".into());
    if !addr.starts_with("127.0.0.1:") {
        eprintln!("api-host: refusing non-loopback address {addr}");
        std::process::exit(2);
    }

    let db = TestDb::create().await;
    if let Err(e) = sqlx::query("SELECT axiom.provision_tenant($1::uuid, $2, $3)")
        .bind(&tenant)
        .bind("e2e-web")
        .bind("Synthetic e2e tenant")
        .execute(&db.provisioner)
        .await
    {
        eprintln!("api-host: provisioning the synthetic tenant failed: {e}");
        std::process::exit(1);
    }

    // Synthetic catalog (sources, assets, lineage, glossary) through the public store API.
    let tenant_uuid = match tenant.parse::<uuid::Uuid>() {
        Ok(u) => u,
        Err(e) => {
            eprintln!("api-host: AXIOM_E2E_TENANT is not a UUID: {e}");
            std::process::exit(2)
        }
    };
    match catalog_seed::seed(&db.tdb, tenant_uuid).await {
        Ok(summary) => println!("api-host: {summary}"),
        Err(e) => {
            eprintln!("api-host: catalog seed failed: {e}");
            std::process::exit(1)
        }
    }

    let jwks = match RemoteJwks::new(&format!("{issuer}/protocol/openid-connect/certs")) {
        Ok(j) => j,
        Err(e) => {
            eprintln!("api-host: JWKS client: {e}");
            std::process::exit(1)
        }
    };
    // Synthetic dataset, agent policy/profile and one agent draft (agents_seed.rs). The requester is the e2e
    // admin's Keycloak subject, provisioned by frontend.yml; fail loudly when it is missing.
    let enforcer = Enforcer::new();
    let admin_sub = env("AXIOM_E2E_ADMIN_SUB");
    match agents_seed::seed(&db.tdb, &enforcer, tenant_uuid, &admin_sub).await {
        Ok(summary) => println!("api-host: {summary}"),
        Err(e) => {
            eprintln!("api-host: agents seed failed: {e}");
            std::process::exit(1)
        }
    }

    let validator = TokenValidator::new(ValidatorConfig::new(&issuer, "axiom-api"), Arc::new(jwks), Arc::new(InMemoryRevocations::default()));
    let state = AppState::new(validator, enforcer, db.tdb.clone(), RateLimits::default()).with_profile(Profile::LocalCore);
    let listener = match tokio::net::TcpListener::bind(&addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("api-host: bind {addr}: {e}");
            std::process::exit(1)
        }
    };
    println!("api-host: axiom-api listening on http://{addr} (database {})", db.name);
    if let Err(e) = serve(listener, state).await {
        eprintln!("api-host: server error: {e}");
        std::process::exit(1);
    }
}
