//! `axiom-worker`: background processing for one deployment.
//!
//! Loops (each can be switched off; all stop on SIGTERM after the drain period):
//! * **outbox relay** (`AXIOM_WORKER_OUTBOX`, default `on`): claims due outbox events with a lease
//!   (`axiom_events::OutboxRelay`, database role `axiom_relay` via `AXIOM_RELAY_DATABASE_URL`) and
//!   publishes them to the profile's queue. Wired for GCP Pub/Sub (production: Workload Identity
//!   via ADC; local-gcp: the loopback emulator). AWS and Azure publishers are not wired in this
//!   build: those profiles must set `AXIOM_WORKER_OUTBOX=off` or the worker refuses to start.
//!   local-core has no message bus.
//! * **permit purge** (`AXIOM_PERMIT_PURGE`, default `on`): once a day at 03:15 UTC
//!   (`axiom_authorization::durable::PERMIT_PURGE_SCHEDULE`) for each tenant in
//!   `AXIOM_WORKER_TENANTS`, retention `AXIOM_PERMIT_RETENTION_DAYS` (default 30).
//! * **automation** (`AXIOM_WORKER_AUTOMATION`, default `on`): for each tenant in
//!   `AXIOM_WORKER_TENANTS` every `AXIOM_AUTOMATION_POLL_SECS` (default 5): ingest trigger
//!   events, poll insights, wake waiting runs and advance due runs on the durable job queue
//!   (`axiom_automation_store_pg::worker::AutomationWorker`, lease-based; at most 50 advances per
//!   tenant per cycle). It has no write path to ontology objects: each data change is an M5
//!   agent draft that a different MFA-authenticated human approves and the M5 agents worker
//!   executes under a single-use permit.
//! * **agents executor** (`AXIOM_WORKER_AGENTS`, default `on`; M0.5): execute-only mode of the M5
//!   agents worker (`axiom_agents_store_pg::worker::Worker::execute_only`). It claims only
//!   `execute` jobs, i.e. drafts a different MFA-authenticated human approved (agent runs and M7
//!   automation drafts alike), and runs them under the single-use approval permit with the kill
//!   switch, session and reviewed-diff checks. It never plans: no hosted model adapter makes live
//!   calls in this build (`axiom_model_gateway::StubAdapter`), so `plan` jobs stay queued.
//!   Before each tenant cycle the worker hydrates the tenant's durable agent profiles
//!   (`axiom.agent_policy_profiles`, written by agent registration) into its enforcer; an agent
//!   without a stored profile is unknown and its execution is refused (fail closed). The gauge
//!   `axiom_worker_agents_enabled` is 1 while the executor runs.
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use axiom_agents_store_pg::worker::{Processed, Worker as AgentsWorker};
use axiom_authorization::Enforcer;
use axiom_authorization::durable::{PERMIT_RETENTION_DEFAULT_DAYS, run_permit_purge};
use axiom_automation_store_pg::worker::AutomationWorker;
use axiom_cloud::MessageQueueProvider;
use axiom_cloud_gcp::{GcpEmulator, PubSubQueue};
use axiom_config::{AppConfig, CloudProvider, EnvSnapshot, Redacted};
use axiom_events::{EventPublisher, OutboxRelay, QueuePublisher, RelayConfig};
use axiom_server::admin::{self, Metrics};
use axiom_server::settings::{Runtime, parse_tenants};
use axiom_server::{EXIT_CONFIG, EXIT_RUNTIME, db, init_tracing, report_config_error, shutdown};
use axiom_tenancy::{ActorType, BoundPrincipal, TenantContext, TenantDb, TenantId};
use chrono::{DateTime, Duration as ChronoDuration, NaiveTime, Utc};

fn refuse(message: &str) -> ExitCode {
    tracing::error!(message = %message, "configuration refused");
    ExitCode::from(EXIT_CONFIG)
}

fn switch(env: &EnvSnapshot, key: &str) -> Result<bool, String> {
    match env.get(key).unwrap_or("on") {
        "on" | "true" | "1" => Ok(true),
        "off" | "false" | "0" => Ok(false),
        _ => Err(format!("{key}: on|off")),
    }
}

/// Load `tenant`'s durable agent profiles into `enforcer` (fail closed: a store error leaves the
/// tenant skipped for this cycle).
async fn hydrate_profiles(tdb: &TenantDb, enforcer: &Enforcer, tenant: TenantId) -> Result<u64, String> {
    let ctx = TenantContext::new(tenant, "axiom-worker", ActorType::Service, "worker-hydrate-profiles");
    let mut tx = tdb.begin_as(&ctx, &BoundPrincipal::new("axiom-worker", ActorType::Service, false)).await.map_err(|e| e.to_string())?;
    let v = enforcer.hydrate_agent_profiles(&mut tx).await.map_err(|e| e.to_string())?;
    tx.rollback().await.map_err(|e| e.to_string())?;
    Ok(v)
}

/// Next 03:15 UTC strictly after `now`.
fn next_purge_at(now: DateTime<Utc>) -> DateTime<Utc> {
    let at = NaiveTime::from_hms_opt(3, 15, 0).unwrap_or(NaiveTime::MIN);
    let today = now.date_naive().and_time(at).and_utc();
    if today > now { today } else { today + ChronoDuration::days(1) }
}

#[tokio::main]
async fn main() -> ExitCode {
    init_tracing();
    // `*_FILE` secret variants (database URLs) are resolved once; every later read sees the value.
    let env = match axiom_config::resolve_secret_files(&EnvSnapshot::from_process_env()) {
        Ok(e) => e,
        Err(e) => {
            report_config_error(&e);
            return ExitCode::from(EXIT_CONFIG);
        }
    };
    let cfg = match AppConfig::from_env(&env) {
        Ok(c) => c,
        Err(e) => {
            report_config_error(&e);
            return ExitCode::from(EXIT_CONFIG);
        }
    };
    let rt = match Runtime::from_env(&env, cfg.profile) {
        Ok(r) => r,
        Err(errors) => {
            for e in errors {
                tracing::error!(message = %e, "configuration refused");
            }
            return ExitCode::from(EXIT_CONFIG);
        }
    };
    let (outbox_on, purge_on, automation_on) =
        match (switch(&env, "AXIOM_WORKER_OUTBOX"), switch(&env, "AXIOM_PERMIT_PURGE"), switch(&env, "AXIOM_WORKER_AUTOMATION")) {
            (Ok(a), Ok(b), Ok(c)) => (a, b, c),
            (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => return refuse(&e),
        };
    let agents_on = match switch(&env, "AXIOM_WORKER_AGENTS") {
        Ok(v) => v,
        Err(e) => return refuse(&e),
    };
    let automation_poll = match env.get("AXIOM_AUTOMATION_POLL_SECS").map(str::parse::<u64>) {
        None => 5,
        Some(Ok(v)) if (1..=3600).contains(&v) => v,
        Some(_) => return refuse("AXIOM_AUTOMATION_POLL_SECS: integer between 1 and 3600"),
    };
    let tenants: Vec<TenantId> = match parse_tenants(env.get("AXIOM_WORKER_TENANTS")) {
        Ok(t) => t,
        Err(e) => return refuse(&e),
    };
    let retention_days = match env.get("AXIOM_PERMIT_RETENTION_DAYS").map(str::parse::<i64>) {
        None => PERMIT_RETENTION_DEFAULT_DAYS,
        Some(Ok(d)) if (1..=400).contains(&d) => d,
        Some(_) => return refuse("AXIOM_PERMIT_RETENTION_DAYS: integer between 1 and 400"),
    };
    let purge_on_start = matches!(env.get("AXIOM_PERMIT_PURGE_ON_START"), Some("true" | "1" | "on"));

    let metrics = Metrics::new();
    metrics.gauge("axiom_worker_agents_enabled", i64::from(agents_on));
    if agents_on {
        tracing::info!(
            "agents executor in execute-only mode: approved drafts execute; planning needs a model provider (none in this build)"
        );
    }

    let pool = match db::lazy_pool(&cfg.database_url, rt.db_max_connections.min(4), None) {
        Ok(p) => p,
        Err(e) => return refuse(&e),
    };
    let tdb = match db::tenant_db(&rt, &cfg.database_url, pool.clone()) {
        Ok(t) => t,
        Err(e) => return refuse(&e),
    };

    // Outbox relay: role + publisher.
    let mut relay: Option<(OutboxRelay, Arc<dyn EventPublisher>, sqlx::PgPool)> = None;
    if outbox_on {
        let Some(relay_url) = env.get("AXIOM_RELAY_DATABASE_URL").map(Redacted::new) else {
            return refuse("AXIOM_RELAY_DATABASE_URL: required while AXIOM_WORKER_OUTBOX=on");
        };
        if let Err(e) = db::check_extra_db_url(cfg.profile, "AXIOM_RELAY_DATABASE_URL", &relay_url) {
            return refuse(&e);
        }
        let Some(queue_name) = env.get("AXIOM_OUTBOX_QUEUE").map(str::to_string) else {
            return refuse("AXIOM_OUTBOX_QUEUE: required while AXIOM_WORKER_OUTBOX=on");
        };
        let queue: PubSubQueue = match cfg.profile.cloud_provider() {
            CloudProvider::Gcp => {
                let Some(project) = env.get("AXIOM_GCP_PROJECT") else {
                    return refuse("AXIOM_GCP_PROJECT: required for the Pub/Sub publisher");
                };
                let made = if cfg.profile.is_local() {
                    match cfg.cloud.endpoint.as_ref() {
                        Some(ep) => GcpEmulator::loopback(ep.as_str().trim_end_matches('/'), project).and_then(|e| e.pubsub()),
                        None => return refuse("AXIOM_CLOUD_ENDPOINT: required for local-gcp"),
                    }
                } else {
                    PubSubQueue::production(project).await
                };
                match made {
                    Ok(q) => q,
                    Err(e) => {
                        tracing::error!(error = %e, "Pub/Sub publisher could not be created");
                        return ExitCode::from(EXIT_RUNTIME);
                    }
                }
            }
            CloudProvider::Local => return refuse("local-core has no message bus: set AXIOM_WORKER_OUTBOX=off"),
            CloudProvider::Aws | CloudProvider::Azure => {
                return refuse("the outbox publisher for this cloud is not wired in this build: set AXIOM_WORKER_OUTBOX=off");
            }
        };
        if cfg.profile.is_local()
            && let Err(e) = queue.ensure_queue(&queue_name).await
        {
            tracing::error!(error = %e, "emulator queue could not be ensured");
            return ExitCode::from(EXIT_RUNTIME);
        }
        let relay_pool = match db::lazy_pool(&relay_url, 2, None) {
            Ok(p) => p,
            Err(e) => return refuse(&e),
        };
        let publisher: Arc<dyn EventPublisher> = Arc::new(QueuePublisher { queue, queue_name });
        relay = Some((OutboxRelay::new(relay_pool.clone(), RelayConfig::default()), publisher, relay_pool));
    }

    let stop = shutdown::install(metrics.clone(), Duration::from_secs(rt.drain_secs));

    // Readiness: runtime pool (and relay pool when the relay runs).
    {
        let (m, p, rp) = (metrics.clone(), pool.clone(), relay.as_ref().map(|r| r.2.clone()));
        tokio::spawn(async move {
            loop {
                let mut ok = db::ping(&p, Duration::from_secs(3)).await;
                if let Some(rp) = &rp {
                    ok = ok && db::ping(rp, Duration::from_secs(3)).await;
                }
                m.set_ready(ok);
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });
    }

    let mut tasks = Vec::new();
    if let Some((relay, publisher, _)) = relay {
        let (m, stop) = (metrics.clone(), stop.clone());
        tasks.push(tokio::spawn(async move {
            tracing::info!("outbox relay started");
            loop {
                if *stop.borrow() {
                    break;
                }
                let idle = match relay.run_once(publisher.as_ref()).await {
                    Ok(s) => {
                        m.inc("axiom_outbox_published_total", s.published as u64);
                        m.inc("axiom_outbox_retried_total", s.retried as u64);
                        m.inc("axiom_outbox_dead_lettered_total", s.dead_lettered as u64);
                        s.claimed == 0
                    }
                    Err(e) => {
                        m.inc("axiom_outbox_cycle_errors_total", 1);
                        tracing::warn!(error = %e, "outbox relay cycle failed");
                        true
                    }
                };
                if idle {
                    let mut s = stop.clone();
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                        _ = s.changed() => {}
                    }
                }
            }
            tracing::info!("outbox relay stopped");
        }));
    }
    // One enforcer for automation and the agents executor, hydrated per tenant from the durable
    // agent profiles before each cycle.
    let enforcer = Enforcer::new();
    if automation_on || agents_on {
        let (m, stop) = (metrics.clone(), stop.clone());
        let worker_id = format!("axiom-worker-{}", uuid::Uuid::new_v4().simple());
        let automation = automation_on.then(|| AutomationWorker::new(tdb.clone(), enforcer.clone(), &worker_id));
        let agents = agents_on.then(|| AgentsWorker::execute_only(tdb.clone(), enforcer.clone(), &worker_id));
        let (tdb, enforcer) = (tdb.clone(), enforcer.clone());
        let tenants = tenants.clone();
        tasks.push(tokio::spawn(async move {
            tracing::info!(
                tenants = tenants.len(),
                poll_secs = automation_poll,
                automation = automation.is_some(),
                agents_executor = agents.is_some(),
                "automation / agents executor loop started"
            );
            loop {
                if *stop.borrow() {
                    break;
                }
                for t in &tenants {
                    let tenant = t.as_uuid();
                    if let Err(e) = hydrate_profiles(&tdb, &enforcer, *t).await {
                        m.inc("axiom_worker_profile_hydration_errors_total", 1);
                        tracing::warn!(error = %e, "agent profile hydration failed for a tenant; tenant skipped this cycle");
                        continue;
                    }
                    if let Some(automation) = &automation {
                        let now = Utc::now();
                        let cycle = async {
                            automation.ingest(tenant, now).await?;
                            automation.poll_insights(tenant, now).await?;
                            automation.wake_waiting(tenant).await?;
                            automation.run_until_idle(tenant, 50).await
                        }
                        .await;
                        match cycle {
                            Ok(done) => m.inc("axiom_automation_jobs_processed_total", done.len() as u64),
                            Err(e) => {
                                m.inc("axiom_automation_cycle_errors_total", 1);
                                tracing::warn!(error = %e, "automation cycle failed for a tenant");
                            }
                        }
                    }
                    if let Some(agents) = &agents {
                        match agents.run_until_idle(tenant, 50).await {
                            Ok(done) => {
                                let executed = done.iter().filter(|p| matches!(p, Processed::Executed { .. })).count();
                                let refused = done.iter().filter(|p| matches!(p, Processed::Refused { .. })).count();
                                m.inc("axiom_agents_drafts_executed_total", executed as u64);
                                m.inc("axiom_agents_drafts_refused_total", refused as u64);
                                m.inc("axiom_agents_jobs_processed_total", done.len() as u64);
                            }
                            Err(e) => {
                                m.inc("axiom_agents_cycle_errors_total", 1);
                                tracing::warn!(error = %e, "agents executor cycle failed for a tenant");
                            }
                        }
                    }
                }
                let mut s = stop.clone();
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(automation_poll)) => {}
                    _ = s.changed() => {}
                }
            }
            tracing::info!("automation / agents executor loop stopped");
        }));
    }
    if purge_on {
        let (m, stop, tdb) = (metrics.clone(), stop.clone(), tdb.clone());
        let retain = ChronoDuration::days(retention_days);
        tasks.push(tokio::spawn(async move {
            tracing::info!(tenants = tenants.len(), retention_days, "permit purge scheduled daily at 03:15 UTC");
            let mut first = purge_on_start;
            loop {
                if !first {
                    let wait = (next_purge_at(Utc::now()) - Utc::now()).to_std().unwrap_or(Duration::from_secs(60));
                    let mut s = stop.clone();
                    tokio::select! {
                        _ = tokio::time::sleep(wait) => {}
                        _ = s.changed() => {}
                    }
                }
                first = false;
                if *stop.borrow() {
                    break;
                }
                let report = run_permit_purge(&tdb, &tenants, retain).await;
                let rows: u64 = report.purged.iter().map(|(_, n)| *n).sum();
                m.inc("axiom_permit_purge_runs_total", 1);
                m.inc("axiom_permit_purge_rows_total", rows);
                m.inc("axiom_permit_purge_tenant_failures_total", report.failed.len() as u64);
                for (_, err) in &report.failed {
                    tracing::warn!(error = %err, "permit purge failed for a tenant");
                }
                tracing::info!(tenants = report.purged.len(), failed = report.failed.len(), rows, "permit purge run complete");
            }
        }));
    }

    let admin_listener = match tokio::net::TcpListener::bind(&rt.admin_addr).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!(addr = %rt.admin_addr, error = %e, "cannot bind the admin listener");
            return ExitCode::from(EXIT_RUNTIME);
        }
    };
    tracing::info!(
        profile = %cfg.profile,
        admin = %rt.admin_addr,
        outbox = outbox_on,
        purge = purge_on,
        automation = automation_on,
        agents_executor = agents_on,
        "axiom-worker running"
    );
    let admin_app = admin::router(metrics.clone(), "worker");
    let _ = axum::serve(admin_listener, admin_app).with_graceful_shutdown(shutdown::wait(stop)).await;
    for t in tasks {
        let _ = tokio::time::timeout(Duration::from_secs(30), t).await;
    }
    pool.close().await;
    tracing::info!("axiom-worker stopped");
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn purge_schedule_is_next_0315_utc() {
        let before = DateTime::parse_from_rfc3339("2027-01-05T01:00:00Z").unwrap().with_timezone(&Utc);
        let after = DateTime::parse_from_rfc3339("2027-01-05T03:15:00Z").unwrap().with_timezone(&Utc);
        assert_eq!(next_purge_at(before).to_rfc3339(), "2027-01-05T03:15:00+00:00");
        assert_eq!(next_purge_at(after).to_rfc3339(), "2027-01-06T03:15:00+00:00");
    }

    #[test]
    fn switches() {
        let env = EnvSnapshot::from_pairs([("A", "off"), ("B", "maybe")]);
        assert_eq!(switch(&env, "A"), Ok(false));
        assert!(switch(&env, "B").is_err());
        assert_eq!(switch(&env, "MISSING"), Ok(true));
    }
}
