//! The automation worker: advances runs on the durable job queue.
//!
//! * Every data change is an M5 agent DRAFT proposed for the workflow's executor agent acting for
//!   the owner (narrowed by the workflow ceilings), dry-run by the M5 executor
//!   (`exec::dry_run`), approved by a different MFA-authenticated human through the M5 review
//!   path, and executed by the M5 worker under a single-use permit (`exec::execute`). This worker
//!   has no write path to ontology objects; it only observes the draft's status.
//! * Effects of one advance (steps, drafts, approvals, notifications, outbox events, audit) and
//!   the job completion commit in ONE transaction bound to the agent principal, only while the
//!   worker still holds the job's lease: a crash leaves the lease to expire and another worker
//!   redoes the advance from the last committed state, so nothing is applied twice.
//! * Waiting (approval, timer, concurrency limit, kill switch) re-queues the job without
//!   consuming an attempt; storage errors retry with capped exponential backoff and dead-letter
//!   after `limits.max_attempts` (the run then fails as `dead_lettered`).
//! * Each executed (or failed / cancelled) action step emits `axiom.action_taken/v1`
//!   (`outcomes.action_taken`) through the transactional outbox.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use axiom_agents::policy::AGENT_DRAFT;
use axiom_agents_store_pg::exec::dry_run;
use axiom_agents_store_pg::store::{self as astore, NewDraft, touched_from};
use axiom_audit::{AuditEvent, Decision as AuditDecision, Outcome, append};
use axiom_authorization::Enforcer;
use axiom_automation::definition::{Recipient, StepKind, expr_of};
use axiom_automation::events::{ACTION_TAKEN_EVENT_TYPE, NOTIFICATION_EVENT_TYPE, RUN_FINISHED_EVENT_TYPE, action_taken_key};
use axiom_automation::runtime::{DraftObservation, RunStatus, StepEvent, StepStatus, step_transition};
use axiom_events::{NewEvent, enqueue};
use axiom_outcomes::actions::{ACTION_TAKEN_SCHEMA, ActionSource, ActionStatus, ActionTakenEvent};
use axiom_tenancy::{ActorType, BoundPrincipal, TenantContext, TenantDb, TenantId, TenantTx};
use chrono::{DateTime, Utc};
use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::context::{OwnerState, RunContext};
use crate::queue::{self, FailOutcome, Job};
use crate::runs::{self, RunRow, StepUpdate};
use crate::{StoreError, WORKER_PRINCIPAL, class_str, definitions, kill, triggers};

/// Audit / outbox resource type of a run.
pub const RUN_RESOURCE: &str = "workflow_run";
/// Tenant-wide cap on running runs (all workflows).
pub const TENANT_MAX_ACTIVE_RUNS: i64 = 200;
/// Default wait for an action step's approval + execution (7 days).
pub const DEFAULT_ACTION_TIMEOUT_SECONDS: u64 = 7 * 24 * 3600;
/// Default wait for an approval step (3 days).
pub const DEFAULT_APPROVAL_TIMEOUT_SECONDS: u64 = 3 * 24 * 3600;
/// Most steps one advance processes before yielding.
const MAX_STEPS_PER_ADVANCE: usize = 64;

/// What one `run_once` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Processed {
    Idle,
    /// The run reached a terminal state (or compensating) in this advance.
    Finished {
        run: Uuid,
        status: RunStatus,
    },
    /// The run waits (approval, timer).
    Waiting {
        run: Uuid,
        step: String,
    },
    /// Kill switch engaged: the run did not advance.
    Paused {
        run: Uuid,
    },
    /// Concurrency limit: the run stays pending.
    Throttled {
        run: Uuid,
    },
    Skipped {
        job: Uuid,
    },
    Retrying {
        job: Uuid,
        error: String,
    },
    DeadLettered {
        job: Uuid,
        run: Uuid,
    },
    LeaseLost {
        job: Uuid,
    },
}

#[derive(Clone)]
pub struct AutomationWorker {
    pub tdb: TenantDb,
    pub enforcer: Enforcer,
    pub worker_id: String,
    pub lease: Duration,
    pub retry_base: Duration,
    /// How often a waiting run re-checks its draft / approval (it is also woken explicitly).
    pub poll: Duration,
}

impl std::fmt::Debug for AutomationWorker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AutomationWorker").field("worker_id", &self.worker_id).field("lease", &self.lease).finish()
    }
}

fn tctx(tenant: Uuid, actor: &str, kind: ActorType, corr: &str) -> TenantContext {
    TenantContext::new(TenantId::from_uuid(tenant), actor, kind, corr)
}

enum Step {
    Next(Option<String>),
    Wait(Duration, String),
    Fail(String, String),
}

fn secs(d: chrono::Duration) -> Duration {
    Duration::from_millis(u64::try_from(d.num_milliseconds()).unwrap_or(0))
}

fn chrono_secs(s: u64) -> chrono::Duration {
    chrono::Duration::seconds(i64::try_from(s).unwrap_or(i64::MAX / 1000))
}

/// Resolve an action step's parameters: literals as given, `{"$expr": ...}` evaluated over the
/// gated scope.
pub fn resolve_params(ctx: &RunContext, step: &str, params: &Map<String, Value>, scope: &Value) -> Map<String, Value> {
    params
        .iter()
        .map(|(k, v)| {
            let val = match (expr_of(v), ctx.compiled.params.get(&(step.to_string(), k.clone()))) {
                (Some(_), Some(e)) => e.eval(scope),
                _ => v.clone(),
            };
            (k.clone(), val)
        })
        .collect()
}

/// The initiator of a run: the starting human, or the owner for automatic triggers.
pub fn initiator(ctx: &RunContext, run: &RunRow) -> String {
    if run.started_by.starts_with("trigger:") { ctx.version.owner_id.clone() } else { run.started_by.clone() }
}

/// Insert an outbox row with an explicit id (the M6 envelope requires `event_id` in the payload
/// to equal the outbox row id). Idempotent on the key.
async fn outbox_with_id(
    tx: &mut TenantTx,
    id: Uuid,
    aggregate: Uuid,
    event_type: &str,
    payload: &Value,
    key: &str,
) -> Result<(), StoreError> {
    let corr = tx.context().correlation_id().to_string();
    sqlx::query(
        "INSERT INTO axiom.outbox_events (id, aggregate_type, aggregate_id, event_type, payload, idempotency_key, correlation_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (tenant_id, idempotency_key) DO NOTHING",
    )
    .bind(id)
    .bind(RUN_RESOURCE)
    .bind(aggregate)
    .bind(event_type)
    .bind(payload)
    .bind(key)
    .bind(corr)
    .execute(tx.conn())
    .await?;
    Ok(())
}

/// Emit `axiom.action_taken/v1` for one action step (idempotent per run + step).
#[allow(clippy::too_many_arguments)]
pub async fn emit_action_taken(
    tx: &mut TenantTx,
    ctx: &RunContext,
    run: &RunRow,
    step: &str,
    action_type: &str,
    status: ActionStatus,
    targets: Vec<Uuid>,
    markings: BTreeSet<String>,
    approval_ref: Option<String>,
    now: DateTime<Utc>,
) -> Result<(), StoreError> {
    let key = action_taken_key(run.id, step);
    let ev = ActionTakenEvent {
        schema: ACTION_TAKEN_SCHEMA.into(),
        event_id: Uuid::now_v7(),
        idempotency_key: key.clone(),
        action_type: action_type.into(),
        source: ActionSource::Automation,
        executed_by: format!("workflow:{}@{}", ctx.version.workflow_id, ctx.version.version),
        status,
        occurred_at: now,
        outcome: None,
        recommendation_id: None,
        insight_id: run.trigger_ref.get("insight_id").and_then(Value::as_str).map(str::to_string),
        targets: targets.into_iter().take(64).collect(),
        evidence: vec![],
        markings,
        approval_ref,
    };
    if let Err(is) = ev.validate(now) {
        return Err(StoreError::Invalid(format!("action_taken event invalid: {is:?}")));
    }
    outbox_with_id(tx, ev.event_id, run.id, ACTION_TAKEN_EVENT_TYPE, &serde_json::to_value(&ev)?, &key).await
}

impl AutomationWorker {
    pub fn new(tdb: TenantDb, enforcer: Enforcer, worker_id: &str) -> Self {
        Self {
            tdb,
            enforcer,
            worker_id: worker_id.to_string(),
            lease: Duration::from_secs(60),
            retry_base: Duration::from_secs(2),
            poll: Duration::from_secs(15),
        }
    }

    pub async fn svc_tx(&self, tenant: Uuid, corr: &str) -> Result<TenantTx, StoreError> {
        Ok(self
            .tdb
            .begin_as(
                &tctx(tenant, WORKER_PRINCIPAL, ActorType::Service, corr),
                &BoundPrincipal::new(WORKER_PRINCIPAL, ActorType::Service, false),
            )
            .await?)
    }

    async fn agent_tx(&self, tenant: Uuid, agent_id: &str, corr: &str) -> Result<TenantTx, StoreError> {
        Ok(self
            .tdb
            .begin_as(&tctx(tenant, agent_id, ActorType::Agent, corr), &BoundPrincipal::new(agent_id, ActorType::Agent, false))
            .await?)
    }

    /// One trigger-ingestion pass for a tenant (business events, outbox events, schedules).
    /// Insight polling is separate ([`Self::poll_insights`]) because it computes analyses.
    pub async fn ingest(&self, tenant: Uuid, now: DateTime<Utc>) -> Result<triggers::Ingested, StoreError> {
        let mut tx = self.svc_tx(tenant, "automation-ingest").await?;
        let mut total = triggers::ingest_business_events(&mut tx, &self.enforcer, now).await?;
        let o = triggers::ingest_outbox(&mut tx, &self.enforcer, now).await?;
        let s = triggers::tick_schedules(&mut tx, &self.enforcer, now).await?;
        tx.commit().await?;
        for x in [o, s] {
            total.read += x.read;
            total.created.extend(x.created);
            total.duplicates += x.duplicates;
            total.suppressed += x.suppressed;
        }
        Ok(total)
    }

    pub async fn poll_insights(&self, tenant: Uuid, now: DateTime<Utc>) -> Result<triggers::Ingested, StoreError> {
        let mut tx = self.svc_tx(tenant, "automation-insights").await?;
        let r = triggers::poll_insights(&mut tx, &self.enforcer, now).await?;
        tx.commit().await?;
        Ok(r)
    }

    /// Wake every waiting run of the tenant (after an approval decision elsewhere).
    pub async fn wake_waiting(&self, tenant: Uuid) -> Result<u64, StoreError> {
        let mut tx = self.svc_tx(tenant, "automation-wake").await?;
        let n = sqlx::query(
            "UPDATE axiom.automation_jobs j SET status = 'queued', available_at = clock_timestamp(), finished_at = NULL
             FROM axiom.automation_runs r WHERE r.tenant_id = j.tenant_id AND r.id = j.ref_id AND j.status = 'queued'
               AND r.status IN ('pending', 'running', 'waiting_for_approval')",
        )
        .execute(tx.conn())
        .await?
        .rows_affected();
        tx.commit().await?;
        Ok(n)
    }

    /// Claim and process at most one due job of `tenant`.
    pub async fn run_once(&self, tenant: Uuid) -> Result<Processed, StoreError> {
        let mut tx = self.svc_tx(tenant, "automation-claim").await?;
        for run in queue::reap(&mut tx).await? {
            dead_letter_run(&mut tx, run).await?;
        }
        let job = queue::claim(&mut tx, &self.worker_id, self.lease).await?;
        tx.commit().await?;
        let Some(job) = job else { return Ok(Processed::Idle) };
        match self.advance(tenant, &job).await {
            Ok(p) => Ok(p),
            Err(e) => {
                let msg = e.to_string();
                tracing::warn!(job = %job.id, error = %msg, "automation job failed");
                let mut tx = self.svc_tx(tenant, "automation-fail").await?;
                let o = queue::fail(&mut tx, job.id, &self.worker_id, &msg, self.retry_base).await?;
                if o == FailOutcome::DeadLettered {
                    dead_letter_run(&mut tx, job.ref_id).await?;
                }
                tx.commit().await?;
                Ok(match o {
                    FailOutcome::Retrying => Processed::Retrying { job: job.id, error: msg },
                    FailOutcome::DeadLettered => Processed::DeadLettered { job: job.id, run: job.ref_id },
                    FailOutcome::LeaseLost => Processed::LeaseLost { job: job.id },
                })
            }
        }
    }

    /// Process jobs until none is due (or `max` were processed).
    pub async fn run_until_idle(&self, tenant: Uuid, max: usize) -> Result<Vec<Processed>, StoreError> {
        let mut out = vec![];
        for _ in 0..max {
            let p = self.run_once(tenant).await?;
            if p == Processed::Idle {
                break;
            }
            out.push(p);
        }
        Ok(out)
    }

    async fn finish_job(&self, tx: TenantTx, job: &Job, wait: Option<Duration>, p: Processed) -> Result<Processed, StoreError> {
        let mut tx = tx;
        let ok = match wait {
            Some(d) => queue::defer(&mut tx, job.id, &self.worker_id, d).await?,
            None => queue::complete(&mut tx, job.id, &self.worker_id).await?,
        };
        if !ok {
            tx.rollback().await?;
            return Ok(Processed::LeaseLost { job: job.id });
        }
        tx.commit().await?;
        Ok(p)
    }

    async fn advance(&self, tenant: Uuid, job: &Job) -> Result<Processed, StoreError> {
        let corr = format!("automation-run-{}", job.ref_id.simple());
        let now = Utc::now();
        let mut tx = self.svc_tx(tenant, &corr).await?;
        let Some(run) = runs::get(&mut tx, job.ref_id, false).await? else {
            return self.finish_job(tx, job, None, Processed::Skipped { job: job.id }).await;
        };
        if run.status.is_terminal() || run.status == RunStatus::Compensating {
            return self.finish_job(tx, job, None, Processed::Skipped { job: job.id }).await;
        }
        let version = definitions::get(&mut tx, &run.workflow_id, run.version).await?.ok_or(StoreError::NotFound)?;
        let ctx = match RunContext::load(&mut tx, version).await {
            Ok(c) => c,
            Err(StoreError::Database(m)) => return Err(StoreError::Database(m)),
            Err(e) => {
                runs::set_status(&mut tx, run.id, RunStatus::Failed, None, Some("invalid_definition"), Some(&e.to_string())).await?;
                audit_run(&mut tx, run.id, "fail", Outcome::Failure, "automation:invalid_definition").await?;
                return self.finish_job(tx, job, None, Processed::Finished { run: run.id, status: RunStatus::Failed }).await;
            }
        };
        // The run timeout is checked BEFORE any pause (F2): a run paused by its kill switch or a
        // stale owner still ends at run_timeout_seconds instead of re-polling forever.
        let limits = ctx.compiled.def.limits;
        if now > run.created_at + chrono_secs(limits.run_timeout_seconds) {
            let st = fail_status(&mut tx, run.id).await?;
            runs::close_run_approvals(&mut tx, run.id, "expired").await?;
            runs::set_status(&mut tx, run.id, st, None, Some("run_timeout"), Some("the run exceeded run_timeout_seconds")).await?;
            audit_run(&mut tx, run.id, "fail", Outcome::Failure, "automation:run_timeout").await?;
            finished_event(&mut tx, &ctx, run.id, st).await?;
            return self.finish_job(tx, job, None, Processed::Finished { run: run.id, status: st }).await;
        }
        // A disabled or offboarded owner ends the run: it FAILS (compensating when an action
        // already executed) and never resumes.
        let owner = ctx.owner_state(&mut tx, now).await?;
        if owner == OwnerState::Disabled {
            let st = fail_status(&mut tx, run.id).await?;
            runs::close_run_approvals(&mut tx, run.id, "cancelled").await?;
            runs::set_status(&mut tx, run.id, st, None, Some("owner_disabled"), Some("the workflow owner is disabled or offboarded"))
                .await?;
            audit_run(&mut tx, run.id, "fail", Outcome::Failure, "automation:owner_disabled").await?;
            finished_event(&mut tx, &ctx, run.id, st).await?;
            return self.finish_job(tx, job, None, Processed::Finished { run: run.id, status: st }).await;
        }
        if kill::engaged(&mut tx, &run.workflow_id).await? {
            let wait = self.poll.max(Duration::from_secs(1));
            return self.finish_job(tx, job, Some(wait), Processed::Paused { run: run.id }).await;
        }
        // Owner freshness before every advance: a stale or revoked owner attestation pauses the
        // run (visible as `outcome = paused:<reason>`) until the owner re-attests.
        if owner != OwnerState::Fresh {
            runs::set_paused(&mut tx, run.id, Some(owner.reason())).await?;
            audit_run(&mut tx, run.id, "pause", Outcome::Denied, &format!("automation:{}", owner.reason())).await?;
            let wait = self.poll.max(Duration::from_secs(1));
            return self.finish_job(tx, job, Some(wait), Processed::Paused { run: run.id }).await;
        }
        runs::set_paused(&mut tx, run.id, None).await?;
        tx.commit().await?;

        let agent_id = ctx.agent.def.agent_id.clone();
        let mut tx = self.agent_tx(tenant, &agent_id, &corr).await?;
        let Some(mut run) = runs::get(&mut tx, job.ref_id, true).await? else {
            return self.finish_job(tx, job, None, Processed::Skipped { job: job.id }).await;
        };
        if run.status.is_terminal() || run.status == RunStatus::Compensating {
            return self.finish_job(tx, job, None, Processed::Skipped { job: job.id }).await;
        }
        let mut first_advance = false;
        if run.status == RunStatus::Pending {
            // Admission (per-workflow concurrency and the tenant cap) is count-then-act: serialise
            // it per tenant with a transaction-scoped advisory lock. F4: the lock is held only by
            // the admission itself, which commits on its own (pending -> running) before any step
            // runs, so the tenant's first advances are not serialised behind each other's steps.
            runs::admission_lock(&mut tx, "admit").await?;
            let active = runs::active_count(&mut tx, &run.workflow_id).await?;
            let tenant_active: i64 =
                sqlx::query_scalar("SELECT count(*) FROM axiom.automation_runs WHERE status IN ('running', 'waiting_for_approval')")
                    .fetch_one(tx.conn())
                    .await?;
            if active >= i64::from(limits.max_concurrent_runs) || tenant_active >= TENANT_MAX_ACTIVE_RUNS {
                let wait = self.poll.max(Duration::from_millis(50));
                return self.finish_job(tx, job, Some(wait), Processed::Throttled { run: run.id }).await;
            }
            let first = ctx.compiled.def.steps.first().map(|s| s.name.clone());
            runs::set_status(&mut tx, run.id, RunStatus::Running, first.as_deref(), None, None).await?;
            tx.commit().await?;
            tx = self.agent_tx(tenant, &agent_id, &corr).await?;
            let Some(r) = runs::get(&mut tx, job.ref_id, true).await? else {
                return self.finish_job(tx, job, None, Processed::Skipped { job: job.id }).await;
            };
            if r.status != RunStatus::Running {
                return self.finish_job(tx, job, None, Processed::Skipped { job: job.id }).await;
            }
            run = r;
            first_advance = true;
        }
        let policy = self.enforcer.policy_for(tenant);
        let sec = ctx.security(tenant, policy.clone(), now)?;
        let Some(mut scope) = triggers::scope_of(&mut tx, &ctx, &sec, &run.trigger_kind, &run.trigger_ref).await? else {
            // Re-checked on every advance: an object that became hidden (or was retired) stops
            // the run; the failure names no object data.
            let st = self.fail_run(&mut tx, &ctx, &run, "trigger", "the trigger is no longer visible to the workflow's principal").await?;
            return self.finish_job(tx, job, None, Processed::Finished { run: run.id, status: st }).await;
        };
        // Manual starts: the condition is evaluated here, never in the start request.
        if first_advance
            && run.condition_deferred
            && let Some(c) = &ctx.compiled.condition
            && !c.holds(&scope)
        {
            runs::set_status(&mut tx, run.id, RunStatus::Cancelled, None, Some("condition_false"), None).await?;
            audit_run(&mut tx, run.id, "condition_false", Outcome::Success, "automation:condition_false").await?;
            finished_event(&mut tx, &ctx, run.id, RunStatus::Cancelled).await?;
            return self.finish_job(tx, job, None, Processed::Finished { run: run.id, status: RunStatus::Cancelled }).await;
        }
        for _ in 0..MAX_STEPS_PER_ADVANCE {
            // The kill switch is re-checked before EVERY step, inside this transaction.
            if kill::engaged(&mut tx, &run.workflow_id).await? {
                let wait = self.poll.max(Duration::from_secs(1));
                return self.finish_job(tx, job, Some(wait), Processed::Paused { run: run.id }).await;
            }
            let Some(name) = run.current_step.clone() else {
                runs::set_status(&mut tx, run.id, RunStatus::Succeeded, None, Some("completed"), None).await?;
                audit_run(&mut tx, run.id, "complete", Outcome::Success, "automation:completed").await?;
                finished_event(&mut tx, &ctx, run.id, RunStatus::Succeeded).await?;
                return self.finish_job(tx, job, None, Processed::Finished { run: run.id, status: RunStatus::Succeeded }).await;
            };
            let done: BTreeMap<String, Value> = runs::steps(&mut tx, run.id)
                .await?
                .into_iter()
                .map(|s| (s.name.clone(), json!({"status": s.status.as_str(), "detail": s.detail})))
                .collect();
            scope["steps"] = json!(done);
            match self.step(&mut tx, &ctx, &run, &name, &scope, tenant, now).await? {
                Step::Next(next) => {
                    match &next {
                        Some(n) => runs::set_status(&mut tx, run.id, RunStatus::Running, Some(n), None, None).await?,
                        None => {
                            sqlx::query("UPDATE axiom.automation_runs SET current_step = NULL WHERE id = $1")
                                .bind(run.id)
                                .execute(tx.conn())
                                .await?;
                            runs::set_status(&mut tx, run.id, RunStatus::Running, None, None, None).await?;
                        }
                    }
                    run.current_step = next;
                }
                Step::Wait(d, step) => {
                    return self.finish_job(tx, job, Some(d), Processed::Waiting { run: run.id, step }).await;
                }
                Step::Fail(step, reason) => {
                    let st = self.fail_run(&mut tx, &ctx, &run, &step, &reason).await?;
                    return self.finish_job(tx, job, None, Processed::Finished { run: run.id, status: st }).await;
                }
            }
        }
        // Bounded work per advance (cannot happen with <= 50 acyclic steps): continue next time.
        self.finish_job(tx, job, Some(Duration::ZERO), Processed::Waiting { run: run.id, step: "yield".into() }).await
    }

    async fn fail_run(&self, tx: &mut TenantTx, ctx: &RunContext, run: &RunRow, step: &str, reason: &str) -> Result<RunStatus, StoreError> {
        let st = fail_status(tx, run.id).await?;
        runs::close_run_approvals(tx, run.id, "cancelled").await?;
        runs::set_status(tx, run.id, st, None, Some(&format!("step_failed:{step}")), Some(reason)).await?;
        audit_run(tx, run.id, "fail", Outcome::Failure, &format!("automation:step_failed:{step}")).await?;
        finished_event(tx, ctx, run.id, st).await?;
        Ok(st)
    }

    #[allow(clippy::too_many_arguments)]
    async fn step(
        &self,
        tx: &mut TenantTx,
        ctx: &RunContext,
        run: &RunRow,
        name: &str,
        scope: &Value,
        tenant: Uuid,
        now: DateTime<Utc>,
    ) -> Result<Step, StoreError> {
        let def = &ctx.compiled.def;
        let idx = *ctx.compiled.index.get(name).ok_or_else(|| StoreError::Corrupt(format!("unknown step {name}")))?;
        let spec = &def.steps[idx];
        let kind = spec.kind.kind();
        let row = runs::start_step(tx, run.id, name, kind).await?;
        let successor = || def.successor(idx);
        let go = |t: &str| if t == "end" { None } else { Some(t.to_string()) };
        let poll = self.poll;
        let set = |s: StepStatus| StepUpdate { status: Some(s), ..StepUpdate::default() };
        match row.status {
            StepStatus::Succeeded => {
                return Ok(Step::Next(match &spec.kind {
                    StepKind::Branch { .. } => row.detail.get("next").and_then(Value::as_str).and_then(go),
                    _ => successor(),
                }));
            }
            StepStatus::Failed | StepStatus::Cancelled | StepStatus::Skipped | StepStatus::Compensated => {
                return Ok(Step::Fail(name.into(), row.error.clone().unwrap_or_else(|| "step failed".into())));
            }
            _ => {}
        }
        let transition = |from: StepStatus, ev: StepEvent| step_transition(kind, from, ev).map_err(StoreError::Corrupt);
        match &spec.kind {
            StepKind::Branch { then, otherwise, .. } => {
                let holds = ctx.compiled.branches.get(name).is_some_and(|e| e.holds(scope));
                let target = if holds { then } else { otherwise };
                let detail = json!({"condition": holds, "next": target});
                let to = transition(row.status, StepEvent::Done)?;
                runs::update_step(tx, run.id, name, &StepUpdate { status: Some(to), detail: Some(&detail), ..StepUpdate::default() })
                    .await?;
                Ok(Step::Next(go(target)))
            }
            StepKind::Notify { recipients, message } => {
                let mut to: BTreeSet<String> = BTreeSet::new();
                for r in recipients {
                    match r {
                        Recipient::Owner => {
                            to.insert(ctx.version.owner_id.clone());
                        }
                        // A starter whose view did not cover the principal's is not told how the
                        // run progresses (that would reveal the condition over hidden data).
                        Recipient::Initiator if run.starter_view_covers || initiator(ctx, run) == ctx.version.owner_id => {
                            to.insert(initiator(ctx, run));
                        }
                        Recipient::Initiator => {}
                    }
                }
                for p in &to {
                    runs::notify(tx, run.id, name, &def.id, p, message, &ctx.version.classification, &ctx.version.markings).await?;
                }
                enqueue(
                    tx,
                    &NewEvent {
                        aggregate_type: RUN_RESOURCE.into(),
                        aggregate_id: run.id,
                        event_type: NOTIFICATION_EVENT_TYPE.into(),
                        payload: json!({"run_id": run.id, "workflow_id": def.id, "step": name, "recipients": to, "channel": "in_app",
                            "classification": ctx.version.classification, "markings": ctx.version.markings}),
                        idempotency_key: format!("automation-notify-{}-{name}", run.id),
                    },
                )
                .await?;
                let st = transition(row.status, StepEvent::Done)?;
                runs::update_step(tx, run.id, name, &set(st)).await?;
                Ok(Step::Next(successor()))
            }
            StepKind::Wait { seconds } => match row.wake_at {
                None => {
                    let wake = now + chrono_secs(*seconds);
                    let st = transition(row.status, StepEvent::Armed)?;
                    runs::update_step(tx, run.id, name, &StepUpdate { status: Some(st), wake_at: Some(wake), ..StepUpdate::default() })
                        .await?;
                    if *seconds == 0 {
                        let st2 = transition(st, StepEvent::Fired)?;
                        runs::update_step(tx, run.id, name, &set(st2)).await?;
                        return Ok(Step::Next(successor()));
                    }
                    Ok(Step::Wait(Duration::from_secs(*seconds), name.into()))
                }
                Some(w) if now >= w => {
                    let st = transition(row.status, StepEvent::Fired)?;
                    runs::update_step(tx, run.id, name, &set(st)).await?;
                    Ok(Step::Next(successor()))
                }
                Some(w) => Ok(Step::Wait(secs(w - now), name.into())),
            },
            StepKind::Approval { summary, timeout_seconds } => {
                let Some(aid) = row.approval_id else {
                    let mut excluded: Vec<String> = vec![ctx.version.owner_id.clone()];
                    let ini = initiator(ctx, run);
                    if !excluded.contains(&ini) {
                        excluded.push(ini);
                    }
                    let expires = now + chrono_secs(timeout_seconds.unwrap_or(DEFAULT_APPROVAL_TIMEOUT_SECONDS));
                    let id = runs::create_approval(
                        tx,
                        run.id,
                        name,
                        &def.id,
                        &excluded,
                        &ctx.version.classification,
                        &ctx.version.markings,
                        summary,
                        expires,
                    )
                    .await?;
                    let st = transition(row.status, StepEvent::ApprovalRequested)?;
                    runs::update_step(
                        tx,
                        run.id,
                        name,
                        &StepUpdate { status: Some(st), approval_id: Some(id), deadline_at: Some(expires), ..StepUpdate::default() },
                    )
                    .await?;
                    runs::set_status(tx, run.id, RunStatus::WaitingForApproval, None, None, None).await?;
                    return Ok(Step::Wait(poll, name.into()));
                };
                let a = runs::approval(tx, aid, false).await?.ok_or(StoreError::NotFound)?;
                match a.status.as_str() {
                    "approved" => {
                        let st = transition(row.status, StepEvent::Decided(true))?;
                        let detail = json!({"decided_by": a.decided_by, "decided_at": a.decided_at});
                        runs::update_step(
                            tx,
                            run.id,
                            name,
                            &StepUpdate { status: Some(st), detail: Some(&detail), ..StepUpdate::default() },
                        )
                        .await?;
                        runs::set_status(tx, run.id, RunStatus::Running, None, None, None).await?;
                        Ok(Step::Next(successor()))
                    }
                    "pending" if now < a.expires_at => Ok(Step::Wait(poll.min(secs(a.expires_at - now)), name.into())),
                    "pending" => {
                        runs::close_approval(tx, aid, "expired").await?;
                        let st = transition(row.status, StepEvent::TimedOut)?;
                        runs::update_step(
                            tx,
                            run.id,
                            name,
                            &StepUpdate { status: Some(st), error: Some("approval expired"), ..StepUpdate::default() },
                        )
                        .await?;
                        Ok(Step::Fail(name.into(), "approval expired".into()))
                    }
                    other => {
                        let st = transition(row.status, StepEvent::Decided(false))?;
                        let msg = format!("approval {other}");
                        runs::update_step(tx, run.id, name, &StepUpdate { status: Some(st), error: Some(&msg), ..StepUpdate::default() })
                            .await?;
                        Ok(Step::Fail(name.into(), msg))
                    }
                }
            }
            StepKind::Action { action_type, parameters, rationale, timeout_seconds } => {
                let Some(draft_id) = row.draft_id else {
                    return self
                        .propose(tx, ctx, run, name, action_type, parameters, rationale.as_deref(), *timeout_seconds, scope, tenant, now)
                        .await;
                };
                let d = astore::draft(tx, draft_id, false).await?.ok_or(StoreError::NotFound)?;
                if d.version != 1 {
                    // Not the certified action any more (also refused by the database guard).
                    let msg = "the draft was edited after the workflow proposed it";
                    let up = StepUpdate { status: Some(StepStatus::Failed), error: Some(msg), ..StepUpdate::default() };
                    runs::update_step(tx, run.id, name, &up).await?;
                    return Ok(Step::Fail(name.into(), msg.into()));
                }
                let obs = DraftObservation::parse(d.status.as_str()).ok_or_else(|| StoreError::Corrupt("draft status".into()))?;
                let to = transition(row.status, StepEvent::Draft(obs))?;
                let markings: BTreeSet<String> = d.markings.iter().cloned().collect();
                match obs {
                    DraftObservation::Executed => {
                        let mut targets: Vec<Uuid> = touched_from(&d.touched).keys().copied().collect();
                        if let Some(c) = d.execution.as_ref().and_then(|e| e.get("created")).and_then(Value::as_object) {
                            targets.extend(c.values().filter_map(|v| v.as_str().and_then(|s| Uuid::parse_str(s).ok())));
                        }
                        let detail = json!({"draft_status": "executed", "approved_by": d.decided_by, "created": d.execution.as_ref().and_then(|e| e.get("created"))});
                        runs::update_step(
                            tx,
                            run.id,
                            name,
                            &StepUpdate { status: Some(to), detail: Some(&detail), ..StepUpdate::default() },
                        )
                        .await?;
                        emit_action_taken(
                            tx,
                            ctx,
                            run,
                            name,
                            action_type,
                            ActionStatus::Completed,
                            targets,
                            markings,
                            d.approval_ref.clone(),
                            now,
                        )
                        .await?;
                        runs::set_status(tx, run.id, RunStatus::Running, None, None, None).await?;
                        Ok(Step::Next(successor()))
                    }
                    DraftObservation::Failed | DraftObservation::Rejected | DraftObservation::Cancelled | DraftObservation::Compensated => {
                        let status = if obs == DraftObservation::Failed { ActionStatus::Failed } else { ActionStatus::Cancelled };
                        let msg = format!("draft {}", d.status.as_str());
                        runs::update_step(tx, run.id, name, &StepUpdate { status: Some(to), error: Some(&msg), ..StepUpdate::default() })
                            .await?;
                        let targets: Vec<Uuid> = touched_from(&d.touched).keys().copied().collect();
                        emit_action_taken(tx, ctx, run, name, action_type, status, targets, markings, None, now).await?;
                        Ok(Step::Fail(name.into(), msg))
                    }
                    _ => match row.deadline_at {
                        Some(dl) if now >= dl => {
                            let st = transition(row.status, StepEvent::TimedOut)?;
                            runs::update_step(
                                tx,
                                run.id,
                                name,
                                &StepUpdate { status: Some(st), error: Some("approval / execution timed out"), ..StepUpdate::default() },
                            )
                            .await?;
                            Ok(Step::Fail(name.into(), "approval / execution timed out".into()))
                        }
                        Some(dl) => Ok(Step::Wait(poll.min(secs(dl - now)), name.into())),
                        None => Ok(Step::Wait(poll, name.into())),
                    },
                }
            }
        }
    }

    /// Propose an action step as an M5 draft (dry run by the M5 executor). Nothing is written to
    /// ontology objects here.
    #[allow(clippy::too_many_arguments)]
    async fn propose(
        &self,
        tx: &mut TenantTx,
        ctx: &RunContext,
        run: &RunRow,
        name: &str,
        action_type: &str,
        parameters: &Map<String, Value>,
        rationale: Option<&str>,
        timeout: Option<u64>,
        scope: &Value,
        tenant: Uuid,
        now: DateTime<Utc>,
    ) -> Result<Step, StoreError> {
        let params = resolve_params(ctx, name, parameters, scope);
        let agent = &ctx.agent;
        let task = format!("workflow {}@{} run {} step {name}", ctx.version.workflow_id, ctx.version.version, run.id);
        let agent_run = astore::create_run(tx, &agent.def.agent_id, agent.version, &ctx.human, &task).await?;
        let created_at: DateTime<Utc> =
            sqlx::query_scalar("SELECT created_at FROM axiom.agent_runs WHERE id = $1").bind(agent_run).fetch_one(tx.conn()).await?;
        let subject = ctx.subject(tenant, agent_run, created_at, now)?;
        let policy = self.enforcer.policy_for(tenant);
        let dr = match dry_run(tx, &policy, &subject, &ctx.human, action_type, &params, now).await {
            Ok(dr) => dr,
            Err(StoreError::Database(m)) => return Err(StoreError::Database(m)),
            Err(e) => {
                let msg = format!("refused by the governed executor: {e}");
                astore::set_run_status(
                    tx,
                    agent_run,
                    "failed",
                    Some("automation_step_refused"),
                    Some(&msg.chars().take(400).collect::<String>()),
                    0,
                )
                .await?;
                let st = step_transition("action", StepStatus::Running, StepEvent::Refused).map_err(StoreError::Corrupt)?;
                runs::update_step(
                    tx,
                    run.id,
                    name,
                    &StepUpdate { status: Some(st), agent_run_id: Some(agent_run), error: Some(&msg), ..StepUpdate::default() },
                )
                .await?;
                return Ok(Step::Fail(name.into(), msg));
            }
        };
        let rationale =
            rationale.map(str::to_string).unwrap_or_else(|| format!("Step '{name}' of workflow '{}' (automation).", ctx.compiled.def.name));
        let nd = NewDraft {
            run_id: agent_run,
            agent_id: agent.def.agent_id.clone(),
            requested_by: ctx.version.owner_id.clone(),
            proposal_index: 0,
            action_type: action_type.to_string(),
            parameters: Value::Object(params),
            rationale,
            diff: dr.plan.diff(),
            touched: dr.touched.clone(),
            classification: class_str(dr.classification),
            markings: dr.markings.clone(),
            risk_class: dr.risk_class.to_string(),
        };
        let draft = astore::insert_draft(tx, &nd).await?;
        astore::set_run_status(tx, agent_run, "completed", Some("automation_step"), Some(&task), 0).await?;
        enqueue(
            tx,
            &NewEvent {
                aggregate_type: AGENT_DRAFT.into(),
                aggregate_id: draft,
                event_type: "agent.draft.proposed".into(),
                payload: json!({"draft_id": draft, "run_id": agent_run, "agent_id": agent.def.agent_id, "action_type": action_type,
                    "risk_class": dr.risk_class, "workflow_run_id": run.id, "workflow_id": ctx.version.workflow_id}),
                idempotency_key: format!("agent-draft-{draft}"),
            },
        )
        .await?;
        let ev = AuditEvent::new(AGENT_DRAFT, Some(draft.to_string()), "propose", AuditDecision::Allow, Outcome::Success)
            .policy(format!("workflow:{}@{}", ctx.version.workflow_id, ctx.version.version))
            .result_state(nd.diff.to_string().as_bytes());
        append(tx, &ev).await?;
        let deadline = now + chrono_secs(timeout.unwrap_or(DEFAULT_ACTION_TIMEOUT_SECONDS));
        let st = step_transition("action", StepStatus::Running, StepEvent::Proposed).map_err(StoreError::Corrupt)?;
        runs::update_step(
            tx,
            run.id,
            name,
            &StepUpdate {
                status: Some(st),
                agent_run_id: Some(agent_run),
                draft_id: Some(draft),
                deadline_at: Some(deadline),
                ..StepUpdate::default()
            },
        )
        .await?;
        runs::set_status(tx, run.id, RunStatus::WaitingForApproval, None, None, None).await?;
        Ok(Step::Wait(self.poll, name.into()))
    }
}

/// `compensating` when an action step already executed (its effects need a human-applied
/// compensation), otherwise `failed`.
async fn fail_status(tx: &mut TenantTx, run: Uuid) -> Result<RunStatus, StoreError> {
    let executed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM axiom.automation_run_steps WHERE run_id = $1 AND kind = 'action' AND status = 'succeeded'",
    )
    .bind(run)
    .fetch_one(tx.conn())
    .await?;
    Ok(if executed > 0 { RunStatus::Compensating } else { RunStatus::Failed })
}

async fn dead_letter_run(tx: &mut TenantTx, run: Uuid) -> Result<(), StoreError> {
    let Some(r) = runs::get(tx, run, true).await? else { return Ok(()) };
    if r.status.is_terminal() || r.status == RunStatus::Compensating {
        return Ok(());
    }
    let st = fail_status(tx, run).await?;
    runs::close_run_approvals(tx, run, "cancelled").await?;
    runs::set_status(tx, run, st, None, Some("dead_lettered"), Some("the run's job exhausted its attempts")).await?;
    audit_run(tx, run, "fail", Outcome::Error, "automation:dead_lettered").await?;
    Ok(())
}

async fn audit_run(tx: &mut TenantTx, run: Uuid, action: &str, outcome: Outcome, policy: &str) -> Result<(), StoreError> {
    let decision = if outcome == Outcome::Success { AuditDecision::Allow } else { AuditDecision::NotApplicable };
    let ev = AuditEvent::new(RUN_RESOURCE, Some(run.to_string()), action, decision, outcome).policy(policy.to_string());
    append(tx, &ev).await?;
    Ok(())
}

async fn finished_event(tx: &mut TenantTx, ctx: &RunContext, run: Uuid, status: RunStatus) -> Result<(), StoreError> {
    enqueue(
        tx,
        &NewEvent {
            aggregate_type: RUN_RESOURCE.into(),
            aggregate_id: run,
            event_type: RUN_FINISHED_EVENT_TYPE.into(),
            payload: json!({"run_id": run, "workflow_id": ctx.version.workflow_id, "version": ctx.version.version, "status": status.as_str(),
                "classification": ctx.version.classification, "markings": ctx.version.markings}),
            idempotency_key: format!("automation-run-finished-{run}-{}", status.as_str()),
        },
    )
    .await?;
    Ok(())
}
