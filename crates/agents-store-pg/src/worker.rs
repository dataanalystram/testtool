//! The agent job worker. Durable execution on the PostgreSQL queue:
//!
//! * `plan` jobs run the planning loop (model calls happen OUTSIDE any database transaction;
//!   each read tool uses its own short transaction), then write steps, model-call audit,
//!   drafts (with dry-run diffs), outbox events, audit events, the run status and the job
//!   completion in ONE transaction - committed only while the worker still holds the lease.
//! * `execute` jobs run [`crate::exec::execute`] for an approved draft, bound to the agent
//!   principal; effects and job completion commit together. A refusal is final (draft
//!   `failed`, audited as a denial); a storage error is retried with backoff and dead-lettered
//!   after `max_attempts`.
//! * **Execute-only mode** ([`Worker::execute_only`], M0.5): the worker claims ONLY `execute`
//!   jobs, so approved drafts (agent runs and M7 automation drafts alike) execute in a deployment
//!   with no model provider. `plan` jobs stay queued for a planning worker; the model client is
//!   [`NoModelProvider`], which refuses every call. Execution itself needs no model: it re-checks
//!   the kill switch, the session, the single-use approval permit and the reviewed diff.
//! * A worker that crashes leaves its lease to expire; any worker then reclaims the job, and
//!   because effects and completion are one transaction, nothing is applied twice.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use axiom_agents::definition::session;
use axiom_agents::drafts::DraftStatus;
use axiom_agents::planner::{ModelClient, PlanInput, RunStatus, StepKind, StepRecord, plan};
use axiom_agents::policy::{AGENT_DRAFT, AGENT_RUN, ONTOLOGY_ACTION};
use axiom_agents::tools::ToolRegistry;
use axiom_audit::{AuditEvent, Decision as AuditDecision, Outcome, append};
use axiom_authorization::Enforcer;
use axiom_events::{NewEvent, enqueue};
use axiom_tenancy::{ActorType, BoundPrincipal, TenantContext, TenantDb, TenantId, TenantTx};
use chrono::Utc;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::exec::{ExecError, dry_run, execute};
use crate::kill::PgKillSwitch;
use crate::queue::{self, FailOutcome, Job, JobKind};
use crate::store::{self, NewDraft};
use crate::tools::PgToolHost;
use crate::{StoreError, WORKER_PRINCIPAL, registry};

/// What one `run_once` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Processed {
    Idle,
    Planned { run: Uuid, drafts: Vec<Uuid>, status: String },
    Executed { draft: Uuid },
    Refused { draft: Uuid, reason: String },
    Skipped { job: Uuid },
    Retrying { job: Uuid, error: String },
    DeadLettered { job: Uuid },
    LeaseLost { job: Uuid },
}

#[derive(Clone)]
pub struct Worker {
    pub tdb: TenantDb,
    pub enforcer: Enforcer,
    pub model: Arc<dyn ModelClient>,
    pub registry: ToolRegistry,
    pub worker_id: String,
    pub lease: Duration,
    pub retry_base: Duration,
    /// Job kinds this worker claims (`plan` + `execute` by default; `execute` only in
    /// execute-only mode).
    pub claim_kinds: Vec<JobKind>,
}

/// The model client of an execute-only worker: no provider is configured, every call is refused.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoModelProvider;

#[async_trait::async_trait]
impl ModelClient for NoModelProvider {
    async fn chat(
        &self,
        _cx: &axiom_model_gateway::CallContext,
        _req: axiom_model_gateway::types::ChatRequest,
    ) -> axiom_model_gateway::GatewayResult<axiom_model_gateway::types::ChatResponse> {
        // No provider was called, so there is no audit record to return.
        axiom_model_gateway::GatewayResult { result: Err(axiom_model_gateway::GatewayError::ProviderDisabled("none")), audit: vec![] }
    }
}

impl std::fmt::Debug for Worker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Worker").field("worker_id", &self.worker_id).field("lease", &self.lease).finish()
    }
}

fn ctx(tenant: Uuid, actor: &str, kind: ActorType, corr: &str) -> TenantContext {
    TenantContext::new(TenantId::from_uuid(tenant), actor, kind, corr)
}

impl Worker {
    pub fn new(tdb: TenantDb, enforcer: Enforcer, model: Arc<dyn ModelClient>, worker_id: &str) -> Self {
        Self {
            tdb,
            enforcer,
            model,
            registry: ToolRegistry::builtin(),
            worker_id: worker_id.to_string(),
            lease: Duration::from_secs(60),
            retry_base: Duration::from_secs(2),
            claim_kinds: vec![JobKind::Plan, JobKind::Execute],
        }
    }

    /// A worker that claims only `execute` jobs and has no model provider (M0.5).
    pub fn execute_only(tdb: TenantDb, enforcer: Enforcer, worker_id: &str) -> Self {
        let mut w = Self::new(tdb, enforcer, Arc::new(NoModelProvider), worker_id);
        w.claim_kinds = vec![JobKind::Execute];
        w
    }

    async fn svc_tx(&self, tenant: Uuid, corr: &str) -> Result<TenantTx, StoreError> {
        Ok(self
            .tdb
            .begin_as(
                &ctx(tenant, WORKER_PRINCIPAL, ActorType::Service, corr),
                &BoundPrincipal::new(WORKER_PRINCIPAL, ActorType::Service, false),
            )
            .await?)
    }

    async fn agent_tx(&self, tenant: Uuid, agent_id: &str, corr: &str) -> Result<TenantTx, StoreError> {
        Ok(self
            .tdb
            .begin_as(&ctx(tenant, agent_id, ActorType::Agent, corr), &BoundPrincipal::new(agent_id, ActorType::Agent, false))
            .await?)
    }

    /// Claim and process at most one due job of `tenant`.
    pub async fn run_once(&self, tenant: Uuid) -> Result<Processed, StoreError> {
        let mut tx = self.svc_tx(tenant, "agent-worker-claim").await?;
        let job = queue::claim(&mut tx, &self.worker_id, self.lease, &self.claim_kinds).await?;
        tx.commit().await?;
        let Some(job) = job else { return Ok(Processed::Idle) };
        let res = match job.kind {
            JobKind::Plan if self.claim_kinds.contains(&JobKind::Plan) => self.plan_job(tenant, &job).await,
            JobKind::Execute if self.claim_kinds.contains(&JobKind::Execute) => self.execute_job(tenant, &job).await,
            _ => Err(StoreError::Invalid("job kind not handled by this worker".into())),
        };
        match res {
            Ok(p) => Ok(p),
            Err(e) => {
                let msg = e.to_string();
                tracing::warn!(job = %job.id, error = %msg, "agent job failed");
                let mut tx = self.svc_tx(tenant, "agent-worker-fail").await?;
                let o = queue::fail(&mut tx, job.id, &self.worker_id, &msg, self.retry_base).await?;
                tx.commit().await?;
                Ok(match o {
                    FailOutcome::Retrying => Processed::Retrying { job: job.id, error: msg },
                    FailOutcome::DeadLettered => Processed::DeadLettered { job: job.id },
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

    async fn plan_job(&self, tenant: Uuid, job: &Job) -> Result<Processed, StoreError> {
        let corr = format!("agent-run-{}", job.ref_id.simple());
        let mut tx = self.svc_tx(tenant, &corr).await?;
        let run = store::run(&mut tx, job.ref_id).await?.ok_or(StoreError::NotFound)?;
        let agent = registry::version(&mut tx, &run.agent_id, run.agent_version).await?.ok_or(StoreError::NotFound)?;
        if !matches!(run.status.as_str(), "queued" | "planning") {
            let done = queue::complete(&mut tx, job.id, &self.worker_id).await?;
            tx.commit().await?;
            return Ok(if done { Processed::Skipped { job: job.id } } else { Processed::LeaseLost { job: job.id } });
        }
        // M0.4: an agent session never acts for a disabled or offboarded human.
        if axiom_authorization::principals::is_inactive(&mut tx, &run.human.id).await? {
            store::set_run_status(&mut tx, run.id, "failed", Some("session:principal_disabled"), None, run.tokens).await?;
            let done = queue::complete(&mut tx, job.id, &self.worker_id).await?;
            if !done {
                tx.rollback().await?;
                return Ok(Processed::LeaseLost { job: job.id });
            }
            tx.commit().await?;
            return Ok(Processed::Planned { run: run.id, drafts: vec![], status: "failed".into() });
        }
        store::set_run_status(&mut tx, run.id, "planning", None, None, run.tokens).await?;
        let def = crate::exec::published(&mut tx).await.ok().map(|(_, d)| d);
        tx.commit().await?;

        let now = Utc::now();
        let policy = self.enforcer.policy_for(tenant);
        let kill = PgKillSwitch { tdb: self.tdb.clone() };
        let subject = match session(&agent.def, &agent.action_needs, tenant, run.id, &run.human, run.created_at).subject(now) {
            Ok(s) => s,
            Err(e) => {
                let mut tx = self.svc_tx(tenant, &corr).await?;
                store::set_run_status(&mut tx, run.id, "failed", Some(format!("session:{e}").as_str()), None, run.tokens).await?;
                let done = queue::complete(&mut tx, job.id, &self.worker_id).await?;
                if !done {
                    tx.rollback().await?;
                    return Ok(Processed::LeaseLost { job: job.id });
                }
                tx.commit().await?;
                return Ok(Processed::Planned { run: run.id, drafts: vec![], status: "failed".into() });
            }
        };
        let mut host =
            PgToolHost { tdb: self.tdb.clone(), subject: subject.clone(), policy: policy.clone(), def, correlation_id: corr.clone() };
        let input = PlanInput {
            def: &agent.def,
            registry: &self.registry,
            subject: &subject,
            policy: &policy,
            run_id: run.id,
            task: &run.task,
            now,
        };
        let outcome = plan(input, &*self.model, &mut host, &kill).await;

        // One transaction for everything the run produced, bound to the agent principal.
        let mut tx = self.agent_tx(tenant, &agent.def.agent_id, &corr).await?;
        let mut steps = outcome.steps.clone();
        let mut drafts = vec![];
        for (i, p) in outcome.proposals.iter().enumerate() {
            match dry_run(&mut tx, &policy, &subject, &run.human, &p.action_type, &p.parameters, now).await {
                Ok(dr) => {
                    let nd = NewDraft {
                        run_id: run.id,
                        agent_id: agent.def.agent_id.clone(),
                        requested_by: run.requested_by.clone(),
                        proposal_index: i32::try_from(i).unwrap_or(i32::MAX),
                        action_type: p.action_type.clone(),
                        parameters: Value::Object(p.parameters.clone()),
                        rationale: p.rationale.clone(),
                        diff: dr.plan.diff(),
                        touched: dr.touched.clone(),
                        classification: class_str(dr.classification),
                        markings: dr.markings.clone(),
                        risk_class: dr.risk_class.to_string(),
                    };
                    let id = store::insert_draft(&mut tx, &nd).await?;
                    enqueue(
                        &mut tx,
                        &NewEvent {
                            aggregate_type: AGENT_DRAFT.into(),
                            aggregate_id: id,
                            event_type: "agent.draft.proposed".into(),
                            payload: json!({"draft_id": id, "run_id": run.id, "agent_id": agent.def.agent_id, "action_type": p.action_type,
                                "risk_class": dr.risk_class}),
                            idempotency_key: format!("agent-draft-{id}"),
                        },
                    )
                    .await?;
                    let ev = AuditEvent::new(AGENT_DRAFT, Some(id.to_string()), "propose", AuditDecision::Allow, Outcome::Success)
                        .result_state(nd.diff.to_string().as_bytes());
                    append(&mut tx, &ev).await?;
                    drafts.push(id);
                }
                Err(StoreError::Database(m)) => return Err(StoreError::Database(m)),
                Err(e) => {
                    let idx = u32::try_from(steps.len()).unwrap_or(u32::MAX);
                    steps.push(StepRecord {
                        index: idx,
                        kind: StepKind::Tool,
                        name: "dry_run".into(),
                        outcome: format!("proposal_refused:{}", e.to_string().chars().take(180).collect::<String>()),
                        injection_flags: vec![],
                        output_sha256: None,
                        tokens: 0,
                    });
                }
            }
        }
        store::insert_steps(&mut tx, run.id, &steps).await?;
        store::insert_model_calls(&mut tx, &outcome.model_audit).await?;
        let status = match &outcome.status {
            RunStatus::Completed => "completed",
            RunStatus::Killed => "killed",
            RunStatus::StepBudgetExceeded | RunStatus::TokenBudgetExceeded | RunStatus::TimeBudgetExceeded => "budget_exceeded",
            RunStatus::ModelUnavailable(_) => "failed",
        };
        let tokens = i64::try_from(outcome.tokens).unwrap_or(i64::MAX);
        store::set_run_status(&mut tx, run.id, status, Some(outcome.status.code().as_str()), Some(outcome.summary.as_str()), tokens)
            .await?;
        let ev = AuditEvent::new(AGENT_RUN, Some(run.id.to_string()), "plan", AuditDecision::Allow, Outcome::Success)
            .policy(outcome.status.code());
        append(&mut tx, &ev).await?;
        if !queue::complete(&mut tx, job.id, &self.worker_id).await? {
            tx.rollback().await?;
            return Ok(Processed::LeaseLost { job: job.id });
        }
        tx.commit().await?;
        Ok(Processed::Planned { run: run.id, drafts, status: status.into() })
    }

    async fn execute_job(&self, tenant: Uuid, job: &Job) -> Result<Processed, StoreError> {
        let corr = format!("agent-exec-{}", job.ref_id.simple());
        let mut tx = self.svc_tx(tenant, &corr).await?;
        let draft = store::draft(&mut tx, job.ref_id, false).await?;
        let Some(draft) = draft else {
            let done = queue::complete(&mut tx, job.id, &self.worker_id).await?;
            tx.commit().await?;
            return Ok(if done { Processed::Skipped { job: job.id } } else { Processed::LeaseLost { job: job.id } });
        };
        let run = store::run(&mut tx, draft.run_id).await?.ok_or(StoreError::NotFound)?;
        let agent = registry::version(&mut tx, &run.agent_id, run.agent_version).await?.ok_or(StoreError::NotFound)?;
        tx.rollback().await?;

        let mut tx = self.agent_tx(tenant, &agent.def.agent_id, &corr).await?;
        let draft = store::draft(&mut tx, job.ref_id, true).await?.ok_or(StoreError::NotFound)?;
        if draft.status != DraftStatus::Approved {
            // Already executed / failed / compensated by an earlier attempt: idempotent no-op.
            let done = queue::complete(&mut tx, job.id, &self.worker_id).await?;
            tx.commit().await?;
            return Ok(if done { Processed::Skipped { job: job.id } } else { Processed::LeaseLost { job: job.id } });
        }
        match execute(&mut tx, &self.enforcer, &agent, &run, &draft, Utc::now()).await {
            Ok(_) => {
                if !queue::complete(&mut tx, job.id, &self.worker_id).await? {
                    tx.rollback().await?;
                    return Ok(Processed::LeaseLost { job: job.id });
                }
                tx.commit().await?;
                Ok(Processed::Executed { draft: draft.id })
            }
            Err(ExecError::Store(e)) => {
                let _ = tx.rollback().await;
                Err(e)
            }
            Err(ExecError::Refused(reason)) => {
                let _ = tx.rollback().await;
                let mut tx = self.agent_tx(tenant, &agent.def.agent_id, &corr).await?;
                let current = store::draft(&mut tx, draft.id, true).await?.ok_or(StoreError::NotFound)?;
                if current.status == DraftStatus::Approved {
                    store::finish(&mut tx, draft.id, DraftStatus::Failed, None, None, Some(reason.as_str())).await?;
                    enqueue(
                        &mut tx,
                        &NewEvent {
                            aggregate_type: AGENT_DRAFT.into(),
                            aggregate_id: draft.id,
                            event_type: "agent.action.refused".into(),
                            payload: json!({"draft_id": draft.id, "reason": reason}),
                            idempotency_key: format!("agent-refused-{}", draft.id),
                        },
                    )
                    .await?;
                    let ev = AuditEvent::new(ONTOLOGY_ACTION, Some(draft.id.to_string()), "execute", AuditDecision::Deny, Outcome::Denied)
                        .policy(reason.chars().take(200).collect::<String>());
                    append(&mut tx, &ev).await?;
                }
                if !queue::complete(&mut tx, job.id, &self.worker_id).await? {
                    tx.rollback().await?;
                    return Ok(Processed::LeaseLost { job: job.id });
                }
                tx.commit().await?;
                Ok(Processed::Refused { draft: draft.id, reason })
            }
        }
    }
}

/// Wire name of a classification.
pub fn class_str(c: axiom_authorization::Classification) -> String {
    use axiom_authorization::Classification as C;
    match c {
        C::Public => "public",
        C::Internal => "internal",
        C::Confidential => "confidential",
        C::Restricted => "restricted",
    }
    .into()
}

/// Markings as a sorted vector (helper for callers building drafts).
pub fn markings_vec(m: &BTreeSet<String>) -> Vec<String> {
    m.iter().cloned().collect()
}
