//! Agent routes (M5), mounted under `/api/v1/agents` (and the `/v1` alias). Every route:
//!
//! * rejects a tenant header naming another tenant (403, audited);
//! * authorises with a bound, single-use permit from the central enforcer (denials audited in
//!   their own transaction, 403 problem+json);
//! * treats a draft or run the caller may not see exactly like a missing one (404);
//! * writes in one tenant transaction bound to the caller, with an audit event and, where other
//!   components react, an outbox event.
//!
//! Draft review (the web agent panel): the requester edits or cancels; a DIFFERENT
//! MFA-authenticated human approves, rejects or requests changes. Approval records a durable,
//! single-purpose approval (`axiom.authz_approvals`) for exactly this agent, draft and verb and
//! enqueues the execution job; the worker re-verifies it and executes under the agent session.
//! Agents themselves never call these routes to decide anything: decisions require a human.

use std::collections::{BTreeMap, BTreeSet};

use axiom_agents::definition::{AgentDefinition, HumanSnapshot, session};
use axiom_agents::drafts::{Actor, DraftEvent, DraftStatus, transition};
use axiom_agents::executor::{Compensation, required_authz};
use axiom_agents::policy::{AGENT, AGENT_DRAFT, AGENT_RUN, ONTOLOGY_ACTION};
use axiom_agents::tools::ToolRegistry;
use axiom_agents_store_pg::exec::{action_resource, apply_compensation, dry_run, published};
use axiom_agents_store_pg::queue::{self, JobKind};
use axiom_agents_store_pg::store::{self as astore, DraftLabels, DraftRow};
use axiom_agents_store_pg::worker::class_str;
use axiom_agents_store_pg::{StoreError, kill, registry};
use axiom_audit::{AuditEvent, Decision as AuditDecision, Outcome, append};
use axiom_authorization::durable::APPROVE_CAPABILITY;
use axiom_authorization::{Action, ApprovalRequest, Classification, Denied, Enforcer, Resource, Subject, SubjectKind, Verb, authorize};
use axiom_events::{NewEvent, enqueue};
use axiom_identity::Principal;
use axiom_tenancy::TenantTx;
use axum::body::Bytes;
use axum::extract::{FromRequestParts, Path, Query};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use chrono::Utc;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{ApiError, AppState, Authenticated, RequestId, audit_denial, bound_principal, check_tenant_header, req_ctx, subject_for};

pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/agents", get(list_agents).post(register_agent))
        .route("/v1/agents/kill-switch", put(tenant_kill_switch))
        .route("/v1/agents/drafts", get(list_drafts))
        .route("/v1/agents/drafts/{id}", get(get_draft).put(edit_draft))
        .route("/v1/agents/drafts/{id}/decision", post(decide_draft))
        .route("/v1/agents/drafts/{id}/cancel", post(cancel_draft))
        .route("/v1/agents/drafts/{id}/compensate", post(compensate_draft))
        .route("/v1/agents/runs/{id}", get(get_run))
        .route("/v1/agents/{agent_id}", get(get_agent))
        .route("/v1/agents/{agent_id}/kill-switch", put(agent_kill_switch))
        .route("/v1/agents/{agent_id}/runs", post(start_run))
}

/// Agent ids that would collide with static route segments.
const RESERVED: [&str; 3] = ["drafts", "runs", "kill-switch"];

pub(crate) struct Cx {
    st: AppState,
    rid: RequestId,
    p: Principal,
}

impl std::fmt::Debug for Cx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cx").field("rid", &self.rid).finish()
    }
}

impl FromRequestParts<AppState> for Cx {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, st: &AppState) -> Result<Self, Self::Rejection> {
        let rid = parts.extensions.get::<RequestId>().cloned().unwrap_or_else(|| RequestId(Uuid::now_v7().to_string()));
        let Some(Authenticated(p)) = parts.extensions.get::<Authenticated>().cloned() else {
            return Err(ApiError::new(StatusCode::UNAUTHORIZED, "unauthenticated", "a valid bearer token is required", &rid));
        };
        if let Err(e) = check_tenant_header(&p, &parts.headers, &rid) {
            audit_denial(st, &p.tenant_context(&rid.0), AGENT, None, "access", "tenant_mismatch".into()).await;
            return Err(e);
        }
        Ok(Cx { st: st.clone(), rid, p })
    }
}

impl Cx {
    fn tenant(&self) -> Uuid {
        self.p.tenant_id.as_uuid()
    }
    fn subject(&self) -> Subject {
        subject_for(&self.p)
    }
    fn enforcer(&self) -> &Enforcer {
        self.st.enforcer()
    }
    async fn tx(&self) -> Result<TenantTx, ApiError> {
        self.st
            .inner
            .tdb
            .begin_as(&self.p.tenant_context(&self.rid.0), &bound_principal(&self.p))
            .await
            .map_err(|e| self.internal(&e.to_string()))
    }
    async fn approver_tx(&self) -> Result<TenantTx, ApiError> {
        let bp = bound_principal(&self.p).with_capability(APPROVE_CAPABILITY);
        self.st.inner.tdb.begin_as(&self.p.tenant_context(&self.rid.0), &bp).await.map_err(|e| self.internal(&e.to_string()))
    }
    fn internal(&self, what: &str) -> ApiError {
        ApiError::internal(&self.rid, what)
    }
    fn not_found(&self) -> ApiError {
        ApiError::new(StatusCode::NOT_FOUND, "not_found", "not found", &self.rid)
    }
    fn bad(&self, msg: impl Into<String>) -> ApiError {
        ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed", msg, &self.rid)
    }
    fn conflict(&self, msg: impl Into<String>) -> ApiError {
        ApiError::new(StatusCode::CONFLICT, "conflict", msg, &self.rid)
    }
    fn forbidden(&self, msg: &str) -> ApiError {
        ApiError::new(StatusCode::FORBIDDEN, "forbidden", msg, &self.rid)
    }
    fn body<T: DeserializeOwned>(&self, b: &Bytes) -> Result<T, ApiError> {
        serde_json::from_slice(b).map_err(|e| self.bad(format!("invalid body: {e}")))
    }
    fn uuid(&self, s: &str) -> Result<Uuid, ApiError> {
        Uuid::parse_str(s).map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid_id", "id must be a UUID", &self.rid))
    }
    async fn deny(&self, rtype: &str, id: Option<String>, action: &str, policy: String) -> ApiError {
        audit_denial(&self.st, &self.p.tenant_context(&self.rid.0), rtype, id, action, policy).await;
        self.forbidden("not authorised for this operation")
    }
    async fn store_err(&self, e: StoreError, rtype: &str, id: Option<String>, action: &str) -> ApiError {
        match e {
            StoreError::NotFound => self.not_found(),
            StoreError::Conflict(m) => self.conflict(m),
            StoreError::Invalid(m) => self.bad(m),
            StoreError::Forbidden(m) => self.deny(rtype, id, action, format!("agents:{}", m.chars().take(120).collect::<String>())).await,
            StoreError::Corrupt(m) | StoreError::Database(m) => self.internal(&m),
        }
    }
    /// Check + redeem a permit for `verb` on `res` (in-memory ledger; reads and pre-checks).
    async fn permit(&self, verb: Verb, res: &Resource, action: &str) -> Result<String, ApiError> {
        let s = self.subject();
        let a = Action::new(verb, &res.resource_type);
        let c = req_ctx();
        match self.enforcer().check(&s, &a, res, &c) {
            Ok(p) => {
                let policy = p.decision().policy_ref();
                let auth = self.enforcer().redeem(p, &s, &a, res, &c).map_err(|e| self.internal(&e.to_string()))?;
                if verb.is_mutating() && auth.ensure_may_commit().is_err() {
                    return Err(self.deny(&res.resource_type, res.id.clone(), action, "dry_run_only".into()).await);
                }
                Ok(policy)
            }
            Err(Denied(d)) => Err(self.deny(&res.resource_type, res.id.clone(), action, d.policy_ref()).await),
        }
    }
    /// Same check, redeemed in the durable ledger inside `tx` (writes).
    async fn permit_durable(&self, verb: Verb, res: &Resource, action: &str, tx: &mut TenantTx) -> Result<String, ApiError> {
        let s = self.subject();
        let a = Action::new(verb, &res.resource_type);
        let c = req_ctx();
        let p = match self.enforcer().check_durable(&s, &a, res, &c, tx).await {
            Ok(p) => p,
            Err(Denied(d)) => return Err(self.deny(&res.resource_type, res.id.clone(), action, d.policy_ref()).await),
        };
        let policy = p.decision().policy_ref();
        let auth = self.enforcer().redeem_durable(p, &s, &a, res, &c, tx).await.map_err(|e| self.internal(&e.to_string()))?;
        if auth.ensure_may_commit().is_err() {
            return Err(self.deny(&res.resource_type, res.id.clone(), action, "dry_run_only".into()).await);
        }
        Ok(policy)
    }
    fn allowed(&self, verb: Verb, res: &Resource) -> bool {
        let policy = self.enforcer().policy_for(self.tenant());
        authorize(&policy, &self.subject(), &Action::new(verb, &res.resource_type), res, &req_ctx()).allowed
    }
    fn human_only(&self) -> Result<(), ApiError> {
        let s = self.subject();
        if s.kind != SubjectKind::Human { Err(self.forbidden("a human must perform this operation")) } else { Ok(()) }
    }
}

fn plain(tenant: Uuid, rtype: &str, id: Option<String>, class: Classification) -> Resource {
    Resource {
        tenant_id: tenant,
        resource_type: rtype.into(),
        id,
        owner: None,
        classification: class,
        attributes: BTreeMap::new(),
        fields: BTreeSet::new(),
    }
}

fn draft_resource(tenant: Uuid, d: &DraftRow) -> Resource {
    let mut r =
        plain(tenant, AGENT_DRAFT, Some(d.id.to_string()), Classification::parse(&d.classification).unwrap_or(Classification::Restricted))
            .with_markings(d.markings.iter().cloned());
    r.owner = Some(d.requested_by.clone());
    r
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Requester,
    Reviewer,
}

/// How the caller relates to a draft; `None` = invisible (answered as 404).
fn relation(cx: &Cx, d: &DraftRow) -> Option<Role> {
    let r = draft_resource(cx.tenant(), d);
    if !cx.allowed(Verb::Read, &r) {
        return None;
    }
    if d.requested_by == cx.p.subject {
        Some(Role::Requester)
    } else if cx.allowed(Verb::Approve, &r) {
        Some(Role::Reviewer)
    } else {
        None
    }
}

fn draft_json(d: &DraftRow, role: Role) -> Value {
    let mut v = serde_json::to_value(d).unwrap_or(Value::Null);
    // M0.4: relationship ids in the compensation record (links ended with a deleted object, the
    // exact link an Unlink / Relink acts on) are internal; the viewer may not see every link, so
    // the API view never carries them.
    if let Some(items) = v.get_mut("compensation").and_then(Value::as_array_mut) {
        for c in items.iter_mut().filter_map(Value::as_object_mut) {
            c.remove("links");
            c.remove("link");
        }
    }
    if let Some(o) = v.as_object_mut() {
        o.insert("viewer_role".into(), json!(if role == Role::Requester { "requester" } else { "reviewer" }));
        o.insert(
            "draft".into(),
            json!({"agent": d.agent_id, "proposed_action": d.action_type, "rationale": d.rationale,
                   "policy_result": "requires_approval", "risk_class": d.risk_class}),
        );
    }
    v
}

async fn load_visible(cx: &Cx, tx: &mut TenantTx, id: Uuid, lock: bool) -> Result<(DraftRow, Role), ApiError> {
    let d = astore::draft(tx, id, lock).await.map_err(|e| cx.internal(&e.to_string()))?;
    let Some(d) = d else { return Err(cx.not_found()) };
    match relation(cx, &d) {
        Some(role) => Ok((d, role)),
        None => Err(cx.not_found()),
    }
}

// ---------------------------------------------------------------- agents

async fn list_agents(cx: Cx) -> Result<Json<Value>, ApiError> {
    cx.permit(Verb::List, &plain(cx.tenant(), AGENT, None, Classification::Internal), "list").await?;
    let mut tx = cx.tx().await?;
    let all = registry::list(&mut tx).await.map_err(|e| cx.internal(&e.to_string()))?;
    let mut items = vec![];
    for a in all {
        let stopped = kill::engaged(&mut tx, &a.def.agent_id).await.map_err(|e| cx.internal(&e.to_string()))?;
        items.push(
            json!({"definition": a.def, "version": a.version, "catalog_asset_id": a.catalog_asset_id, "kill_switch_engaged": stopped}),
        );
    }
    let _ = tx.rollback().await;
    Ok(Json(json!({"items": items})))
}

async fn get_agent(cx: Cx, Path(agent_id): Path<String>) -> Result<Json<Value>, ApiError> {
    cx.permit(Verb::Read, &plain(cx.tenant(), AGENT, Some(agent_id.clone()), Classification::Internal), "read").await?;
    let mut tx = cx.tx().await?;
    let a = registry::current(&mut tx, &agent_id).await.map_err(|e| cx.internal(&e.to_string()))?.ok_or_else(|| cx.not_found())?;
    let stopped = kill::engaged(&mut tx, &agent_id).await.map_err(|e| cx.internal(&e.to_string()))?;
    let _ = tx.rollback().await;
    Ok(Json(json!({"definition": a.def, "version": a.version, "catalog_asset_id": a.catalog_asset_id, "kill_switch_engaged": stopped,
        "authz_actions": a.def.authz_actions(&a.action_needs).iter().map(|(t, v)| format!("{t}:{}", v.as_str())).collect::<Vec<_>>()})))
}

/// Register (or version) an agent: MFA human with Administer on the tenant policy. Compiles the
/// definition into the policy's AgentProfile (least privilege from the published action types).
async fn register_agent(cx: Cx, body: Bytes) -> Result<(StatusCode, Json<Value>), ApiError> {
    cx.human_only()?;
    let def: AgentDefinition = cx.body(&body)?;
    let tools = ToolRegistry::builtin();
    def.validate(&tools.names()).map_err(|e| cx.bad(e.to_string()))?;
    if RESERVED.contains(&def.agent_id.as_str()) {
        return Err(cx.bad("agent_id is reserved"));
    }
    let subject = cx.subject();
    let c = req_ctx();
    let policy_res = Enforcer::policy_resource(cx.tenant());
    let permit = match cx.enforcer().check(&subject, &Action::new(Verb::Administer, axiom_authorization::POLICY_RESOURCE), &policy_res, &c)
    {
        Ok(p) => p,
        Err(Denied(d)) => return Err(cx.deny(AGENT, Some(def.agent_id.clone()), "register", d.policy_ref()).await),
    };
    // M0.5: the transaction carries the agent-profile capability (Administer was decided above) so
    // the compiled profile is also written durably (axiom.put_agent_profile, MFA human only). A
    // worker process in another pod hydrates it before executing an approved draft.
    let bp = bound_principal(&cx.p).with_capability(axiom_authorization::profiles::AGENT_PROFILE_CAPABILITY);
    let mut tx = cx.st.inner.tdb.begin_as(&cx.p.tenant_context(&cx.rid.0), &bp).await.map_err(|e| cx.internal(&e.to_string()))?;
    let needs = if def.allowed_actions.is_empty() {
        BTreeSet::new()
    } else {
        let (_, onto) = published(&mut tx).await.map_err(|_| cx.bad("allowed_actions need a published ontology"))?;
        required_authz(&onto, &def.allowed_actions).map_err(|e| cx.bad(e.to_string()))?
    };
    let stored = match registry::register(&mut tx, &def, &needs, &cx.p.subject).await {
        Ok(s) => s,
        Err(e) => {
            let _ = tx.rollback().await;
            return Err(cx.store_err(e, AGENT, Some(def.agent_id.clone()), "register").await);
        }
    };
    let suspended = kill::engaged(&mut tx, &def.agent_id).await.map_err(|e| cx.internal(&e.to_string()))?;
    let ev = AuditEvent::new(AGENT, Some(def.agent_id.clone()), "register", AuditDecision::Allow, Outcome::Success)
        .policy(permit.decision().policy_ref())
        .result_state(serde_json::to_string(&def).unwrap_or_default().as_bytes());
    append(&mut tx, &ev).await.map_err(|e| cx.internal(&e.to_string()))?;
    let profile = def.profile(&needs, suspended);
    let current = axiom_authorization::profiles::load_agent_profile(&mut tx, &def.agent_id)
        .await
        .map_err(|e| cx.internal(&e.to_string()))?
        .map(|p| p.version);
    if let Err(e) = axiom_authorization::profiles::put_agent_profile(&mut tx, &profile, current).await {
        let _ = tx.rollback().await;
        return Err(match e {
            axiom_authorization::profiles::ProfileStoreError::Forbidden => cx.forbidden("not authorised for this operation"),
            axiom_authorization::profiles::ProfileStoreError::Conflict => cx.conflict("the agent profile changed concurrently; retry"),
            other => cx.internal(&other.to_string()),
        });
    }
    let mut policy = (*cx.enforcer().policy_for(cx.tenant())).clone();
    policy.agents.insert(def.agent_id.clone(), profile);
    let version =
        cx.enforcer().install_policy(permit, &subject, policy, &c).map_err(|_| cx.forbidden("not authorised for this operation"))?;
    tx.commit().await.map_err(|e| cx.internal(&e.to_string()))?;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"agent_id": def.agent_id, "version": stored.version, "catalog_asset_id": stored.catalog_asset_id, "policy_version": version}),
        ),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct KillBody {
    engaged: bool,
    reason: String,
}

async fn set_kill(cx: Cx, scope: String, body: Bytes) -> Result<Json<Value>, ApiError> {
    cx.human_only()?;
    let b: KillBody = cx.body(&body)?;
    if b.reason.trim().is_empty() || b.reason.len() > 2000 {
        return Err(cx.bad("reason must be 1..=2000 bytes"));
    }
    let res = plain(cx.tenant(), AGENT, Some(scope.clone()), Classification::Restricted);
    // Administer is decided before a transaction carrying agents.administer is opened; the
    // database refuses a release without that capability.
    if !cx.allowed(Verb::Administer, &res) {
        return Err(cx.deny(AGENT, Some(scope), "kill_switch", "administer_not_permitted".into()).await);
    }
    let bp = bound_principal(&cx.p).with_capability(kill::ADMINISTER_CAPABILITY);
    let mut tx = cx.st.inner.tdb.begin_as(&cx.p.tenant_context(&cx.rid.0), &bp).await.map_err(|e| cx.internal(&e.to_string()))?;
    let policy_ref = cx.permit_durable(Verb::Administer, &res, "kill_switch", &mut tx).await?;
    if scope != kill::ALL_AGENTS && registry::current(&mut tx, &scope).await.map_err(|e| cx.internal(&e.to_string()))?.is_none() {
        let _ = tx.rollback().await;
        return Err(cx.not_found());
    }
    if let Err(e) = kill::set(&mut tx, &scope, b.engaged, &b.reason, &cx.p.subject).await {
        let _ = tx.rollback().await;
        return Err(cx.store_err(e, AGENT, Some(scope), "kill_switch").await);
    }
    let action = if b.engaged { "kill_switch_engage" } else { "kill_switch_release" };
    let ev = AuditEvent::new(AGENT, Some(scope.clone()), action, AuditDecision::Allow, Outcome::Success).policy(policy_ref);
    append(&mut tx, &ev).await.map_err(|e| cx.internal(&e.to_string()))?;
    enqueue(
        &mut tx,
        &NewEvent {
            aggregate_type: AGENT.into(),
            aggregate_id: Uuid::now_v7(),
            event_type: "agent.kill_switch.changed".into(),
            payload: json!({"scope": scope, "engaged": b.engaged}),
            idempotency_key: format!("agent-kill-{}", Uuid::now_v7()),
        },
    )
    .await
    .map_err(|e| cx.internal(&e.to_string()))?;
    tx.commit().await.map_err(|e| cx.internal(&e.to_string()))?;
    // Also suspend in the policy when the caller may administer it (the PostgreSQL switch is the
    // authoritative one; the runtime checks it before every step and every execution).
    let subject = cx.subject();
    let c = req_ctx();
    let mut policy_suspended = false;
    if let Ok(permit) = cx.enforcer().check(
        &subject,
        &Action::new(Verb::Administer, axiom_authorization::POLICY_RESOURCE),
        &Enforcer::policy_resource(cx.tenant()),
        &c,
    ) {
        let mut policy = (*cx.enforcer().policy_for(cx.tenant())).clone();
        for (id, prof) in policy.agents.iter_mut() {
            if scope == kill::ALL_AGENTS || *id == scope {
                prof.suspended = b.engaged;
            }
        }
        policy_suspended = cx.enforcer().install_policy(permit, &subject, policy, &c).is_ok();
    }
    Ok(Json(json!({"scope": scope, "engaged": b.engaged, "policy_updated": policy_suspended})))
}

async fn agent_kill_switch(cx: Cx, Path(agent_id): Path<String>, body: Bytes) -> Result<Json<Value>, ApiError> {
    set_kill(cx, agent_id, body).await
}

async fn tenant_kill_switch(cx: Cx, body: Bytes) -> Result<Json<Value>, ApiError> {
    set_kill(cx, kill::ALL_AGENTS.to_string(), body).await
}

// ---------------------------------------------------------------- runs

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RunBody {
    task: String,
}

async fn start_run(cx: Cx, Path(agent_id): Path<String>, body: Bytes) -> Result<(StatusCode, Json<Value>), ApiError> {
    cx.human_only()?;
    let b: RunBody = cx.body(&body)?;
    if b.task.trim().is_empty() || b.task.len() > 4000 {
        return Err(cx.bad("task must be 1..=4000 bytes"));
    }
    cx.permit(Verb::Read, &plain(cx.tenant(), AGENT, Some(agent_id.clone()), Classification::Internal), "read").await?;
    let mut tx = cx.tx().await?;
    let res = plain(cx.tenant(), AGENT_RUN, Some(agent_id.clone()), Classification::Internal);
    let policy_ref = cx.permit_durable(Verb::Create, &res, "start_run", &mut tx).await?;
    let agent = registry::current(&mut tx, &agent_id).await.map_err(|e| cx.internal(&e.to_string()))?.ok_or_else(|| cx.not_found())?;
    if kill::engaged(&mut tx, &agent_id).await.map_err(|e| cx.internal(&e.to_string()))? {
        let _ = tx.rollback().await;
        return Err(ApiError::new(StatusCode::CONFLICT, "agent_stopped", "the agent is stopped by its kill switch", &cx.rid));
    }
    let groups: BTreeSet<String> =
        cx.p.groups.iter().filter_map(|g| g.rsplit('/').next()).filter(|g| !g.is_empty()).map(str::to_string).collect();
    let human = HumanSnapshot::from_subject(&cx.subject(), groups);
    // The session must be constructible now (tenant, human, purpose) or the run is refused.
    session(&agent.def, &agent.action_needs, cx.tenant(), Uuid::nil(), &human, Utc::now())
        .subject(Utc::now())
        .map_err(|e| cx.forbidden(&format!("agent session refused: {e}")))?;
    let run = astore::create_run(&mut tx, &agent_id, agent.version, &human, &b.task).await.map_err(|e| cx.internal(&e.to_string()))?;
    let job = queue::enqueue(&mut tx, JobKind::Plan, run, &format!("plan-{run}"), 3).await.map_err(|e| cx.internal(&e.to_string()))?;
    let ev = AuditEvent::new(AGENT_RUN, Some(run.to_string()), "create", AuditDecision::Allow, Outcome::Success)
        .policy(policy_ref)
        .result_state(b.task.as_bytes());
    append(&mut tx, &ev).await.map_err(|e| cx.internal(&e.to_string()))?;
    enqueue(
        &mut tx,
        &NewEvent {
            aggregate_type: AGENT_RUN.into(),
            aggregate_id: run,
            event_type: "agent.run.requested".into(),
            payload: json!({"run_id": run, "agent_id": agent_id}),
            idempotency_key: format!("agent-run-{run}"),
        },
    )
    .await
    .map_err(|e| cx.internal(&e.to_string()))?;
    tx.commit().await.map_err(|e| cx.internal(&e.to_string()))?;
    Ok((StatusCode::ACCEPTED, Json(json!({"run_id": run, "job_id": job, "status": "queued"}))))
}

async fn get_run(cx: Cx, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    let id = cx.uuid(&id)?;
    let mut tx = cx.tx().await?;
    let run = astore::run(&mut tx, id).await.map_err(|e| cx.internal(&e.to_string()))?.ok_or_else(|| cx.not_found())?;
    let res = plain(cx.tenant(), AGENT_RUN, Some(run.agent_id.clone()), Classification::Internal);
    let reviewer = cx.allowed(Verb::Approve, &plain(cx.tenant(), AGENT_DRAFT, None, Classification::Internal));
    if !(cx.allowed(Verb::Read, &res) && (run.requested_by == cx.p.subject || reviewer)) {
        let _ = tx.rollback().await;
        return Err(cx.not_found());
    }
    let steps = astore::steps(&mut tx, id).await.map_err(|e| cx.internal(&e.to_string()))?;
    let drafts = astore::drafts(&mut tx, None, Some(id), 100).await.map_err(|e| cx.internal(&e.to_string()))?;
    let _ = tx.rollback().await;
    let visible: Vec<Value> = drafts.iter().filter_map(|d| relation(&cx, d).map(|r| draft_json(d, r))).collect();
    Ok(Json(json!({"run": run, "steps": steps, "drafts": visible})))
}

// ---------------------------------------------------------------- drafts

#[derive(Debug, Deserialize)]
struct DraftQuery {
    status: Option<String>,
    run: Option<Uuid>,
}

async fn list_drafts(cx: Cx, Query(q): Query<DraftQuery>) -> Result<Json<Value>, ApiError> {
    let status = match q.status.as_deref() {
        Some(s) => Some(DraftStatus::parse(s).ok_or_else(|| cx.bad("unknown status"))?),
        None => None,
    };
    cx.permit(Verb::List, &plain(cx.tenant(), AGENT_DRAFT, None, Classification::Internal), "list").await?;
    let mut tx = cx.tx().await?;
    let rows = astore::drafts(&mut tx, status, q.run, 500).await.map_err(|e| cx.internal(&e.to_string()))?;
    let _ = tx.rollback().await;
    let items: Vec<Value> = rows.iter().filter_map(|d| relation(&cx, d).map(|r| draft_json(d, r))).collect();
    Ok(Json(json!({"items": items})))
}

async fn get_draft(cx: Cx, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    let id = cx.uuid(&id)?;
    let mut tx = cx.tx().await?;
    let (d, role) = load_visible(&cx, &mut tx, id, false).await?;
    let events = astore::draft_events(&mut tx, id).await.map_err(|e| cx.internal(&e.to_string()))?;
    let _ = tx.rollback().await;
    let mut v = draft_json(&d, role);
    if let Some(o) = v.as_object_mut() {
        o.insert("history".into(), Value::Array(events));
    }
    Ok(Json(v))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EditBody {
    version: i32,
    parameters: serde_json::Map<String, Value>,
    #[serde(default)]
    rationale: Option<String>,
}

/// Requester edit: the dry run is recomputed with the agent session (the draft stays the
/// agent's proposal), version + 1, back to pending approval.
async fn edit_draft(cx: Cx, Path(id): Path<String>, body: Bytes) -> Result<Json<Value>, ApiError> {
    cx.human_only()?;
    let id = cx.uuid(&id)?;
    let b: EditBody = cx.body(&body)?;
    let mut tx = cx.tx().await?;
    let (d, role) = load_visible(&cx, &mut tx, id, true).await?;
    if role != Role::Requester {
        let _ = tx.rollback().await;
        return Err(cx.deny(AGENT_DRAFT, Some(id.to_string()), "edit", "not_requester".into()).await);
    }
    if let Err(e) = transition(d.status, DraftEvent::Edit, Actor::Requester) {
        let _ = tx.rollback().await;
        return Err(cx.conflict(e.to_string()));
    }
    let policy_ref = cx.permit_durable(Verb::Update, &draft_resource(cx.tenant(), &d), "edit", &mut tx).await?;
    let run = astore::run(&mut tx, d.run_id).await.map_err(|e| cx.internal(&e.to_string()))?.ok_or_else(|| cx.not_found())?;
    let agent = registry::version(&mut tx, &run.agent_id, run.agent_version)
        .await
        .map_err(|e| cx.internal(&e.to_string()))?
        .ok_or_else(|| cx.not_found())?;
    let now = Utc::now();
    let subject = session(&agent.def, &agent.action_needs, cx.tenant(), run.id, &run.human, run.created_at)
        .subject(now)
        .map_err(|e| cx.conflict(format!("the agent session has ended: {e}")))?;
    let policy = cx.enforcer().policy_for(cx.tenant());
    let dr = match dry_run(&mut tx, &policy, &subject, &run.human, &d.action_type, &b.parameters, now).await {
        Ok(dr) => dr,
        Err(e) => {
            let _ = tx.rollback().await;
            return Err(cx.store_err(e, AGENT_DRAFT, Some(id.to_string()), "edit").await);
        }
    };
    let rationale = b.rationale.unwrap_or_else(|| d.rationale.clone());
    // Labels recomputed from the edited parameters, never lower than the stored ones (the draft
    // trigger enforces the same): reviewer visibility, Approve and Execute use these.
    let class = class_str(Classification::parse(&d.classification).unwrap_or(Classification::Restricted).max(dr.classification));
    let mut marks: BTreeSet<String> = d.markings.iter().cloned().collect();
    marks.extend(dr.markings.iter().cloned());
    let rank = |r: &str| match r {
        "low" => 0,
        "medium" => 1,
        _ => 2,
    };
    let risk = if rank(&d.risk_class) >= rank(dr.risk_class) { d.risk_class.clone() } else { dr.risk_class.to_string() };
    let labels = DraftLabels { classification: &class, markings: &marks, risk_class: &risk };
    if let Err(e) =
        astore::edit_draft(&mut tx, id, b.version, &Value::Object(b.parameters.clone()), &rationale, &dr.plan.diff(), &dr.touched, &labels)
            .await
    {
        let _ = tx.rollback().await;
        return Err(cx.store_err(e, AGENT_DRAFT, Some(id.to_string()), "edit").await);
    }
    let ev = AuditEvent::new(AGENT_DRAFT, Some(id.to_string()), "edit", AuditDecision::Allow, Outcome::Success)
        .policy(policy_ref)
        .prev_state(d.diff.to_string().as_bytes())
        .result_state(dr.plan.diff().to_string().as_bytes());
    append(&mut tx, &ev).await.map_err(|e| cx.internal(&e.to_string()))?;
    let (d2, role2) = load_visible(&cx, &mut tx, id, false).await?;
    tx.commit().await.map_err(|e| cx.internal(&e.to_string()))?;
    Ok(Json(draft_json(&d2, role2)))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DecisionBody {
    decision: String,
    version: i32,
    #[serde(default)]
    comment: Option<String>,
}

/// Reviewer decision: approve | reject | request_changes. A different, MFA-authenticated human.
async fn decide_draft(cx: Cx, Path(id): Path<String>, body: Bytes) -> Result<Json<Value>, ApiError> {
    cx.human_only()?;
    let id = cx.uuid(&id)?;
    let b: DecisionBody = cx.body(&body)?;
    let event = DraftEvent::parse_decision(&b.decision).ok_or_else(|| cx.bad("decision must be approve, reject or request_changes"))?;
    if b.comment.as_ref().is_some_and(|c| c.len() > 2000) {
        return Err(cx.bad("comment must be at most 2000 bytes"));
    }
    if event == DraftEvent::Approve {
        // MFA and the Approve decisions come BEFORE a transaction carrying the approve capability
        // is opened (the capability is only ever bound for a caller who already passed them).
        // Visibility first: an invisible draft stays a 404 (hidden == missing).
        let mut pre = cx.tx().await?;
        let (d, _) = load_visible(&cx, &mut pre, id, false).await?;
        let _ = pre.rollback().await;
        if !cx.p.mfa {
            return Err(cx.deny(AGENT_DRAFT, Some(id.to_string()), "decide", "mfa_required".into()).await);
        }
        let class = Classification::parse(&d.classification).unwrap_or(Classification::Restricted);
        let marks: BTreeSet<String> = d.markings.iter().cloned().collect();
        let action_res = action_resource(cx.tenant(), Some(d.id), &d.requested_by, class, &marks);
        if !cx.allowed(Verb::Approve, &draft_resource(cx.tenant(), &d)) || !cx.allowed(Verb::Approve, &action_res) {
            return Err(cx.deny(AGENT_DRAFT, Some(id.to_string()), "decide", "approve_not_permitted".into()).await);
        }
    }
    let mut tx = if event == DraftEvent::Approve { cx.approver_tx().await? } else { cx.tx().await? };
    let (d, role) = load_visible(&cx, &mut tx, id, true).await?;
    // M7: a draft a workflow run proposed is never decided by that run's starter or the workflow
    // owner (also enforced by the M7 database guard on axiom.agent_drafts).
    if role == Role::Reviewer
        && crate::automation::draft_decision_excluded(&mut tx, id, &cx.p.subject).await.map_err(|e| cx.internal(&e))?
    {
        let _ = tx.rollback().await;
        return Err(cx.deny(AGENT_DRAFT, Some(id.to_string()), "decide", "automation_separation_of_duties".into()).await);
    }
    let actor = if role == Role::Requester { Actor::Requester } else { Actor::Reviewer };
    let to = match transition(d.status, event, actor) {
        Ok(to) => to,
        Err(axiom_agents::AgentError::Forbidden(m)) => {
            let _ = tx.rollback().await;
            return Err(cx.deny(AGENT_DRAFT, Some(id.to_string()), "decide", format!("self_approval:{m}")).await);
        }
        Err(e) => {
            let _ = tx.rollback().await;
            return Err(cx.conflict(e.to_string()));
        }
    };
    if !cx.p.mfa {
        let _ = tx.rollback().await;
        return Err(cx.deny(AGENT_DRAFT, Some(id.to_string()), "decide", "mfa_required".into()).await);
    }
    if b.version != d.version {
        let _ = tx.rollback().await;
        return Err(cx.conflict("the draft changed since you loaded it; review the new version"));
    }
    let policy_ref = cx.permit_durable(Verb::Approve, &draft_resource(cx.tenant(), &d), "decide", &mut tx).await?;
    let mut approval_ref = None;
    if to == DraftStatus::Approved {
        // A durable approval for exactly: this agent principal, Execute, this draft.
        let class = Classification::parse(&d.classification).unwrap_or(Classification::Restricted);
        let marks: BTreeSet<String> = d.markings.iter().cloned().collect();
        let res = action_resource(cx.tenant(), Some(d.id), &d.requested_by, class, &marks);
        let subject = cx.subject();
        let c = req_ctx();
        let permit = match cx.enforcer().check_durable(&subject, &Action::new(Verb::Approve, ONTOLOGY_ACTION), &res, &c, &mut tx).await {
            Ok(p) => p,
            Err(Denied(dd)) => {
                let _ = tx.rollback().await;
                return Err(cx.deny(ONTOLOGY_ACTION, Some(id.to_string()), "approve", dd.policy_ref()).await);
            }
        };
        let req = ApprovalRequest {
            requester: d.agent_id.clone(),
            tenant_id: cx.tenant(),
            resource_type: ONTOLOGY_ACTION.into(),
            resource_id: Some(d.id.to_string()),
            verb: Verb::Execute,
        };
        match cx.enforcer().record_approval_durable(&subject, permit, req, &res, &c, &mut tx).await {
            Ok(r) => approval_ref = Some(r),
            Err(e) => {
                let _ = tx.rollback().await;
                return Err(cx.deny(ONTOLOGY_ACTION, Some(id.to_string()), "approve", format!("approval_refused:{e}")).await);
            }
        }
    }
    if let Err(e) = astore::decide(&mut tx, id, b.version, to, &cx.p.subject, b.comment.as_deref(), approval_ref.as_deref()).await {
        let _ = tx.rollback().await;
        return Err(cx.store_err(e, AGENT_DRAFT, Some(id.to_string()), "decide").await);
    }
    let mut job = None;
    if to == DraftStatus::Approved {
        job = Some(queue::enqueue(&mut tx, JobKind::Execute, id, &format!("exec-{id}"), 5).await.map_err(|e| cx.internal(&e.to_string()))?);
    }
    let mut ev = AuditEvent::new(AGENT_DRAFT, Some(id.to_string()), to.as_str(), AuditDecision::Allow, Outcome::Success).policy(policy_ref);
    if let Some(r) = &approval_ref {
        ev = ev.approval(r.clone());
    }
    append(&mut tx, &ev).await.map_err(|e| cx.internal(&e.to_string()))?;
    enqueue(
        &mut tx,
        &NewEvent {
            aggregate_type: AGENT_DRAFT.into(),
            aggregate_id: id,
            event_type: format!("agent.draft.{}", to.as_str()),
            payload: json!({"draft_id": id, "decision": to.as_str(), "version": d.version}),
            idempotency_key: format!("agent-decision-{id}-{}", d.version),
        },
    )
    .await
    .map_err(|e| cx.internal(&e.to_string()))?;
    let (d2, role2) = load_visible(&cx, &mut tx, id, false).await?;
    tx.commit().await.map_err(|e| cx.internal(&e.to_string()))?;
    let mut v = draft_json(&d2, role2);
    if let Some(o) = v.as_object_mut() {
        o.insert("execution_job_id".into(), json!(job));
    }
    Ok(Json(v))
}

async fn cancel_draft(cx: Cx, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    cx.human_only()?;
    let id = cx.uuid(&id)?;
    let mut tx = cx.tx().await?;
    let (d, role) = load_visible(&cx, &mut tx, id, true).await?;
    if role != Role::Requester {
        let _ = tx.rollback().await;
        return Err(cx.deny(AGENT_DRAFT, Some(id.to_string()), "cancel", "not_requester".into()).await);
    }
    if let Err(e) = transition(d.status, DraftEvent::Cancel, Actor::Requester) {
        let _ = tx.rollback().await;
        return Err(cx.conflict(e.to_string()));
    }
    let policy_ref = cx.permit_durable(Verb::Update, &draft_resource(cx.tenant(), &d), "cancel", &mut tx).await?;
    if let Err(e) = astore::cancel(&mut tx, id).await {
        let _ = tx.rollback().await;
        return Err(cx.store_err(e, AGENT_DRAFT, Some(id.to_string()), "cancel").await);
    }
    let ev = AuditEvent::new(AGENT_DRAFT, Some(id.to_string()), "cancel", AuditDecision::Allow, Outcome::Success).policy(policy_ref);
    append(&mut tx, &ev).await.map_err(|e| cx.internal(&e.to_string()))?;
    let (d2, role2) = load_visible(&cx, &mut tx, id, false).await?;
    tx.commit().await.map_err(|e| cx.internal(&e.to_string()))?;
    Ok(Json(draft_json(&d2, role2)))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CompensateBody {
    reason: String,
}

/// Roll back an executed draft with its recorded compensation: a reviewer (MFA, not the
/// requester; also enforced by the draft trigger) with Approve on the action. Every inverse edit
/// is version-checked, validated against the current ontology and authorised for the reviewer
/// against the objects' CURRENT labels; any refusal rolls everything back (never a partial
/// "compensated"). Applied in the reviewer's transaction and audited.
async fn compensate_draft(cx: Cx, Path(id): Path<String>, body: Bytes) -> Result<Json<Value>, ApiError> {
    cx.human_only()?;
    let id = cx.uuid(&id)?;
    let b: CompensateBody = cx.body(&body)?;
    if b.reason.trim().is_empty() || b.reason.len() > 2000 {
        return Err(cx.bad("reason must be 1..=2000 bytes"));
    }
    let mut tx = cx.tx().await?;
    let (d, role) = load_visible(&cx, &mut tx, id, true).await?;
    let actor = if role == Role::Requester { Actor::Requester } else { Actor::Reviewer };
    if let Err(e) = transition(d.status, DraftEvent::Compensate, actor) {
        let _ = tx.rollback().await;
        return Err(cx.conflict(e.to_string()));
    }
    if !cx.p.mfa {
        let _ = tx.rollback().await;
        return Err(cx.deny(AGENT_DRAFT, Some(id.to_string()), "compensate", "mfa_required".into()).await);
    }
    let class = Classification::parse(&d.classification).unwrap_or(Classification::Restricted);
    let marks: BTreeSet<String> = d.markings.iter().cloned().collect();
    let res = action_resource(cx.tenant(), Some(d.id), &d.requested_by, class, &marks);
    let policy_ref = cx.permit_durable(Verb::Approve, &res, "compensate", &mut tx).await?;
    let comps: Vec<Compensation> = d
        .compensation
        .clone()
        .map(serde_json::from_value::<Vec<Compensation>>)
        .transpose()
        .map_err(|e| cx.internal(&e.to_string()))?
        .unwrap_or_default();
    let policy = cx.enforcer().policy_for(cx.tenant());
    if let Err(e) = apply_compensation(&mut tx, &policy, &cx.subject(), id, &comps, Utc::now()).await {
        let _ = tx.rollback().await;
        return Err(cx.store_err(e, ONTOLOGY_ACTION, Some(id.to_string()), "compensate").await);
    }
    if let Err(e) = astore::finish(&mut tx, id, DraftStatus::Compensated, d.execution.as_ref(), d.compensation.as_ref(), None).await {
        let _ = tx.rollback().await;
        return Err(cx.store_err(e, AGENT_DRAFT, Some(id.to_string()), "compensate").await);
    }
    let ev = AuditEvent::new(ONTOLOGY_ACTION, Some(id.to_string()), "compensate", AuditDecision::Allow, Outcome::Success)
        .policy(policy_ref)
        .result_state(serde_json::to_string(&comps).unwrap_or_default().as_bytes());
    append(&mut tx, &ev).await.map_err(|e| cx.internal(&e.to_string()))?;
    enqueue(
        &mut tx,
        &NewEvent {
            aggregate_type: AGENT_DRAFT.into(),
            aggregate_id: id,
            event_type: "agent.action.compensated".into(),
            payload: json!({"draft_id": id, "edits": comps.len()}),
            idempotency_key: format!("agent-compensate-{id}"),
        },
    )
    .await
    .map_err(|e| cx.internal(&e.to_string()))?;
    let (d2, role2) = load_visible(&cx, &mut tx, id, false).await?;
    tx.commit().await.map_err(|e| cx.internal(&e.to_string()))?;
    Ok(Json(draft_json(&d2, role2)))
}
