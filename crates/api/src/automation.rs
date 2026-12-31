//! Automation routes (M7), mounted under `/api/v1/automation` (and the `/v1` alias). Every route:
//!
//! * rejects a tenant header naming another tenant (403, audited);
//! * authorises with the central enforcer (denials audited, 403 problem+json);
//! * treats a workflow, run or approval the caller may not see exactly like a missing one (404);
//! * writes in one tenant transaction bound to the caller, with an audit event.
//!
//! Workflows run as their executor agent on behalf of the owner (never as the caller of these
//! routes, never as an administrator); every data change is an M5 draft that a different MFA
//! human approves through `/api/v1/agents/drafts/{id}/decision`.

use std::collections::{BTreeMap, BTreeSet};

use axiom_agents::definition::HumanSnapshot;
use axiom_agents_store_pg::StoreError;
use axiom_agents_store_pg::exec::load_objects;
use axiom_audit::{AuditEvent, Decision as AuditDecision, Outcome, append};
use axiom_authorization::{Action, Classification, Denied, Enforcer, Resource, Subject, SubjectKind, Verb, authorize};
use axiom_automation::definition::{InputType, Trigger, WorkflowDefinition};
use axiom_automation::policy::{ADMINISTER_CAPABILITY, APPROVE_CAPABILITY, CERTIFY_CAPABILITY, WORKFLOW, WORKFLOW_APPROVAL, WORKFLOW_RUN};
use axiom_automation::runtime::{RunStatus, TriggerOccurrence, trigger_key};
use axiom_automation_store_pg::context::{OWNER_ATTESTATION_MAX_AGE_HOURS, RunContext, attestation, validation_context};
use axiom_automation_store_pg::definitions::{self, StoredVersion};
use axiom_automation_store_pg::runs::{self, ApprovalRow, RunRow};
use axiom_automation_store_pg::triggers::{self, Occurrence, StartOutcome};
use axiom_automation_store_pg::{compensate, kill, queue, simulate};
use axiom_identity::Principal;
use axiom_ontology::security::SecurityContext;
use axiom_tenancy::TenantTx;
use axum::body::Bytes;
use axum::extract::{FromRequestParts, Path, Query};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use chrono::Utc;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::{ApiError, AppState, Authenticated, RequestId, audit_denial, bound_principal, check_tenant_header, req_ctx, subject_for};

pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/automation/workflows", get(list_workflows).post(create_workflow))
        .route("/v1/automation/kill-switch", put(tenant_kill_switch))
        .route("/v1/automation/runs", get(list_runs))
        .route("/v1/automation/runs/{id}", get(get_run))
        .route("/v1/automation/runs/{id}/cancel", post(cancel_run))
        .route("/v1/automation/runs/{id}/compensate", post(compensate_run))
        .route("/v1/automation/approvals", get(list_approvals))
        .route("/v1/automation/approvals/{id}/decision", post(decide_approval))
        .route("/v1/automation/notifications", get(list_notifications))
        .route("/v1/automation/workflows/{id}", get(get_workflow))
        .route("/v1/automation/workflows/{id}/versions", get(list_versions).post(new_version))
        .route("/v1/automation/workflows/{id}/versions/{v}", get(get_version).put(edit_version))
        .route("/v1/automation/workflows/{id}/versions/{v}/submit", post(submit_version))
        .route("/v1/automation/workflows/{id}/versions/{v}/return", post(return_version))
        .route("/v1/automation/workflows/{id}/versions/{v}/publish", post(publish_version))
        .route("/v1/automation/workflows/{id}/retire", post(retire_workflow))
        .route("/v1/automation/workflows/{id}/simulate", post(simulate_workflow))
        .route("/v1/automation/workflows/{id}/runs", post(start_run))
        .route("/v1/automation/workflows/{id}/kill-switch", put(workflow_kill_switch))
        .route("/v1/automation/workflows/{id}/attest", post(attest_owner))
}

/// Whether `principal` is excluded from deciding M5 draft `draft` because a workflow run proposed
/// it and `principal` is that run's starter or the workflow's owner (separation of duties on the
/// write path; the M5 decision route calls this, and the M7 database guard enforces the same).
pub(crate) async fn draft_decision_excluded(tx: &mut TenantTx, draft: Uuid, principal: &str) -> Result<bool, String> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM axiom.automation_run_steps s
                JOIN axiom.automation_runs r ON r.tenant_id = s.tenant_id AND r.id = s.run_id
                JOIN axiom.automation_workflows w ON w.tenant_id = r.tenant_id AND w.workflow_id = r.workflow_id
                WHERE s.draft_id = $1 AND $2 IN (r.started_by, w.owner_id))",
    )
    .bind(draft)
    .bind(principal)
    .fetch_one(tx.conn())
    .await
    .map_err(|e| e.to_string())
}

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
            audit_denial(st, &p.tenant_context(&rid.0), WORKFLOW, None, "access", "tenant_mismatch".into()).await;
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
    async fn tx_with(&self, caps: &[&str]) -> Result<TenantTx, ApiError> {
        let mut bp = bound_principal(&self.p);
        for c in caps {
            bp = bp.with_capability(c);
        }
        self.st.inner.tdb.begin_as(&self.p.tenant_context(&self.rid.0), &bp).await.map_err(|e| self.internal(&e.to_string()))
    }
    async fn tx(&self) -> Result<TenantTx, ApiError> {
        self.tx_with(&[]).await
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
            StoreError::Forbidden(m) => {
                self.deny(rtype, id, action, format!("automation:{}", m.chars().take(120).collect::<String>())).await
            }
            StoreError::Corrupt(m) | StoreError::Database(m) => self.internal(&m),
        }
    }
    fn allowed(&self, verb: Verb, res: &Resource) -> bool {
        let policy = self.enforcer().policy_for(self.tenant());
        authorize(&policy, &self.subject(), &Action::new(verb, &res.resource_type), res, &req_ctx()).allowed
    }
    /// Check + redeem a permit in the durable ledger inside `tx`.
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
        if verb.is_mutating() && auth.ensure_may_commit().is_err() {
            return Err(self.deny(&res.resource_type, res.id.clone(), action, "dry_run_only".into()).await);
        }
        Ok(policy)
    }
    async fn permit(&self, verb: Verb, res: &Resource, action: &str) -> Result<String, ApiError> {
        let s = self.subject();
        let a = Action::new(verb, &res.resource_type);
        let c = req_ctx();
        match self.enforcer().check(&s, &a, res, &c) {
            Ok(p) => {
                let policy = p.decision().policy_ref();
                self.enforcer().redeem(p, &s, &a, res, &c).map_err(|e| self.internal(&e.to_string()))?;
                Ok(policy)
            }
            Err(Denied(d)) => Err(self.deny(&res.resource_type, res.id.clone(), action, d.policy_ref()).await),
        }
    }
    fn human_only(&self) -> Result<(), ApiError> {
        if self.subject().kind != SubjectKind::Human { Err(self.forbidden("a human must perform this operation")) } else { Ok(()) }
    }
    fn snapshot(&self) -> HumanSnapshot {
        let groups: BTreeSet<String> =
            self.p.groups.iter().filter_map(|g| g.rsplit('/').next()).filter(|g| !g.is_empty()).map(str::to_string).collect();
        HumanSnapshot::from_subject(&self.subject(), groups)
    }
    fn security(&self) -> SecurityContext {
        let s = self.subject();
        let m = s.markings();
        SecurityContext::new(s, self.enforcer().policy_for(self.tenant()), m)
    }
    async fn audit(
        &self,
        tx: &mut TenantTx,
        rtype: &str,
        id: &str,
        action: &str,
        policy: String,
        state: Option<&[u8]>,
    ) -> Result<(), ApiError> {
        let mut ev = AuditEvent::new(rtype, Some(id.to_string()), action, AuditDecision::Allow, Outcome::Success).policy(policy);
        if let Some(s) = state {
            ev = ev.result_state(s);
        }
        append(tx, &ev).await.map_err(|e| self.internal(&e.to_string()))?;
        Ok(())
    }
}

fn labelled(tenant: Uuid, rtype: &str, id: Option<String>, class: &str, markings: &[String], owner: Option<&str>) -> Resource {
    let mut r = Resource {
        tenant_id: tenant,
        resource_type: rtype.into(),
        id,
        owner: owner.map(str::to_string),
        classification: Classification::parse(class).unwrap_or(Classification::Restricted),
        attributes: BTreeMap::new(),
        fields: BTreeSet::new(),
    }
    .with_markings(markings.iter().cloned());
    r.owner = owner.map(str::to_string);
    r
}

fn wf_resource(cx: &Cx, v: &StoredVersion) -> Resource {
    labelled(cx.tenant(), WORKFLOW, Some(v.workflow_id.clone()), &v.classification, &v.markings, Some(&v.owner_id))
}

fn run_resource(cx: &Cx, r: &RunRow) -> Resource {
    labelled(cx.tenant(), WORKFLOW_RUN, Some(r.id.to_string()), &r.classification, &r.markings, Some(&r.started_by))
}

fn approval_resource(cx: &Cx, a: &ApprovalRow) -> Resource {
    labelled(cx.tenant(), WORKFLOW_APPROVAL, Some(a.id.to_string()), &a.classification, &a.markings, None)
}

fn def_resource(cx: &Cx, d: &WorkflowDefinition) -> Resource {
    let marks: Vec<String> = d.markings_ceiling.iter().cloned().collect();
    labelled(
        cx.tenant(),
        WORKFLOW,
        Some(d.id.clone()),
        &axiom_automation_store_pg::class_str(d.max_classification),
        &marks,
        Some(&cx.p.subject),
    )
}

/// The latest version, if the caller may read the workflow (else 404).
async fn visible_workflow(cx: &Cx, tx: &mut TenantTx, id: &str) -> Result<StoredVersion, ApiError> {
    let v = definitions::latest(tx, id).await.map_err(|e| cx.internal(&e.to_string()))?.ok_or_else(|| cx.not_found())?;
    if !cx.allowed(Verb::Read, &wf_resource(cx, &v)) {
        return Err(cx.not_found());
    }
    Ok(v)
}

fn version_json(v: &StoredVersion) -> Value {
    json!({"workflow_id": v.workflow_id, "version": v.version, "status": v.status, "definition": v.definition,
        "definition_sha256": v.definition_sha256, "owner": v.owner_id, "executor_agent": v.executor_agent, "agent_version": v.agent_version,
        "classification": v.classification, "markings": v.markings, "created_by": v.created_by, "created_at": v.created_at,
        "submitted_at": v.submitted_at, "certified_by": v.certified_by, "certified_at": v.certified_at})
}

/// Parse a definition body: JSON (the definition itself) or YAML (`content-type: application/yaml`).
fn parse_def(cx: &Cx, headers: &HeaderMap, body: &Bytes) -> Result<WorkflowDefinition, ApiError> {
    let yaml = headers.get("content-type").and_then(|v| v.to_str().ok()).is_some_and(|v| v.contains("yaml"));
    let text = std::str::from_utf8(body).map_err(|_| cx.bad("body must be UTF-8"))?;
    if !yaml && !text.trim_start().starts_with('{') {
        return Err(cx.bad("send the definition as JSON, or as YAML with content-type application/yaml"));
    }
    WorkflowDefinition::parse(text).map_err(|e| cx.bad(e.to_string()))
}

async fn validate(cx: &Cx, tx: &mut TenantTx, d: &WorkflowDefinition) -> Result<(), ApiError> {
    let (vcx, _) = validation_context(tx, &d.executor_agent).await.map_err(|e| cx.internal(&e.to_string()))?;
    d.compile(&vcx).map(|_| ()).map_err(|is| {
        let detail: Vec<String> = is.iter().take(20).map(|i| format!("{}: {}", i.pointer, i.message)).collect();
        cx.bad(format!("the workflow definition is invalid: {}", detail.join("; ")))
    })
}

// ---------------------------------------------------------------- definitions

async fn list_workflows(cx: Cx) -> Result<Json<Value>, ApiError> {
    let res = labelled(cx.tenant(), WORKFLOW, None, "internal", &[], None);
    cx.permit(Verb::List, &res, "list").await?;
    let mut tx = cx.tx().await?;
    let all = definitions::list(&mut tx).await.map_err(|e| cx.internal(&e.to_string()))?;
    let mut items = vec![];
    for v in all.iter().filter(|v| cx.allowed(Verb::Read, &wf_resource(&cx, v))) {
        let published = definitions::published(&mut tx, &v.workflow_id).await.map_err(|e| cx.internal(&e.to_string()))?;
        let stopped = kill::engaged(&mut tx, &v.workflow_id).await.map_err(|e| cx.internal(&e.to_string()))?;
        items.push(json!({"latest": version_json(v), "published_version": published.map(|p| p.version), "kill_switch_engaged": stopped}));
    }
    let _ = tx.rollback().await;
    Ok(Json(json!({"items": items})))
}

async fn create_workflow(cx: Cx, headers: HeaderMap, body: Bytes) -> Result<(StatusCode, Json<Value>), ApiError> {
    cx.human_only()?;
    let d = parse_def(&cx, &headers, &body)?;
    let mut tx = cx.tx().await?;
    if definitions::owner(&mut tx, &d.id).await.map_err(|e| cx.internal(&e.to_string()))?.is_some() {
        let _ = tx.rollback().await;
        return Err(cx.conflict("a workflow with this id exists; add a version instead"));
    }
    validate(&cx, &mut tx, &d).await?;
    // The author must be allowed to create a workflow carrying these labels (no workflow above
    // the author's own clearance / markings).
    let policy = cx.permit_durable(Verb::Create, &def_resource(&cx, &d), "create", &mut tx).await?;
    let v = match definitions::create_version(&mut tx, &d, &cx.snapshot()).await {
        Ok(v) => v,
        Err(e) => {
            let _ = tx.rollback().await;
            return Err(cx.store_err(e, WORKFLOW, Some(d.id.clone()), "create").await);
        }
    };
    cx.audit(&mut tx, WORKFLOW, &d.id, "create", policy, Some(v.definition_sha256.as_bytes())).await?;
    tx.commit().await.map_err(|e| cx.internal(&e.to_string()))?;
    Ok((StatusCode::CREATED, Json(version_json(&v))))
}

async fn get_workflow(cx: Cx, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    let mut tx = cx.tx().await?;
    let v = visible_workflow(&cx, &mut tx, &id).await?;
    let published = definitions::published(&mut tx, &id).await.map_err(|e| cx.internal(&e.to_string()))?;
    let stopped = kill::engaged(&mut tx, &id).await.map_err(|e| cx.internal(&e.to_string()))?;
    let att = attestation(&mut tx, &id).await.map_err(|e| cx.internal(&e.to_string()))?.map(|(_, at)| at);
    let _ = tx.rollback().await;
    let expires = att.map(|at| at + chrono::Duration::hours(OWNER_ATTESTATION_MAX_AGE_HOURS));
    Ok(Json(json!({"latest": version_json(&v), "published": published.as_ref().map(version_json), "kill_switch_engaged": stopped,
        "owner_attestation": {"attested_at": att, "expires_at": expires, "fresh": expires.is_some_and(|e| e > Utc::now())}})))
}

async fn list_versions(cx: Cx, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    let mut tx = cx.tx().await?;
    visible_workflow(&cx, &mut tx, &id).await?;
    let all = definitions::versions(&mut tx, &id).await.map_err(|e| cx.internal(&e.to_string()))?;
    let _ = tx.rollback().await;
    Ok(Json(json!({"items": all.iter().filter(|v| cx.allowed(Verb::Read, &wf_resource(&cx, v))).map(version_json).collect::<Vec<_>>()})))
}

async fn load_version(cx: &Cx, tx: &mut TenantTx, id: &str, v: &str) -> Result<StoredVersion, ApiError> {
    let n: i32 = v.parse().map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid_id", "version must be an integer", &cx.rid))?;
    visible_workflow(cx, tx, id).await?;
    let ver = definitions::get(tx, id, n).await.map_err(|e| cx.internal(&e.to_string()))?.ok_or_else(|| cx.not_found())?;
    if !cx.allowed(Verb::Read, &wf_resource(cx, &ver)) {
        return Err(cx.not_found());
    }
    Ok(ver)
}

async fn get_version(cx: Cx, Path((id, v)): Path<(String, String)>) -> Result<Json<Value>, ApiError> {
    let mut tx = cx.tx().await?;
    let ver = load_version(&cx, &mut tx, &id, &v).await?;
    let _ = tx.rollback().await;
    Ok(Json(version_json(&ver)))
}

async fn new_version(cx: Cx, Path(id): Path<String>, headers: HeaderMap, body: Bytes) -> Result<(StatusCode, Json<Value>), ApiError> {
    cx.human_only()?;
    let d = parse_def(&cx, &headers, &body)?;
    if d.id != id {
        return Err(cx.bad("the definition id must match the workflow"));
    }
    let mut tx = cx.tx().await?;
    let latest = visible_workflow(&cx, &mut tx, &id).await?;
    if latest.owner_id != cx.p.subject {
        let _ = tx.rollback().await;
        return Err(cx.deny(WORKFLOW, Some(id), "version", "not_owner".into()).await);
    }
    validate(&cx, &mut tx, &d).await?;
    let policy = cx.permit_durable(Verb::Update, &def_resource(&cx, &d), "version", &mut tx).await?;
    let v = match definitions::create_version(&mut tx, &d, &cx.snapshot()).await {
        Ok(v) => v,
        Err(e) => {
            let _ = tx.rollback().await;
            return Err(cx.store_err(e, WORKFLOW, Some(id), "version").await);
        }
    };
    cx.audit(&mut tx, WORKFLOW, &id, "version", policy, Some(v.definition_sha256.as_bytes())).await?;
    tx.commit().await.map_err(|e| cx.internal(&e.to_string()))?;
    Ok((StatusCode::CREATED, Json(version_json(&v))))
}

async fn edit_version(cx: Cx, Path((id, v)): Path<(String, String)>, headers: HeaderMap, body: Bytes) -> Result<Json<Value>, ApiError> {
    cx.human_only()?;
    let d = parse_def(&cx, &headers, &body)?;
    let mut tx = cx.tx().await?;
    let ver = load_version(&cx, &mut tx, &id, &v).await?;
    if ver.created_by != cx.p.subject {
        let _ = tx.rollback().await;
        return Err(cx.deny(WORKFLOW, Some(id), "edit", "not_author".into()).await);
    }
    validate(&cx, &mut tx, &d).await?;
    let policy = cx.permit_durable(Verb::Update, &def_resource(&cx, &d), "edit", &mut tx).await?;
    if let Err(e) = definitions::update_draft(&mut tx, &id, ver.version, &d, &cx.snapshot()).await {
        let _ = tx.rollback().await;
        return Err(cx.store_err(e, WORKFLOW, Some(id), "edit").await);
    }
    cx.audit(&mut tx, WORKFLOW, &id, "edit", policy, None).await?;
    let out = definitions::get(&mut tx, &id, ver.version).await.map_err(|e| cx.internal(&e.to_string()))?.ok_or_else(|| cx.not_found())?;
    tx.commit().await.map_err(|e| cx.internal(&e.to_string()))?;
    Ok(Json(version_json(&out)))
}

async fn submit_version(cx: Cx, Path((id, v)): Path<(String, String)>) -> Result<Json<Value>, ApiError> {
    cx.human_only()?;
    let mut tx = cx.tx().await?;
    let ver = load_version(&cx, &mut tx, &id, &v).await?;
    if ver.created_by != cx.p.subject {
        let _ = tx.rollback().await;
        return Err(cx.deny(WORKFLOW, Some(id), "submit", "not_author".into()).await);
    }
    let policy = cx.permit_durable(Verb::Update, &wf_resource(&cx, &ver), "submit", &mut tx).await?;
    if let Err(e) = definitions::submit(&mut tx, &id, ver.version).await {
        let _ = tx.rollback().await;
        return Err(cx.store_err(e, WORKFLOW, Some(id), "submit").await);
    }
    cx.audit(&mut tx, WORKFLOW, &id, "submit", policy, None).await?;
    tx.commit().await.map_err(|e| cx.internal(&e.to_string()))?;
    Ok(Json(json!({"workflow_id": id, "version": ver.version, "status": "submitted"})))
}

/// Reviewer gate shared by publish / return: a human, MFA, not the author, Approve on the workflow.
async fn reviewer_gate(cx: &Cx, ver: &StoredVersion, action: &str) -> Result<(), ApiError> {
    cx.human_only()?;
    if !cx.p.mfa {
        return Err(cx.deny(WORKFLOW, Some(ver.workflow_id.clone()), action, "mfa_required".into()).await);
    }
    if ver.created_by == cx.p.subject {
        return Err(cx.deny(WORKFLOW, Some(ver.workflow_id.clone()), action, "separation_of_duties".into()).await);
    }
    if !cx.allowed(Verb::Approve, &wf_resource(cx, ver)) {
        return Err(cx.deny(WORKFLOW, Some(ver.workflow_id.clone()), action, "approve_not_permitted".into()).await);
    }
    Ok(())
}

async fn publish_version(cx: Cx, Path((id, v)): Path<(String, String)>) -> Result<Json<Value>, ApiError> {
    let mut pre = cx.tx().await?;
    let ver = load_version(&cx, &mut pre, &id, &v).await?;
    let _ = pre.rollback().await;
    reviewer_gate(&cx, &ver, "publish").await?;
    // The certify capability is bound only after the reviewer gate passed.
    let mut tx = cx.tx_with(&[CERTIFY_CAPABILITY]).await?;
    let policy = cx.permit_durable(Verb::Approve, &wf_resource(&cx, &ver), "publish", &mut tx).await?;
    validate(&cx, &mut tx, &ver.definition).await?;
    let agent = axiom_agents_store_pg::registry::current(&mut tx, &ver.executor_agent)
        .await
        .map_err(|e| cx.internal(&e.to_string()))?
        .ok_or_else(|| cx.bad("the executor agent is not registered"))?;
    if let Err(e) = definitions::publish(&mut tx, &id, ver.version, &cx.p.subject, agent.version).await {
        let _ = tx.rollback().await;
        return Err(cx.store_err(e, WORKFLOW, Some(id), "publish").await);
    }
    cx.audit(&mut tx, WORKFLOW, &id, "publish", policy, Some(ver.definition_sha256.as_bytes())).await?;
    tx.commit().await.map_err(|e| cx.internal(&e.to_string()))?;
    Ok(Json(json!({"workflow_id": id, "version": ver.version, "status": "published", "certified_by": cx.p.subject,
        "executor_agent": ver.executor_agent, "agent_version": agent.version})))
}

async fn return_version(cx: Cx, Path((id, v)): Path<(String, String)>) -> Result<Json<Value>, ApiError> {
    let mut tx = cx.tx().await?;
    let ver = load_version(&cx, &mut tx, &id, &v).await?;
    reviewer_gate(&cx, &ver, "return").await?;
    let policy = cx.permit_durable(Verb::Approve, &wf_resource(&cx, &ver), "return", &mut tx).await?;
    if let Err(e) = definitions::return_to_draft(&mut tx, &id, ver.version).await {
        let _ = tx.rollback().await;
        return Err(cx.store_err(e, WORKFLOW, Some(id), "return").await);
    }
    cx.audit(&mut tx, WORKFLOW, &id, "return", policy, None).await?;
    tx.commit().await.map_err(|e| cx.internal(&e.to_string()))?;
    Ok(Json(json!({"workflow_id": id, "version": ver.version, "status": "draft"})))
}

async fn retire_workflow(cx: Cx, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    cx.human_only()?;
    let mut tx = cx.tx().await?;
    let ver = visible_workflow(&cx, &mut tx, &id).await?;
    if !cx.p.mfa {
        let _ = tx.rollback().await;
        return Err(cx.deny(WORKFLOW, Some(id), "retire", "mfa_required".into()).await);
    }
    let policy = cx.permit_durable(Verb::Approve, &wf_resource(&cx, &ver), "retire", &mut tx).await?;
    if let Err(e) = definitions::retire(&mut tx, &id).await {
        let _ = tx.rollback().await;
        return Err(cx.store_err(e, WORKFLOW, Some(id), "retire").await);
    }
    cx.audit(&mut tx, WORKFLOW, &id, "retire", policy, None).await?;
    tx.commit().await.map_err(|e| cx.internal(&e.to_string()))?;
    Ok(Json(json!({"workflow_id": id, "status": "retired"})))
}

// ---------------------------------------------------------------- simulate and run

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SimBody {
    #[serde(default)]
    version: Option<i32>,
    /// Manual workflows: the inputs.
    #[serde(default)]
    inputs: Option<Map<String, Value>>,
    /// Event workflows: the trigger references (`object_id`, `event_id`, ...).
    #[serde(default)]
    trigger: Option<Map<String, Value>>,
}

async fn simulate_workflow(cx: Cx, Path(id): Path<String>, body: Bytes) -> Result<Json<Value>, ApiError> {
    cx.human_only()?;
    let b: SimBody = cx.body(&body)?;
    let mut tx = cx.tx().await?;
    let latest = visible_workflow(&cx, &mut tx, &id).await?;
    let ver = match b.version {
        Some(n) => definitions::get(&mut tx, &id, n).await.map_err(|e| cx.internal(&e.to_string()))?.ok_or_else(|| cx.not_found())?,
        None => definitions::published(&mut tx, &id).await.map_err(|e| cx.internal(&e.to_string()))?.unwrap_or(latest),
    };
    cx.permit(Verb::Read, &wf_resource(&cx, &ver), "simulate").await?;
    // Every simulation is logged and audited (committed even though the simulation itself is
    // rolled back), and limited per principal per hour.
    let _ = tx.rollback().await;
    let mut log = cx.tx().await?;
    // Count-then-insert is serialised per principal (F3): a parallel burst cannot exceed the limit.
    axiom_automation_store_pg::runs::admission_lock(&mut log, &format!("sim:{}", cx.p.subject))
        .await
        .map_err(|e| cx.internal(&e.to_string()))?;
    let recent = simulate::recent(&mut log, &cx.p.subject).await.map_err(|e| cx.internal(&e.to_string()))?;
    if recent >= simulate::SIMULATIONS_PER_HOUR {
        let _ = log.rollback().await;
        audit_denial(&cx.st, &cx.p.tenant_context(&cx.rid.0), WORKFLOW, Some(id.clone()), "simulate", "automation:simulation_rate".into())
            .await;
        return Err(ApiError::new(StatusCode::TOO_MANY_REQUESTS, "rate_limited", "too many simulations; try again later", &cx.rid));
    }
    if let Err(e) = simulate::record(&mut log, &id, &cx.p.subject).await {
        let _ = log.rollback().await;
        return Err(cx.store_err(e, WORKFLOW, Some(id), "simulate").await);
    }
    cx.audit(&mut log, WORKFLOW, &id, "simulate", "automation:simulate".into(), None).await?;
    log.commit().await.map_err(|e| cx.internal(&e.to_string()))?;
    let mut tx = cx.tx().await?;
    // An unpublished version is simulated with the executor agent's current registry version.
    let mut ver2 = ver.clone();
    if ver2.agent_version.is_none() {
        let a = axiom_agents_store_pg::registry::current(&mut tx, &ver.executor_agent).await.map_err(|e| cx.internal(&e.to_string()))?;
        ver2.agent_version = a.map(|a| a.version);
    }
    let ctx = match RunContext::load(&mut tx, ver2).await {
        Ok(c) => c,
        Err(e) => {
            let _ = tx.rollback().await;
            return Err(cx.store_err(e, WORKFLOW, Some(id), "simulate").await);
        }
    };
    let kind = ctx.compiled.def.trigger.kind();
    let trigger_ref = match (&ctx.compiled.def.trigger, b.inputs, b.trigger) {
        (Trigger::Manual, Some(inputs), None) => {
            triggers::check_inputs(&ctx, &inputs).map_err(|e| cx.bad(e.to_string()))?;
            json!({"inputs": inputs})
        }
        (Trigger::Manual, _, _) => return Err(cx.bad("a manual workflow is simulated with `inputs`")),
        (_, None, Some(t)) => Value::Object(t),
        (_, _, _) => return Err(cx.bad("an event workflow is simulated with `trigger` references")),
    };
    let sim =
        simulate::simulate(&mut tx, cx.enforcer().policy_for(cx.tenant()), &ctx, &cx.security(), kind, &trigger_ref, Utc::now()).await;
    // A simulation never writes: always roll back.
    let _ = tx.rollback().await;
    match sim {
        Ok(s) => Ok(Json(serde_json::to_value(s).unwrap_or(Value::Null))),
        Err(e) => Err(cx.store_err(e, WORKFLOW, Some(id), "simulate").await),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RunBody {
    #[serde(default)]
    inputs: Map<String, Value>,
}

async fn start_run(cx: Cx, Path(id): Path<String>, headers: HeaderMap, body: Bytes) -> Result<(StatusCode, Json<Value>), ApiError> {
    cx.human_only()?;
    let b: RunBody = cx.body(&body)?;
    let key = match headers.get("idempotency-key").and_then(|v| v.to_str().ok()) {
        Some(k) if (8..=200).contains(&k.len()) && k.chars().all(|c| c.is_ascii_graphic()) => k.to_string(),
        Some(_) => return Err(cx.bad("Idempotency-Key must be 8..=200 printable ASCII characters")),
        None => Uuid::now_v7().to_string(),
    };
    let mut tx = cx.tx().await?;
    visible_workflow(&cx, &mut tx, &id).await?;
    let Some(ver) = definitions::published(&mut tx, &id).await.map_err(|e| cx.internal(&e.to_string()))? else {
        let _ = tx.rollback().await;
        return Err(cx.conflict("the workflow has no published version"));
    };
    let res = labelled(cx.tenant(), WORKFLOW_RUN, Some(id.clone()), &ver.classification, &ver.markings, Some(&cx.p.subject));
    let policy = cx.permit_durable(Verb::Create, &res, "start_run", &mut tx).await?;
    let ctx = match RunContext::load(&mut tx, ver).await {
        Ok(c) => c,
        Err(e) => {
            let _ = tx.rollback().await;
            return Err(cx.store_err(e, WORKFLOW, Some(id), "start_run").await);
        }
    };
    if ctx.compiled.def.trigger != Trigger::Manual {
        let _ = tx.rollback().await;
        return Err(cx.conflict("only manual workflows are started through this route"));
    }
    triggers::check_inputs(&ctx, &b.inputs).map_err(|e| cx.bad(e.to_string()))?;
    // The CALLER must see every object input too: a run cannot be used to probe objects the
    // workflow's principal can see but the caller cannot (hidden == missing).
    let sec = cx.security();
    for d in ctx.compiled.def.inputs.iter().filter(|d| d.input_type == InputType::ObjectRef) {
        if let Some(oid) = b.inputs.get(&d.name).and_then(Value::as_str).and_then(|s| Uuid::parse_str(s).ok()) {
            let (_, recs) = load_objects(&mut tx, &sec, &[oid], false).await.map_err(|e| cx.internal(&e.to_string()))?;
            if recs.get(&oid).is_none_or(|o| Some(&o.object_type) != d.object_type.as_ref()) {
                let _ = tx.rollback().await;
                return Err(cx.not_found());
            }
        }
    }
    let manual_key = format!("{}:{key}", cx.p.subject);
    let occ = Occurrence {
        kind: "manual".into(),
        key: trigger_key(&TriggerOccurrence::Manual { key: &manual_key }),
        trigger_ref: json!({"inputs": b.inputs}),
        started_by: cx.p.subject.clone(),
    };
    // Gating and the condition are evaluated by the worker: the answer is 202 whatever the data
    // says (the outcome is visible later only to readers whose view covers the principal's).
    let outcome = match triggers::start_manual(&mut tx, cx.enforcer().policy_for(cx.tenant()), &ctx, &occ, &sec, Utc::now()).await {
        Ok(o) => o,
        Err(e) => {
            let _ = tx.rollback().await;
            return Err(cx.store_err(e, WORKFLOW_RUN, Some(id), "start_run").await);
        }
    };
    let body = match outcome {
        StartOutcome::Created(r) => {
            cx.audit(&mut tx, WORKFLOW_RUN, &r.to_string(), "start", policy, None).await?;
            json!({"run_id": r, "status": "accepted"})
        }
        StartOutcome::Duplicate(r) => json!({"run_id": r, "status": "accepted"}),
        StartOutcome::KeyReused(_) => {
            let _ = tx.rollback().await;
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "idempotency_key_reused",
                "this Idempotency-Key was used with a different request body",
                &cx.rid,
            ));
        }
        StartOutcome::OwnerStale(st) if st == axiom_automation_store_pg::context::OwnerState::Disabled => {
            tx.commit().await.map_err(|e| cx.internal(&e.to_string()))?;
            return Err(ApiError::new(StatusCode::CONFLICT, "owner_disabled", "the workflow's owner is disabled or offboarded", &cx.rid));
        }
        StartOutcome::OwnerStale(st) => {
            tx.commit().await.map_err(|e| cx.internal(&e.to_string()))?;
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "owner_attestation_required",
                format!("the workflow's owner must re-attest before it runs ({})", st.reason()),
                &cx.rid,
            ));
        }
        StartOutcome::Hidden | StartOutcome::ConditionFalse => {
            let _ = tx.rollback().await;
            return Err(cx.internal("unexpected start outcome"));
        }
        StartOutcome::Killed => {
            tx.commit().await.map_err(|e| cx.internal(&e.to_string()))?;
            return Err(ApiError::new(StatusCode::CONFLICT, "workflow_stopped", "the workflow is stopped by its kill switch", &cx.rid));
        }
        StartOutcome::Throttled => {
            tx.commit().await.map_err(|e| cx.internal(&e.to_string()))?;
            return Err(ApiError::new(StatusCode::TOO_MANY_REQUESTS, "rate_limited", "the workflow's run limit is reached", &cx.rid));
        }
    };
    tx.commit().await.map_err(|e| cx.internal(&e.to_string()))?;
    Ok((StatusCode::ACCEPTED, Json(body)))
}

/// The owner re-attests their authority (fresh token, MFA): runs and triggers use the owner's
/// rights only while the attestation is younger than the maximum age.
async fn attest_owner(cx: Cx, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    cx.human_only()?;
    let mut tx = cx.tx().await?;
    let v = visible_workflow(&cx, &mut tx, &id).await?;
    if v.owner_id != cx.p.subject {
        let _ = tx.rollback().await;
        return Err(cx.deny(WORKFLOW, Some(id), "attest", "not_owner".into()).await);
    }
    if !cx.p.mfa {
        let _ = tx.rollback().await;
        return Err(cx.deny(WORKFLOW, Some(id), "attest", "mfa_required".into()).await);
    }
    let policy = cx.permit_durable(Verb::Update, &wf_resource(&cx, &v), "attest", &mut tx).await?;
    let at = match definitions::attest(&mut tx, &id, &cx.snapshot()).await {
        Ok(at) => at,
        Err(e) => {
            let _ = tx.rollback().await;
            return Err(cx.store_err(e, WORKFLOW, Some(id), "attest").await);
        }
    };
    cx.audit(&mut tx, WORKFLOW, &id, "owner_attest", policy, None).await?;
    tx.commit().await.map_err(|e| cx.internal(&e.to_string()))?;
    Ok(Json(json!({"workflow_id": id, "attested_at": at, "expires_at": at + chrono::Duration::hours(OWNER_ATTESTATION_MAX_AGE_HOURS)})))
}

// ---------------------------------------------------------------- runs

/// How the caller may see a run: the workflow must be visible, and the caller is its owner, the
/// run's initiator, or a run reviewer. `None` = invisible (404).
async fn run_visible(cx: &Cx, tx: &mut TenantTx, r: &RunRow) -> Result<Option<StoredVersion>, ApiError> {
    let Some(v) = definitions::get(tx, &r.workflow_id, r.version).await.map_err(|e| cx.internal(&e.to_string()))? else { return Ok(None) };
    if !cx.allowed(Verb::Read, &wf_resource(cx, &v)) || !cx.allowed(Verb::Read, &run_resource(cx, r)) {
        return Ok(None);
    }
    let me = &cx.p.subject;
    let ok = v.owner_id == *me || r.started_by == *me || cx.allowed(Verb::Approve, &run_resource(cx, r));
    Ok(ok.then_some(v))
}

/// Whether the caller sees a run only as its starter, with a view that did not cover the workflow
/// principal's when the run started: then its outcome (status, steps, errors) is withheld, since
/// it could reveal data the caller cannot see.
fn outcome_withheld(cx: &Cx, v: &StoredVersion, r: &RunRow) -> bool {
    !r.starter_view_covers && v.owner_id != cx.p.subject && !cx.allowed(Verb::Approve, &run_resource(cx, r))
}

fn run_json(r: &RunRow, steps: &[runs::StepRow], withheld: bool) -> Value {
    if withheld {
        return json!({
            "id": r.id, "workflow": r.workflow_id, "workflow_version": r.version.to_string(), "status": "accepted",
            "trigger_kind": r.trigger_kind, "started_by": r.started_by, "created_at": r.created_at, "correlation_id": r.correlation_id,
            "classification": r.classification, "markings": r.markings, "steps": [],
            "outcome_withheld": "the run's outcome depends on data you cannot see"
        });
    }
    json!({
        "id": r.id, "workflow": r.workflow_id, "workflow_version": r.version.to_string(), "status": r.status.as_str(),
        "trigger_kind": r.trigger_kind, "started_by": r.started_by, "started_at": r.started_at, "created_at": r.created_at,
        "finished_at": r.finished_at, "correlation_id": r.correlation_id, "current_step": r.current_step, "outcome": r.outcome,
        "error": r.error, "classification": r.classification, "markings": r.markings,
        "steps": steps.iter().map(|s| json!({"name": s.name, "kind": s.kind, "status": s.status.contract(), "detail_status": s.status.as_str(),
            "started_at": s.started_at, "finished_at": s.finished_at, "draft_id": s.draft_id, "approval_id": s.approval_id,
            "error": s.error})).collect::<Vec<_>>()
    })
}

#[derive(Debug, Deserialize)]
struct RunQuery {
    workflow: Option<String>,
    status: Option<String>,
}

async fn list_runs(cx: Cx, Query(q): Query<RunQuery>) -> Result<Json<Value>, ApiError> {
    let status = match q.status.as_deref() {
        Some(s) => Some(RunStatus::parse(s).ok_or_else(|| cx.bad("unknown status"))?),
        None => None,
    };
    cx.permit(Verb::List, &labelled(cx.tenant(), WORKFLOW_RUN, None, "internal", &[], None), "list").await?;
    let mut tx = cx.tx().await?;
    let rows = runs::list(&mut tx, q.workflow.as_deref(), status, 500).await.map_err(|e| cx.internal(&e.to_string()))?;
    let mut items = vec![];
    for r in &rows {
        if let Some(v) = run_visible(&cx, &mut tx, r).await? {
            let withheld = outcome_withheld(&cx, &v, r);
            // A status filter must not select withheld runs by their hidden status.
            if withheld && status.is_some() {
                continue;
            }
            items.push(run_json(r, &[], withheld));
        }
    }
    let _ = tx.rollback().await;
    Ok(Json(json!({"items": items})))
}

async fn get_run(cx: Cx, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    let id = cx.uuid(&id)?;
    let mut tx = cx.tx().await?;
    let r = runs::get(&mut tx, id, false).await.map_err(|e| cx.internal(&e.to_string()))?.ok_or_else(|| cx.not_found())?;
    let Some(v) = run_visible(&cx, &mut tx, &r).await? else {
        let _ = tx.rollback().await;
        return Err(cx.not_found());
    };
    let steps = runs::steps(&mut tx, id).await.map_err(|e| cx.internal(&e.to_string()))?;
    let _ = tx.rollback().await;
    Ok(Json(run_json(&r, &steps, outcome_withheld(&cx, &v, &r))))
}

async fn cancel_run(cx: Cx, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    cx.human_only()?;
    let id = cx.uuid(&id)?;
    let mut pre = cx.tx().await?;
    let r = runs::get(&mut pre, id, false).await.map_err(|e| cx.internal(&e.to_string()))?.ok_or_else(|| cx.not_found())?;
    let Some(v) = run_visible(&cx, &mut pre, &r).await? else {
        let _ = pre.rollback().await;
        return Err(cx.not_found());
    };
    let _ = pre.rollback().await;
    let party = v.owner_id == cx.p.subject || r.started_by == cx.p.subject;
    let admin = cx.p.mfa && cx.allowed(Verb::Administer, &wf_resource(&cx, &v));
    if !party && !admin {
        return Err(cx.deny(WORKFLOW_RUN, Some(id.to_string()), "cancel", "not_owner_or_initiator".into()).await);
    }
    // An administrator (Administer decided above, MFA) cancels with automation.administer bound:
    // the approval guard lets only the system, the owner, the starter or such an admin cancel.
    let mut tx = if party { cx.tx().await? } else { cx.tx_with(&[ADMINISTER_CAPABILITY]).await? };
    let r = runs::get(&mut tx, id, true).await.map_err(|e| cx.internal(&e.to_string()))?.ok_or_else(|| cx.not_found())?;
    let policy = cx.permit_durable(Verb::Update, &run_resource(&cx, &r), "cancel", &mut tx).await?;
    if r.status.is_terminal() || r.status == RunStatus::Compensating {
        let _ = tx.rollback().await;
        return Err(cx.conflict(format!("a {} run cannot be cancelled", r.status.as_str())));
    }
    let res = async {
        runs::close_run_approvals(&mut tx, id, "cancelled").await?;
        runs::set_status(&mut tx, id, RunStatus::Cancelled, None, Some("cancelled"), None).await?;
        queue::wake(&mut tx, id).await
    }
    .await;
    if let Err(e) = res {
        let _ = tx.rollback().await;
        return Err(cx.store_err(e, WORKFLOW_RUN, Some(id.to_string()), "cancel").await);
    }
    cx.audit(&mut tx, WORKFLOW_RUN, &id.to_string(), "cancel", policy, None).await?;
    let steps = runs::steps(&mut tx, id).await.map_err(|e| cx.internal(&e.to_string()))?;
    let r2 = runs::get(&mut tx, id, false).await.map_err(|e| cx.internal(&e.to_string()))?.ok_or_else(|| cx.not_found())?;
    tx.commit().await.map_err(|e| cx.internal(&e.to_string()))?;
    let open: Vec<Value> =
        steps.iter().filter(|s| s.draft_id.is_some() && s.status.as_str() == "waiting_for_approval").map(|s| json!(s.draft_id)).collect();
    let mut out = run_json(&r2, &steps, outcome_withheld(&cx, &v, &r2));
    out["open_drafts"] = json!(if outcome_withheld(&cx, &v, &r2) { vec![] } else { open });
    Ok(Json(out))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReasonBody {
    reason: String,
}

async fn compensate_run(cx: Cx, Path(id): Path<String>, body: Bytes) -> Result<Json<Value>, ApiError> {
    cx.human_only()?;
    let id = cx.uuid(&id)?;
    let b: ReasonBody = cx.body(&body)?;
    if b.reason.trim().is_empty() || b.reason.len() > 2000 {
        return Err(cx.bad("reason must be 1..=2000 bytes"));
    }
    let mut tx = cx.tx().await?;
    let r = runs::get(&mut tx, id, false).await.map_err(|e| cx.internal(&e.to_string()))?.ok_or_else(|| cx.not_found())?;
    let Some(v) = run_visible(&cx, &mut tx, &r).await? else {
        let _ = tx.rollback().await;
        return Err(cx.not_found());
    };
    if !cx.p.mfa {
        let _ = tx.rollback().await;
        return Err(cx.deny(WORKFLOW_RUN, Some(id.to_string()), "compensate", "mfa_required".into()).await);
    }
    if v.owner_id == cx.p.subject {
        let _ = tx.rollback().await;
        return Err(cx.deny(WORKFLOW_RUN, Some(id.to_string()), "compensate", "owner_cannot_compensate".into()).await);
    }
    let policy = cx.permit_durable(Verb::Approve, &run_resource(&cx, &r), "compensate", &mut tx).await?;
    let done = match compensate::compensate_run(&mut tx, &cx.enforcer().policy_for(cx.tenant()), &cx.subject(), id, Utc::now()).await {
        Ok(d) => d,
        Err(e) => {
            let _ = tx.rollback().await;
            return Err(cx.store_err(e, WORKFLOW_RUN, Some(id.to_string()), "compensate").await);
        }
    };
    cx.audit(&mut tx, WORKFLOW_RUN, &id.to_string(), "compensate_requested", policy, Some(b.reason.as_bytes())).await?;
    tx.commit().await.map_err(|e| cx.internal(&e.to_string()))?;
    Ok(Json(json!({"run_id": id, "status": "compensated", "compensated_drafts": done})))
}

// ---------------------------------------------------------------- approvals and notifications

async fn approval_visible(cx: &Cx, tx: &mut TenantTx, a: &ApprovalRow) -> Result<bool, ApiError> {
    let Some(r) = runs::get(tx, a.run_id, false).await.map_err(|e| cx.internal(&e.to_string()))? else { return Ok(false) };
    let Some(v) = definitions::get(tx, &r.workflow_id, r.version).await.map_err(|e| cx.internal(&e.to_string()))? else { return Ok(false) };
    Ok(cx.allowed(Verb::Read, &wf_resource(cx, &v))
        && cx.allowed(Verb::Approve, &approval_resource(cx, a))
        && !a.excluded.contains(&cx.p.subject))
}

async fn list_approvals(cx: Cx) -> Result<Json<Value>, ApiError> {
    cx.permit(Verb::List, &labelled(cx.tenant(), WORKFLOW_APPROVAL, None, "internal", &[], None), "list").await?;
    let mut tx = cx.tx().await?;
    let rows = runs::approvals(&mut tx, Some("pending"), 500).await.map_err(|e| cx.internal(&e.to_string()))?;
    let mut items = vec![];
    for a in &rows {
        if approval_visible(&cx, &mut tx, a).await? {
            items.push(json!({"id": a.id, "run_id": a.run_id, "workflow_id": a.workflow_id, "step": a.step_name, "summary": a.summary,
                "status": a.status, "expires_at": a.expires_at, "created_at": a.created_at}));
        }
    }
    let _ = tx.rollback().await;
    Ok(Json(json!({"items": items})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DecisionBody {
    decision: String,
    #[serde(default)]
    comment: Option<String>,
}

/// Decide an approval step: a human, MFA, Approve on the approval, never the workflow owner or
/// the run's initiator (also enforced by the database guard).
async fn decide_approval(cx: Cx, Path(id): Path<String>, body: Bytes) -> Result<Json<Value>, ApiError> {
    cx.human_only()?;
    let id = cx.uuid(&id)?;
    let b: DecisionBody = cx.body(&body)?;
    let approve = match b.decision.as_str() {
        "approve" => true,
        "reject" => false,
        _ => return Err(cx.bad("decision must be approve or reject")),
    };
    if b.comment.as_ref().is_some_and(|c| c.len() > 2000) {
        return Err(cx.bad("comment must be at most 2000 bytes"));
    }
    let mut pre = cx.tx().await?;
    let a = runs::approval(&mut pre, id, false).await.map_err(|e| cx.internal(&e.to_string()))?.ok_or_else(|| cx.not_found())?;
    let r = runs::get(&mut pre, a.run_id, false).await.map_err(|e| cx.internal(&e.to_string()))?.ok_or_else(|| cx.not_found())?;
    let v = definitions::get(&mut pre, &r.workflow_id, r.version)
        .await
        .map_err(|e| cx.internal(&e.to_string()))?
        .ok_or_else(|| cx.not_found())?;
    let _ = pre.rollback().await;
    // Visibility first (hidden == missing), then the self-approval and MFA refusals.
    if !cx.allowed(Verb::Read, &wf_resource(&cx, &v)) || !cx.allowed(Verb::Read, &approval_resource(&cx, &a)) {
        return Err(cx.not_found());
    }
    if a.excluded.contains(&cx.p.subject) {
        return Err(cx.deny(WORKFLOW_APPROVAL, Some(id.to_string()), "decide", "self_approval".into()).await);
    }
    if !cx.p.mfa {
        return Err(cx.deny(WORKFLOW_APPROVAL, Some(id.to_string()), "decide", "mfa_required".into()).await);
    }
    if !cx.allowed(Verb::Approve, &approval_resource(&cx, &a)) {
        return Err(cx.deny(WORKFLOW_APPROVAL, Some(id.to_string()), "decide", "approve_not_permitted".into()).await);
    }
    let mut tx = cx.tx_with(&[APPROVE_CAPABILITY]).await?;
    let policy = cx.permit_durable(Verb::Approve, &approval_resource(&cx, &a), "decide", &mut tx).await?;
    let res = async {
        runs::decide_approval(&mut tx, id, approve, &cx.p.subject, b.comment.as_deref()).await?;
        queue::wake(&mut tx, a.run_id).await
    }
    .await;
    if let Err(e) = res {
        let _ = tx.rollback().await;
        return Err(cx.store_err(e, WORKFLOW_APPROVAL, Some(id.to_string()), "decide").await);
    }
    cx.audit(&mut tx, WORKFLOW_APPROVAL, &id.to_string(), if approve { "approve" } else { "reject" }, policy, None).await?;
    tx.commit().await.map_err(|e| cx.internal(&e.to_string()))?;
    Ok(Json(json!({"id": id, "run_id": a.run_id, "status": if approve { "approved" } else { "rejected" }, "decided_by": cx.p.subject})))
}

async fn list_notifications(cx: Cx) -> Result<Json<Value>, ApiError> {
    let mut tx = cx.tx().await?;
    let rows = runs::notifications_for(&mut tx, &cx.p.subject, 200).await.map_err(|e| cx.internal(&e.to_string()))?;
    let _ = tx.rollback().await;
    // A notification carries its workflow's labels; one the caller can no longer read is dropped.
    let items: Vec<Value> = rows
        .iter()
        .filter(|n| {
            cx.allowed(Verb::Read, &labelled(cx.tenant(), WORKFLOW, Some(n.workflow_id.clone()), &n.classification, &n.markings, None))
        })
        .map(|n| {
            json!({"id": n.id, "run_id": n.run_id, "workflow_id": n.workflow_id, "step": n.step_name, "message": n.message,
            "created_at": n.created_at, "channel": "in_app"})
        })
        .collect();
    Ok(Json(json!({"items": items})))
}

// ---------------------------------------------------------------- kill switches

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
    let res = if scope == kill::ALL_WORKFLOWS {
        labelled(cx.tenant(), WORKFLOW, Some(scope.clone()), "restricted", &[], None)
    } else {
        let mut pre = cx.tx().await?;
        let v = visible_workflow(&cx, &mut pre, &scope).await?;
        let _ = pre.rollback().await;
        wf_resource(&cx, &v)
    };
    if !cx.p.mfa || !cx.allowed(Verb::Administer, &res) {
        return Err(cx.deny(WORKFLOW, Some(scope), "kill_switch", "administer_not_permitted".into()).await);
    }
    // Administer decided before a transaction carrying automation.administer is opened.
    let mut tx = cx.tx_with(&[ADMINISTER_CAPABILITY]).await?;
    let policy = cx.permit_durable(Verb::Administer, &res, "kill_switch", &mut tx).await?;
    if let Err(e) = kill::set(&mut tx, &scope, b.engaged, &b.reason, &cx.p.subject).await {
        let _ = tx.rollback().await;
        return Err(cx.store_err(e, WORKFLOW, Some(scope), "kill_switch").await);
    }
    let action = if b.engaged { "kill_switch_engage" } else { "kill_switch_release" };
    cx.audit(&mut tx, WORKFLOW, &scope, action, policy, Some(b.reason.as_bytes())).await?;
    tx.commit().await.map_err(|e| cx.internal(&e.to_string()))?;
    Ok(Json(json!({"scope": scope, "engaged": b.engaged})))
}

async fn workflow_kill_switch(cx: Cx, Path(id): Path<String>, body: Bytes) -> Result<Json<Value>, ApiError> {
    set_kill(cx, id, body).await
}

async fn tenant_kill_switch(cx: Cx, body: Bytes) -> Result<Json<Value>, ApiError> {
    set_kill(cx, kill::ALL_WORKFLOWS.to_string(), body).await
}
