//! M7b routes, mounted under `/api/v1/reconcile` (and the `/v1` alias): reconciliation rules,
//! runs and findings, fix proposals (M5 drafts), discovery sources / drift / feed, and dry-run
//! migration plans. Every route:
//!
//! * rejects a tenant header naming another tenant (403, audited);
//! * authorises with the central enforcer (denials audited, 403 problem+json);
//! * treats a rule, run, finding, source or plan the caller may not see exactly like a missing one
//!   (404, same body);
//! * reads records only as the caller may see them (hidden == missing) and shows a stored run to
//!   anyone but its starter only when the reader can see every record it compared;
//! * writes in one tenant transaction bound to the caller, with an audit event.
//!
//! Nothing here writes ontology objects or any external system: a fix is an M5 draft that a
//! different MFA human approves through `/api/v1/agents/drafts/{id}/decision`, and migration
//! plans are dry runs (execution does not exist; the connector write gate is compiled out).

use std::collections::{BTreeMap, BTreeSet};

use axiom_agents::definition::HumanSnapshot;
use axiom_agents_store_pg::exec::published;
use axiom_audit::{AuditEvent, Decision as AuditDecision, Outcome, append};
use axiom_authorization::resource_types::ENTITY;
use axiom_catalog::security::ASSET_RESOURCE;
use axiom_authorization::{Action, Classification, Denied, Resource, Subject, SubjectKind, Verb, authorize, valid_marking};
use axiom_identity::Principal;
use axiom_ontology::model::OntologyDefinition;
use axiom_ontology::security::SecurityContext;
use axiom_reconcile::discovery::{MAX_INTERVAL_SECONDS, MIN_INTERVAL_SECONDS};
use axiom_reconcile::engine::reconcile as run_engine;
use axiom_reconcile::migration::{MAX_ROWS, MAX_SPEC_BYTES, MigrationSpec, dry_run, normalize_key};
use axiom_reconcile::policy::{DISCOVERY_SOURCE, MIGRATION_PLAN, RECONCILE_RULE, RECONCILE_RUN};
use axiom_reconcile::rule::ReconcileRule;
use axiom_reconcile_store_pg::discovery::{self as dstore, NewSource, SourceRow};
use axiom_reconcile_store_pg::rules::{self, RuleRow};
use axiom_reconcile_store_pg::runs::{self, RunRow};
use axiom_reconcile_store_pg::{StoreError, fix, migrations, records};
use axiom_tenancy::TenantTx;
use axum::body::Bytes;
use axum::extract::{FromRequestParts, Path};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::{ApiError, AppState, Authenticated, RequestId, audit_denial, bound_principal, check_tenant_header, req_ctx, subject_for};

pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/reconcile/rules", get(list_rules).post(create_rule))
        .route("/v1/reconcile/rules/{id}", get(get_rule))
        .route("/v1/reconcile/rules/{id}/versions", post(create_version))
        .route("/v1/reconcile/rules/{id}/editors", post(grant_editor))
        .route("/v1/reconcile/rules/{id}/runs", get(list_runs).post(start_run))
        .route("/v1/reconcile/runs/{id}", get(get_run))
        .route("/v1/reconcile/runs/{id}/findings", get(run_findings))
        .route("/v1/reconcile/findings/{id}/propose-fix", post(propose_fix))
        .route("/v1/reconcile/discovery/sources", get(list_sources).post(create_source))
        .route("/v1/reconcile/discovery/sources/{name}", get(get_source).put(update_source))
        .route("/v1/reconcile/discovery/sources/{name}/drift", get(source_drift))
        .route("/v1/reconcile/discovery/feed", get(drift_feed))
        .route("/v1/reconcile/migrations/plans", post(create_plan))
        .route("/v1/reconcile/migrations/plans/{id}", get(get_plan))
}

struct Cx {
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
            audit_denial(st, &p.tenant_context(&rid.0), area_of(parts.uri.path()), None, "access", "tenant_mismatch".into()).await;
            return Err(e);
        }
        Ok(Cx { st: st.clone(), rid, p })
    }
}

/// The resource type a route is about (for denials raised before the handler runs).
fn area_of(path: &str) -> &'static str {
    if path.contains("/reconcile/discovery/") {
        DISCOVERY_SOURCE
    } else if path.contains("/reconcile/migrations/") {
        MIGRATION_PLAN
    } else if path.contains("/reconcile/runs/") || path.contains("/reconcile/findings/") || path.ends_with("/runs") {
        RECONCILE_RUN
    } else {
        RECONCILE_RULE
    }
}

fn labelled(tenant: Uuid, rtype: &str, id: Option<String>, class: Classification, markings: &[String], owner: Option<&str>) -> Resource {
    Resource {
        tenant_id: tenant,
        resource_type: rtype.into(),
        id,
        owner: owner.map(str::to_string),
        classification: class,
        attributes: BTreeMap::new(),
        fields: BTreeSet::new(),
    }
    .with_markings(markings.iter().cloned())
}

impl Cx {
    fn tenant(&self) -> Uuid {
        self.p.tenant_id.as_uuid()
    }
    fn subject(&self) -> Subject {
        subject_for(&self.p)
    }
    async fn tx(&self) -> Result<TenantTx, ApiError> {
        self.st
            .inner
            .tdb
            .begin_as(&self.p.tenant_context(&self.rid.0), &bound_principal(&self.p))
            .await
            .map_err(|e| self.internal(&e.to_string()))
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
    fn uuid(&self, s: &str) -> Result<Uuid, ApiError> {
        Uuid::parse_str(s).map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid_id", "id must be a UUID", &self.rid))
    }
    async fn deny(&self, rtype: &str, id: Option<String>, action: &str, policy: String) -> ApiError {
        audit_denial(&self.st, &self.p.tenant_context(&self.rid.0), rtype, id, action, policy).await;
        ApiError::new(StatusCode::FORBIDDEN, "forbidden", "not authorised for this operation", &self.rid)
    }
    async fn store_err(&self, e: StoreError, rtype: &str, id: Option<String>, action: &str) -> ApiError {
        match e {
            StoreError::NotFound => self.not_found(),
            StoreError::Conflict(m) => self.conflict(m),
            StoreError::Invalid(m) => self.bad(m),
            StoreError::Forbidden(m) => {
                self.deny(rtype, id, action, format!("reconcile:{}", m.chars().take(120).collect::<String>())).await
            }
            StoreError::Corrupt(m) | StoreError::Database(m) => self.internal(&m),
        }
    }
    fn allowed(&self, verb: Verb, res: &Resource) -> bool {
        let policy = self.st.enforcer().policy_for(self.tenant());
        authorize(&policy, &self.subject(), &Action::new(verb, &res.resource_type), res, &req_ctx()).allowed
    }
    /// Check + redeem a permit (denial audited, 403).
    async fn permit(&self, verb: Verb, res: &Resource, action: &str) -> Result<String, ApiError> {
        let s = self.subject();
        let a = Action::new(verb, &res.resource_type);
        let c = req_ctx();
        match self.st.enforcer().check(&s, &a, res, &c) {
            Ok(p) => {
                let policy = p.decision().policy_ref();
                self.st.enforcer().redeem(p, &s, &a, res, &c).map_err(|e| self.internal(&e.to_string()))?;
                Ok(policy)
            }
            Err(Denied(d)) => Err(self.deny(&res.resource_type, res.id.clone(), action, d.policy_ref()).await),
        }
    }
    /// Check + redeem a permit in the durable ledger inside `tx` (mutations).
    async fn permit_durable(&self, verb: Verb, res: &Resource, action: &str, tx: &mut TenantTx) -> Result<String, ApiError> {
        let s = self.subject();
        let a = Action::new(verb, &res.resource_type);
        let c = req_ctx();
        let p = match self.st.enforcer().check_durable(&s, &a, res, &c, tx).await {
            Ok(p) => p,
            Err(Denied(d)) => return Err(self.deny(&res.resource_type, res.id.clone(), action, d.policy_ref()).await),
        };
        let policy = p.decision().policy_ref();
        let auth = self.st.enforcer().redeem_durable(p, &s, &a, res, &c, tx).await.map_err(|e| self.internal(&e.to_string()))?;
        if verb.is_mutating() && auth.ensure_may_commit().is_err() {
            return Err(self.deny(&res.resource_type, res.id.clone(), action, "dry_run_only".into()).await);
        }
        Ok(policy)
    }
    /// A list route needs the List verb on its resource type (denial audited, 403); items are then
    /// filtered by Read on each one.
    async fn list_permit(&self, rtype: &str) -> Result<String, ApiError> {
        self.permit(Verb::List, &labelled(self.tenant(), rtype, None, Classification::Public, &[], None), "list").await
    }
    async fn human_only(&self, rtype: &str, action: &str) -> Result<(), ApiError> {
        if self.subject().kind != SubjectKind::Human {
            return Err(self.deny(rtype, None, action, "reconcile:human_only".into()).await);
        }
        Ok(())
    }
    fn security(&self) -> SecurityContext {
        let s = self.subject();
        let m = s.markings();
        SecurityContext::new(s, self.st.enforcer().policy_for(self.tenant()), m)
    }
    fn snapshot(&self) -> HumanSnapshot {
        let groups: BTreeSet<String> =
            self.p.groups.iter().filter_map(|g| g.rsplit('/').next()).filter(|g| !g.is_empty()).map(str::to_string).collect();
        HumanSnapshot::from_subject(&self.subject(), groups)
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
        append(tx, &ev).await.map(|_| ()).map_err(|e| self.internal(&e.to_string()))
    }
    async fn commit(&self, tx: TenantTx) -> Result<(), ApiError> {
        tx.commit().await.map_err(|e| self.internal(&e.to_string()))
    }
    async fn onto(&self, tx: &mut TenantTx) -> Option<OntologyDefinition> {
        published(tx).await.ok().map(|(_, d)| d)
    }
    /// Whether the caller can see BOTH sides of a rule: read on the rule (labels = union of the
    /// sides) and read on entities at the rule's classification with every side marking.
    fn sees_both_sides(&self, r: &RuleRow) -> bool {
        let rule = labelled(self.tenant(), RECONCILE_RULE, Some(r.rule_id.clone()), r.classification, &r.markings, None);
        let ent = labelled(self.tenant(), ENTITY, None, r.classification, &r.markings, None);
        self.allowed(Verb::Read, &rule) && self.allowed(Verb::Read, &ent)
    }
    async fn visible_rule(&self, tx: &mut TenantTx, id: &str) -> Result<RuleRow, ApiError> {
        match rules::latest(tx, id).await {
            Ok(Some(r)) if self.sees_both_sides(&r) => Ok(r),
            Ok(_) => Err(self.not_found()),
            Err(e) => Err(self.internal(&e.to_string())),
        }
    }
    /// A run the caller may see: the starter, or a reader of both sides who can see every record
    /// the run compared with none of the rule's fields redacted.
    async fn visible_run(&self, tx: &mut TenantTx, id: Uuid) -> Result<(RunRow, RuleRow), ApiError> {
        let run = runs::get(tx, id).await.map_err(|e| self.internal(&e.to_string()))?.ok_or_else(|| self.not_found())?;
        let rule = rules::version(tx, &run.rule_id, run.rule_version)
            .await
            .map_err(|e| self.internal(&e.to_string()))?
            .ok_or_else(|| self.not_found())?;
        let res =
            labelled(self.tenant(), RECONCILE_RUN, Some(run.id.to_string()), run.classification, &run.markings, Some(&run.started_by));
        if !self.sees_both_sides(&rule) || !self.allowed(Verb::Read, &res) {
            return Err(self.not_found());
        }
        if run.started_by != self.p.subject {
            let def = self.onto(tx).await;
            let fields: BTreeSet<String> = rule.definition.left_fields().union(&rule.definition.right_fields()).cloned().collect();
            let ok = records::covers(tx, &self.security(), def.as_ref(), &run.input_entities, &fields)
                .await
                .map_err(|e| self.internal(&e.to_string()))?;
            if !ok {
                return Err(self.not_found());
            }
        }
        Ok((run, rule))
    }
}

fn rule_json(r: &RuleRow) -> Value {
    json!({"rule_id": r.rule_id, "version": r.version, "definition": r.definition, "definition_sha256": r.definition_sha256,
           "classification": r.classification, "markings": r.markings, "created_by": r.created_by, "created_at": r.created_at})
}

fn run_json(r: &RunRow, findings: usize) -> Value {
    json!({"run_id": r.id, "rule_id": r.rule_id, "rule_version": r.rule_version, "started_by": r.started_by, "started_at": r.started_at,
           "classification": r.classification, "markings": r.markings, "counts": runs::counts_of(r), "findings_count": findings,
           "label": "FACT", "as_seen_by": "starter"})
}

async fn list_rules(cx: Cx) -> Result<Json<Value>, ApiError> {
    let policy = cx.list_permit(RECONCILE_RULE).await?;
    let mut tx = cx.tx().await?;
    let all = rules::list(&mut tx).await.map_err(|e| cx.internal(&e.to_string()))?;
    let items: Vec<Value> = all.iter().filter(|r| cx.sees_both_sides(r)).map(rule_json).collect();
    cx.audit(&mut tx, RECONCILE_RULE, "*", "list", policy, None).await?;
    cx.commit(tx).await?;
    Ok(Json(json!({"items": items})))
}

/// Create a NEW rule. Its id is generated by the server (the requested id is kept as a readable
/// prefix plus 64 random bits), so creating never collides with, and never reveals, a rule the
/// caller cannot see. A change to an existing rule is `POST /rules/{id}/versions`.
async fn create_rule(cx: Cx, body: Bytes) -> Result<(StatusCode, Json<Value>), ApiError> {
    cx.human_only(RECONCILE_RULE, "create").await?;
    let src = std::str::from_utf8(&body).map_err(|_| cx.bad("body must be UTF-8 JSON or YAML"))?;
    let mut rule = ReconcileRule::parse(src).map_err(|e| cx.bad(e))?;
    rule.id = rules::new_rule_id(&rule.id);
    write_rule(cx, rule, None).await
}

/// Add the next version of an existing rule: only the author of its latest version, or a person
/// that author granted edits on it (the database enforces the same). A rule the caller cannot see
/// is the same 404 as a missing one; the body's `id` is replaced by the path id.
async fn create_version(cx: Cx, Path(id): Path<String>, body: Bytes) -> Result<(StatusCode, Json<Value>), ApiError> {
    cx.human_only(RECONCILE_RULE, "create_version").await?;
    let src = std::str::from_utf8(&body).map_err(|_| cx.bad("body must be UTF-8 JSON or YAML"))?;
    let mut rule = ReconcileRule::parse(src).map_err(|e| cx.bad(e))?;
    rule.id = id.clone();
    write_rule(cx, rule, Some(id)).await
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EditorBody {
    principal: String,
}

/// The author of a rule's latest version lets another person add its next version.
async fn grant_editor(cx: Cx, Path(id): Path<String>, body: Bytes) -> Result<(StatusCode, Json<Value>), ApiError> {
    cx.human_only(RECONCILE_RULE, "grant_editor").await?;
    let b: EditorBody = serde_json::from_slice(&body).map_err(|e| cx.bad(format!("invalid body: {e}")))?;
    if b.principal.is_empty() || b.principal.len() > 256 || b.principal == cx.p.subject {
        return Err(cx.bad("principal must be another person's id (1..=256 characters)"));
    }
    let mut tx = cx.tx().await?;
    let latest = cx.visible_rule(&mut tx, &id).await?;
    if latest.created_by != cx.p.subject {
        let _ = tx.rollback().await;
        return Err(cx.deny(RECONCILE_RULE, Some(id), "grant_editor", "reconcile:not_latest_author".into()).await);
    }
    let res = labelled(cx.tenant(), RECONCILE_RULE, Some(id.clone()), latest.classification, &latest.markings, Some(&cx.p.subject));
    let policy = cx.permit_durable(Verb::Create, &res, "grant_editor", &mut tx).await?;
    if let Err(e) = rules::grant_editor(&mut tx, &id, latest.version, &b.principal, &cx.p.subject).await {
        let _ = tx.rollback().await;
        return Err(cx.store_err(e, RECONCILE_RULE, Some(id), "grant_editor").await);
    }
    cx.audit(&mut tx, RECONCILE_RULE, &format!("{id}@{}", latest.version), "grant_editor", policy, Some(b.principal.as_bytes())).await?;
    cx.commit(tx).await?;
    Ok((StatusCode::CREATED, Json(json!({"rule_id": id, "version": latest.version, "editor": b.principal}))))
}

/// Validate, authorise and store a rule: version 1 of a new id (`existing` None) or the next
/// version of `existing`.
async fn write_rule(cx: Cx, rule: ReconcileRule, existing: Option<String>) -> Result<(StatusCode, Json<Value>), ApiError> {
    let mut tx = cx.tx().await?;
    if let Some(id) = &existing {
        let latest = match cx.visible_rule(&mut tx, id).await {
            Ok(r) => r,
            Err(e) => {
                let _ = tx.rollback().await;
                return Err(e);
            }
        };
        let editor = rules::is_editor(&mut tx, id, latest.version, &cx.p.subject).await.map_err(|e| cx.internal(&e.to_string()))?;
        if latest.created_by != cx.p.subject && !editor {
            let _ = tx.rollback().await;
            return Err(cx.deny(RECONCILE_RULE, Some(id.clone()), "create_version", "reconcile:not_latest_author".into()).await);
        }
    }
    let onto = cx.onto(&mut tx).await;
    if let Err(issues) = rule.validate(onto.as_ref()) {
        let _ = tx.rollback().await;
        let msg = issues.iter().map(|i| format!("{} {}", i.pointer, i.message)).collect::<Vec<_>>().join("; ");
        return Err(cx.bad(msg));
    }
    let markings: Vec<String> = rule.markings().into_iter().collect();
    let res = labelled(cx.tenant(), RECONCILE_RULE, Some(rule.id.clone()), rule.classification(), &markings, Some(&cx.p.subject));
    // The author must be able to see both sides (they cannot define a comparison over data they lack).
    let ent = labelled(cx.tenant(), ENTITY, None, rule.classification(), &markings, None);
    if !cx.allowed(Verb::Read, &ent) {
        let _ = tx.rollback().await;
        return Err(cx.deny(RECONCILE_RULE, Some(rule.id.clone()), "create", "reconcile:author_cannot_see_both_sides".into()).await);
    }
    let policy = cx.permit_durable(Verb::Create, &res, "create", &mut tx).await?;
    let stored = match &existing {
        None => rules::create(&mut tx, &rule, &cx.p.subject).await,
        Some(_) => rules::create_version(&mut tx, &rule, &cx.p.subject).await,
    };
    let row = match stored {
        Ok(r) => r,
        Err(e) => {
            let _ = tx.rollback().await;
            return Err(cx.store_err(e, RECONCILE_RULE, Some(rule.id.clone()), "create").await);
        }
    };
    cx.audit(
        &mut tx,
        RECONCILE_RULE,
        &format!("{}@{}", row.rule_id, row.version),
        "create",
        policy,
        Some(row.definition_sha256.as_bytes()),
    )
    .await?;
    cx.commit(tx).await?;
    Ok((StatusCode::CREATED, Json(rule_json(&row))))
}

async fn get_rule(cx: Cx, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    let mut tx = cx.tx().await?;
    let r = cx.visible_rule(&mut tx, &id).await?;
    let res = labelled(cx.tenant(), RECONCILE_RULE, Some(r.rule_id.clone()), r.classification, &r.markings, Some(&r.created_by));
    let policy = cx.permit(Verb::Read, &res, "read").await?;
    cx.audit(&mut tx, RECONCILE_RULE, &r.rule_id, "read", policy, None).await?;
    cx.commit(tx).await?;
    Ok(Json(rule_json(&r)))
}

async fn start_run(cx: Cx, Path(id): Path<String>) -> Result<(StatusCode, Json<Value>), ApiError> {
    let mut tx = cx.tx().await?;
    let rule = cx.visible_rule(&mut tx, &id).await?;
    let res =
        labelled(cx.tenant(), RECONCILE_RULE, Some(rule.rule_id.clone()), rule.classification, &rule.markings, Some(&rule.created_by));
    let policy = cx.permit_durable(Verb::Execute, &res, "execute", &mut tx).await?;
    let def = cx.onto(&mut tx).await;
    let sec = cx.security();
    let d = &rule.definition;
    let left = records::side(&mut tx, &sec, def.as_ref(), &d.object_type, &d.left.source_system).await;
    let right = records::side(&mut tx, &sec, def.as_ref(), &d.object_type, &d.right.source_system).await;
    let (left, right) = match (left, right) {
        (Ok(l), Ok(r)) => (l, r),
        (Err(e), _) | (_, Err(e)) => {
            let _ = tx.rollback().await;
            return Err(cx.store_err(e, RECONCILE_RULE, Some(rule.rule_id.clone()), "execute").await);
        }
    };
    let outcome = run_engine(d, &left, &right);
    let inputs: Vec<Uuid> = left.iter().chain(right.iter()).map(|r| r.entity_id).collect();
    let run = match runs::create(&mut tx, &rule, &cx.p.subject, &outcome, &inputs).await {
        Ok(r) => r,
        Err(e) => {
            let _ = tx.rollback().await;
            return Err(cx.store_err(e, RECONCILE_RUN, None, "create").await);
        }
    };
    let findings = runs::findings(&mut tx, run.id).await.map_err(|e| cx.internal(&e.to_string()))?;
    let counts = serde_json::to_vec(&outcome.counts).unwrap_or_default();
    cx.audit(&mut tx, RECONCILE_RUN, &run.id.to_string(), "create", policy, Some(&counts)).await?;
    cx.commit(tx).await?;
    let mut body = run_json(&run, findings.len());
    body["findings"] = json!(findings);
    Ok((StatusCode::CREATED, Json(body)))
}

async fn list_runs(cx: Cx, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    let policy = cx.list_permit(RECONCILE_RUN).await?;
    let mut tx = cx.tx().await?;
    let rule = cx.visible_rule(&mut tx, &id).await?;
    let all = runs::for_rule(&mut tx, &rule.rule_id, 50).await.map_err(|e| cx.internal(&e.to_string()))?;
    // Only the caller's own runs are listed; another person's run is opened by id (coverage check).
    let items: Vec<Value> = all.iter().filter(|r| r.started_by == cx.p.subject).map(|r| run_json(r, 0)).collect();
    cx.audit(&mut tx, RECONCILE_RUN, &rule.rule_id, "list", policy, None).await?;
    cx.commit(tx).await?;
    Ok(Json(json!({"items": items})))
}

async fn get_run(cx: Cx, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    let id = cx.uuid(&id)?;
    let mut tx = cx.tx().await?;
    let (run, _) = cx.visible_run(&mut tx, id).await?;
    let res = labelled(cx.tenant(), RECONCILE_RUN, Some(run.id.to_string()), run.classification, &run.markings, Some(&run.started_by));
    let policy = cx.permit(Verb::Read, &res, "read").await?;
    let n = runs::findings(&mut tx, run.id).await.map_err(|e| cx.internal(&e.to_string()))?.len();
    cx.audit(&mut tx, RECONCILE_RUN, &run.id.to_string(), "read", policy, None).await?;
    cx.commit(tx).await?;
    Ok(Json(run_json(&run, n)))
}

async fn run_findings(cx: Cx, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    let id = cx.uuid(&id)?;
    let mut tx = cx.tx().await?;
    let (run, _) = cx.visible_run(&mut tx, id).await?;
    let res = labelled(cx.tenant(), RECONCILE_RUN, Some(run.id.to_string()), run.classification, &run.markings, Some(&run.started_by));
    let policy = cx.permit(Verb::Read, &res, "read").await?;
    let items = runs::findings(&mut tx, run.id).await.map_err(|e| cx.internal(&e.to_string()))?;
    cx.audit(&mut tx, RECONCILE_RUN, &run.id.to_string(), "read_findings", policy, None).await?;
    cx.commit(tx).await?;
    Ok(Json(json!({"run_id": run.id, "items": items})))
}

async fn propose_fix(cx: Cx, Path(id): Path<String>) -> Result<(StatusCode, Json<Value>), ApiError> {
    cx.human_only(RECONCILE_RUN, "propose_fix").await?;
    let id = cx.uuid(&id)?;
    let mut tx = cx.tx().await?;
    let f = runs::finding(&mut tx, id).await.map_err(|e| cx.internal(&e.to_string()))?.ok_or_else(|| cx.not_found())?;
    let (run, rule) = cx.visible_run(&mut tx, f.run_id).await?;
    let res = labelled(cx.tenant(), RECONCILE_RUN, Some(run.id.to_string()), run.classification, &run.markings, Some(&run.started_by));
    let policy = cx.permit_durable(Verb::Create, &res, "propose_fix", &mut tx).await?;
    let finding = runs::to_finding(&f).map_err(|e| cx.internal(&e.to_string()))?;
    let policy_set = cx.st.enforcer().policy_for(cx.tenant());
    let out = match fix::propose(&mut tx, &policy_set, cx.tenant(), &rule.definition, f.id, &finding, &cx.snapshot(), Utc::now()).await {
        Ok(o) => o,
        Err(e) => {
            let _ = tx.rollback().await;
            return Err(cx.store_err(e, RECONCILE_RUN, Some(f.id.to_string()), "propose_fix").await);
        }
    };
    cx.audit(&mut tx, RECONCILE_RUN, &f.id.to_string(), "propose_fix", policy, Some(out.draft_id.to_string().as_bytes())).await?;
    cx.commit(tx).await?;
    let status = if out.created { StatusCode::CREATED } else { StatusCode::OK };
    Ok((
        status,
        Json(json!({"finding_id": f.id, "draft_id": out.draft_id, "status": "pending_approval", "created": out.created,
        "risk_class": out.risk_class, "review": format!("/api/v1/agents/drafts/{}/decision", out.draft_id)})),
    ))
}

fn source_res(cx: &Cx, s: &SourceRow) -> Resource {
    labelled(cx.tenant(), DISCOVERY_SOURCE, Some(s.name.clone()), s.classification, &s.markings, Some(&s.created_by))
}

fn source_json(s: &SourceRow) -> Value {
    serde_json::to_value(s).unwrap_or(Value::Null)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceBody {
    name: String,
    connector_id: String,
    interval_seconds: i32,
    #[serde(default = "internal")]
    classification: Classification,
    #[serde(default)]
    markings: BTreeSet<String>,
    /// The M3 catalog source this source feeds (by name). Needs catalog update rights on it, the
    /// same connector, and labels at least the catalog source's. Absent = no catalog ingest.
    #[serde(default)]
    catalog_source: Option<String>,
}

fn internal() -> Classification {
    Classification::Internal
}

fn ident63(s: &str) -> bool {
    (2..=63).contains(&s.len())
        && s.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

async fn create_source(cx: Cx, body: Bytes) -> Result<(StatusCode, Json<Value>), ApiError> {
    cx.human_only(DISCOVERY_SOURCE, "create").await?;
    let b: SourceBody = serde_json::from_slice(&body).map_err(|e| cx.bad(format!("invalid body: {e}")))?;
    if !ident63(&b.name) || !ident63(&b.connector_id) {
        return Err(cx.bad("name and connector_id must match ^[a-z][a-z0-9_]{1,62}$"));
    }
    if !(MIN_INTERVAL_SECONDS..=MAX_INTERVAL_SECONDS).contains(&b.interval_seconds) {
        return Err(cx.bad(format!("interval_seconds must be {MIN_INTERVAL_SECONDS}..={MAX_INTERVAL_SECONDS}")));
    }
    if b.markings.len() > 16 || !b.markings.iter().all(|m| valid_marking(m)) {
        return Err(cx.bad("at most 16 markings, each [a-z0-9_-]{1,64}"));
    }
    let markings: Vec<String> = b.markings.iter().cloned().collect();
    let res = labelled(cx.tenant(), DISCOVERY_SOURCE, Some(b.name.clone()), b.classification, &markings, Some(&cx.p.subject));
    let mut tx = cx.tx().await?;
    let policy = cx.permit_durable(Verb::Create, &res, "create", &mut tx).await?;
    let catalog = match &b.catalog_source {
        None => None,
        Some(cname) => match link_catalog(&cx, &mut tx, cname, &b.connector_id, b.classification).await {
            Ok(id) => Some((id, cx.snapshot())),
            Err(e) => {
                let _ = tx.rollback().await;
                return Err(e);
            }
        },
    };
    let ns = NewSource {
        name: b.name.clone(),
        connector_id: b.connector_id,
        interval_seconds: b.interval_seconds,
        classification: b.classification,
        markings: b.markings,
        catalog,
    };
    let row = match dstore::create_source(&mut tx, &ns, &cx.p.subject).await {
        Ok(r) => r,
        Err(e) => {
            let _ = tx.rollback().await;
            return Err(cx.store_err(e, DISCOVERY_SOURCE, Some(b.name), "create").await);
        }
    };
    cx.audit(&mut tx, DISCOVERY_SOURCE, &row.name, "create", policy, None).await?;
    cx.commit(tx).await?;
    Ok((StatusCode::CREATED, Json(source_json(&row))))
}

/// Check an explicit catalog link: the caller must hold catalog update rights on the catalog
/// source (a missing source and one without rights are the same audited 403), the connector must
/// match, and the discovery source's labels must be at least the catalog source's (422).
async fn link_catalog(cx: &Cx, tx: &mut TenantTx, name: &str, connector: &str, class: Classification) -> Result<Uuid, ApiError> {
    let found = axiom_catalog_store_pg::assets::source_by_name(tx.conn(), name).await.map_err(|e| cx.internal(&e.to_string()))?;
    let Some(cat) = found else {
        return Err(cx.deny(ASSET_RESOURCE, None, "link_catalog", "reconcile:catalog_link_refused".into()).await);
    };
    let res = Resource {
        tenant_id: cx.tenant(),
        resource_type: ASSET_RESOURCE.into(),
        id: Some(cat.id.to_string()),
        owner: None,
        classification: cat.classification,
        attributes: BTreeMap::new(),
        fields: BTreeSet::new(),
    };
    if !cx.allowed(Verb::Update, &res) {
        return Err(cx.deny(ASSET_RESOURCE, None, "link_catalog", "reconcile:catalog_link_refused".into()).await);
    }
    cx.permit_durable(Verb::Update, &res, "link_catalog", tx).await?;
    if cat.connector_id.as_deref() != Some(connector) {
        return Err(cx.bad("connector_id must be the catalog source's connector"));
    }
    if class < cat.classification {
        return Err(cx.bad("classification must be at least the catalog source's"));
    }
    Ok(cat.id)
}

async fn visible_source(cx: &Cx, tx: &mut TenantTx, name: &str) -> Result<SourceRow, ApiError> {
    match dstore::source(tx, name).await {
        Ok(Some(s)) if cx.allowed(Verb::Read, &source_res(cx, &s)) => Ok(s),
        Ok(_) => Err(cx.not_found()),
        Err(e) => Err(cx.internal(&e.to_string())),
    }
}

async fn list_sources(cx: Cx) -> Result<Json<Value>, ApiError> {
    let policy = cx.list_permit(DISCOVERY_SOURCE).await?;
    let mut tx = cx.tx().await?;
    let all = dstore::sources(&mut tx).await.map_err(|e| cx.internal(&e.to_string()))?;
    let items: Vec<Value> = all.iter().filter(|s| cx.allowed(Verb::Read, &source_res(&cx, s))).map(source_json).collect();
    cx.audit(&mut tx, DISCOVERY_SOURCE, "*", "list", policy, None).await?;
    cx.commit(tx).await?;
    Ok(Json(json!({"items": items})))
}

async fn get_source(cx: Cx, Path(name): Path<String>) -> Result<Json<Value>, ApiError> {
    let mut tx = cx.tx().await?;
    let s = visible_source(&cx, &mut tx, &name).await?;
    let policy = cx.permit(Verb::Read, &source_res(&cx, &s), "read").await?;
    let latest = dstore::latest_snapshot(&mut tx, &s.name).await.map_err(|e| cx.internal(&e.to_string()))?;
    cx.audit(&mut tx, DISCOVERY_SOURCE, &s.name, "read", policy, None).await?;
    cx.commit(tx).await?;
    let mut v = source_json(&s);
    v["latest_snapshot"] = match latest {
        Some((id, inv, at)) => {
            json!({"id": id, "taken_at": at, "fingerprint": inv.fingerprint(), "objects": inv.objects.iter().map(|o| json!({"name": o.name, "fields": o.fields.len(), "fingerprint": o.fingerprint()})).collect::<Vec<_>>()})
        }
        None => Value::Null,
    };
    Ok(Json(v))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceUpdate {
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    interval_seconds: Option<i32>,
}

async fn update_source(cx: Cx, Path(name): Path<String>, body: Bytes) -> Result<Json<Value>, ApiError> {
    cx.human_only(DISCOVERY_SOURCE, "update").await?;
    let b: SourceUpdate = serde_json::from_slice(&body).map_err(|e| cx.bad(format!("invalid body: {e}")))?;
    if b.interval_seconds.is_some_and(|i| !(MIN_INTERVAL_SECONDS..=MAX_INTERVAL_SECONDS).contains(&i)) {
        return Err(cx.bad(format!("interval_seconds must be {MIN_INTERVAL_SECONDS}..={MAX_INTERVAL_SECONDS}")));
    }
    let mut tx = cx.tx().await?;
    let s = visible_source(&cx, &mut tx, &name).await?;
    let policy = cx.permit_durable(Verb::Update, &source_res(&cx, &s), "update", &mut tx).await?;
    let row = match dstore::update_source(&mut tx, &s.name, b.enabled, b.interval_seconds).await {
        Ok(r) => r,
        Err(e) => {
            let _ = tx.rollback().await;
            return Err(cx.store_err(e, DISCOVERY_SOURCE, Some(s.name), "update").await);
        }
    };
    cx.audit(&mut tx, DISCOVERY_SOURCE, &row.name, "update", policy, None).await?;
    cx.commit(tx).await?;
    Ok(Json(source_json(&row)))
}

async fn source_drift(cx: Cx, Path(name): Path<String>) -> Result<Json<Value>, ApiError> {
    let mut tx = cx.tx().await?;
    let s = visible_source(&cx, &mut tx, &name).await?;
    let policy = cx.permit(Verb::Read, &source_res(&cx, &s), "read").await?;
    let items = dstore::drift_rows(&mut tx, &s.name, 200).await.map_err(|e| cx.internal(&e.to_string()))?;
    cx.audit(&mut tx, DISCOVERY_SOURCE, &s.name, "read_drift", policy, None).await?;
    cx.commit(tx).await?;
    Ok(Json(json!({"source": s.name, "label": "FACT", "items": items})))
}

/// Feed items for schema drift (the shape of the Home feed's items; merging them into
/// `/api/v1/feed` is requested from the outcomes owner).
async fn drift_feed(cx: Cx) -> Result<Json<Value>, ApiError> {
    let policy = cx.list_permit(DISCOVERY_SOURCE).await?;
    let mut tx = cx.tx().await?;
    let all = dstore::sources(&mut tx).await.map_err(|e| cx.internal(&e.to_string()))?;
    let mut items = Vec::new();
    for s in all.iter().filter(|s| cx.allowed(Verb::Read, &source_res(&cx, s))) {
        for d in dstore::drift_rows(&mut tx, &s.name, 20).await.map_err(|e| cx.internal(&e.to_string()))? {
            items.push(json!({
                "id": format!("drift_{}", d.id), "kind": "task", "rule": "discovery_drift",
                "title": d.detail.get("summary").cloned().unwrap_or(Value::Null),
                "signal": d.breaking, "label": "FACT", "source": d.source_name, "object": d.object, "change": d.change,
                "detected_at": d.detected_at, "classification": s.classification, "markings": s.markings,
            }));
        }
    }
    items.sort_by(|a, b| b["detected_at"].as_str().cmp(&a["detected_at"].as_str()));
    cx.audit(&mut tx, DISCOVERY_SOURCE, "*", "read_feed", policy, None).await?;
    cx.commit(tx).await?;
    Ok(Json(json!({"items": items})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanBody {
    source: String,
    spec: Value,
    #[serde(default)]
    rows: BTreeMap<String, Vec<Map<String, Value>>>,
}

async fn create_plan(cx: Cx, body: Bytes) -> Result<(StatusCode, Json<Value>), ApiError> {
    cx.human_only(MIGRATION_PLAN, "create").await?;
    let b: PlanBody = serde_json::from_slice(&body).map_err(|e| cx.bad(format!("invalid body: {e}")))?;
    let spec: MigrationSpec = match &b.spec {
        Value::String(s) => MigrationSpec::parse(s).map_err(|e| cx.bad(e))?,
        v => {
            // The object form is bounded exactly like the string form (m7: 422, never a 500).
            if serde_json::to_vec(v).map_or(usize::MAX, |x| x.len()) > MAX_SPEC_BYTES {
                return Err(cx.bad(format!("spec is larger than {MAX_SPEC_BYTES} bytes")));
            }
            serde_json::from_value(v.clone()).map_err(|e| cx.bad(format!("invalid spec: {e}")))?
        }
    };
    let total: usize = b.rows.values().map(Vec::len).sum();
    if total > MAX_ROWS {
        return Err(cx.bad(format!("at most {MAX_ROWS} rows per dry run")));
    }
    let mut tx = cx.tx().await?;
    let src = visible_source(&cx, &mut tx, &b.source).await?;
    let Some(def) = cx.onto(&mut tx).await else {
        let _ = tx.rollback().await;
        return Err(cx.conflict("no published ontology"));
    };
    let Some((snap_id, inv, _)) = dstore::latest_snapshot(&mut tx, &src.name).await.map_err(|e| cx.internal(&e.to_string()))? else {
        let _ = tx.rollback().await;
        return Err(cx.conflict("the source has no discovery snapshot yet"));
    };
    if spec.source_system != src.name {
        let _ = tx.rollback().await;
        return Err(cx.bad("spec.source_system must name the discovery source"));
    }
    let order = match spec.validate(&inv, &def) {
        Ok(o) => o,
        Err(issues) => {
            let _ = tx.rollback().await;
            return Err(cx.bad(issues.iter().map(|i| format!("{} {}", i.pointer, i.message)).collect::<Vec<_>>().join("; ")));
        }
    };
    if let Some(unknown) = b.rows.keys().find(|k| spec.mapping(k).is_none()) {
        let _ = tx.rollback().await;
        return Err(cx.bad(format!("rows for unknown mapping {unknown}")));
    }
    // Diff against the records the planner may see (keys normalised like stored target keys).
    let sec = cx.security();
    let mut existing = BTreeMap::new();
    for m in &spec.mappings {
        let keys: BTreeSet<String> = b
            .rows
            .get(&m.name)
            .map(|rs| rs.iter().filter_map(|r| r.get(&m.key.source)).filter_map(normalize_key).collect())
            .unwrap_or_default();
        let ex = migrations::existing(&mut tx, &sec, &def, &m.target_object_type, &m.key.target, &keys)
            .await
            .map_err(|e| cx.internal(&e.to_string()))?;
        existing.insert(m.name.clone(), ex);
    }
    // Labels: the source's, every target object type's, and every existing record the report
    // shows values of (m4: the union / max).
    let mut markings: BTreeSet<String> = src.markings.iter().cloned().collect();
    let mut class = src.classification;
    for m in &spec.mappings {
        if let Some(t) = def.object_type(&m.target_object_type) {
            markings.extend(t.markings.iter().cloned());
            class = class.max(Classification::parse(&t.classification).unwrap_or(Classification::Restricted));
        }
    }
    for e in existing.values().flat_map(BTreeMap::values) {
        markings.extend(e.markings.iter().cloned());
        class = class.max(e.classification);
    }
    let mv: Vec<String> = markings.iter().cloned().collect();
    let res = labelled(cx.tenant(), MIGRATION_PLAN, None, class, &mv, Some(&cx.p.subject));
    let policy = cx.permit_durable(Verb::Create, &res, "create", &mut tx).await?;
    let report = dry_run(&spec, &order, &def, &b.rows, &existing);
    let row = match migrations::create(&mut tx, &spec, &src.name, snap_id, &report, class, &markings, &cx.p.subject).await {
        Ok(r) => r,
        Err(e) => {
            let _ = tx.rollback().await;
            return Err(cx.store_err(e, MIGRATION_PLAN, None, "create").await);
        }
    };
    cx.audit(&mut tx, MIGRATION_PLAN, &row.id.to_string(), "create", policy, Some(row.spec_sha256.as_bytes())).await?;
    cx.commit(tx).await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({"plan_id": row.id, "plan_key": row.plan_key, "snapshot_id": snap_id, "order": report.order,
        "summary": row.summary, "report": report, "execution": report.execution})),
    ))
}

/// A plan is shown only to its author: its diff holds values as the author saw them.
async fn get_plan(cx: Cx, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    let id = cx.uuid(&id)?;
    let mut tx = cx.tx().await?;
    let p = migrations::get(&mut tx, id).await.map_err(|e| cx.internal(&e.to_string()))?.ok_or_else(|| cx.not_found())?;
    let res = labelled(cx.tenant(), MIGRATION_PLAN, Some(p.id.to_string()), p.classification, &p.markings, Some(&p.created_by));
    if p.created_by != cx.p.subject || !cx.allowed(Verb::Read, &res) {
        return Err(cx.not_found());
    }
    let policy = cx.permit(Verb::Read, &res, "read").await?;
    cx.audit(&mut tx, MIGRATION_PLAN, &p.id.to_string(), "read", policy, None).await?;
    cx.commit(tx).await?;
    Ok(Json(serde_json::to_value(&p).unwrap_or(Value::Null)))
}
