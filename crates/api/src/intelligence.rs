//! Intelligence API (M4). Every route:
//! 1. rejects a tenant header naming another tenant (403 + deny audit);
//! 2. is authorised centrally with a bound, single-use permit (403 + deny audit when refused);
//! 3. computes inside the caller's tenant-bound transaction from the caller's SECURE snapshot
//!    (objects, properties and links the caller may see; see `axiom_intelligence::snapshot`);
//! 4. appends an allow audit event in the same transaction.
//!
//! A hidden customer and a missing one give the identical 404. Predictions come only from the
//! pluggable model interface; the deployed default is `NoModel` (no model is called).

use std::collections::{BTreeMap, BTreeSet};

use axiom_authorization::{Action, Classification, Denied, Resource, Verb};
use axiom_identity::Principal;
use axiom_intelligence::model::NoModel;
use axiom_intelligence::{IntelError, formulas};
use axiom_intelligence_store_pg::{Error as IntelStoreError, metrics, service};
use axiom_ontology::{OntologyError, SecurityContext};
use axiom_ontology_store_pg::store;
use axiom_tenancy::TenantTx;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use chrono::{NaiveDate, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{ApiError, AppState, Authenticated, RequestId, audit_denial, bound_principal, check_tenant_header, req_ctx, subject_for};

/// Body limit of a metric definition document (the parser's own cap plus headroom).
const METRIC_BODY_LIMIT: usize = axiom_intelligence::metric::MAX_METRIC_BYTES + 1024;

pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/intelligence/formulas", get(formula_registry))
        .route("/v1/intelligence/questions", get(questions))
        .route("/v1/intelligence/analysis", get(analysis))
        .route("/v1/intelligence/insights", get(insights))
        .route("/v1/intelligence/customers/{id}", get(customer))
        .route("/v1/intelligence/metrics", get(list_metrics).post(save_metric).layer(DefaultBodyLimit::max(METRIC_BODY_LIMIT)))
        .route("/v1/intelligence/metrics/{name}", get(get_metric))
        .route("/v1/intelligence/metrics/{name}/evaluate", get(evaluate_metric))
        .route("/v1/intelligence/metrics/{name}/versions/{version}/certify", post(certify_metric))
}

fn sec_for(st: &AppState, p: &Principal) -> SecurityContext {
    SecurityContext::new(subject_for(p), st.enforcer().policy_for(p.tenant_id.as_uuid()), crate::markings_from_principal(p))
}

fn store_err(rid: &RequestId, e: IntelStoreError) -> ApiError {
    match e {
        IntelStoreError::Intel(IntelError::Invalid(issues)) | IntelStoreError::Ontology(OntologyError::Invalid(issues)) => {
            ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed", serde_json::to_string(&issues).unwrap_or_default(), rid)
        }
        IntelStoreError::Intel(IntelError::Overflow(m)) => ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "calculation_overflow", m, rid),
        IntelStoreError::Ontology(OntologyError::Conflict(m)) => ApiError::new(StatusCode::CONFLICT, "conflict", m, rid),
        IntelStoreError::Ontology(OntologyError::Forbidden(m)) => ApiError::new(StatusCode::FORBIDDEN, "forbidden", m, rid),
        IntelStoreError::Ontology(OntologyError::TooLarge(m)) => ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "query_too_large", m, rid),
        IntelStoreError::Ontology(OntologyError::NotFound) => ApiError::new(StatusCode::NOT_FOUND, "not_found", "not found", rid),
        other => ApiError::internal(rid, &other.to_string()),
    }
}

fn internal(rid: &RequestId, e: impl std::fmt::Display) -> ApiError {
    ApiError::internal(rid, &e.to_string())
}

/// Central authorisation for a type-level operation: a bound permit, redeemed once; a refusal
/// is audited (in its own transaction) and answered 403.
async fn require(
    st: &AppState,
    p: &Principal,
    rid: &RequestId,
    verb: Verb,
    rtype: &str,
    audit_rtype: &str,
    action_name: &str,
) -> Result<String, ApiError> {
    let subject = subject_for(p);
    let resource = Resource {
        tenant_id: p.tenant_id.as_uuid(),
        resource_type: rtype.into(),
        id: None,
        owner: None,
        classification: Classification::Internal,
        attributes: BTreeMap::new(),
        fields: BTreeSet::new(),
    };
    let action = Action::new(verb, rtype);
    let c = req_ctx();
    match st.enforcer().check(&subject, &action, &resource, &c) {
        Ok(permit) => {
            let policy = permit.decision().policy_ref();
            st.enforcer().redeem(permit, &subject, &action, &resource, &c).map_err(|e| internal(rid, e))?;
            Ok(policy)
        }
        Err(Denied(d)) => {
            audit_denial(st, &p.tenant_context(&rid.0), audit_rtype, None, action_name, d.policy_ref()).await;
            Err(ApiError::new(StatusCode::FORBIDDEN, "forbidden", "not authorised for this operation", rid))
        }
    }
}

async fn tenant_guard(st: &AppState, p: &Principal, headers: &HeaderMap, rid: &RequestId, action: &str) -> Result<(), ApiError> {
    if let Err(e) = check_tenant_header(p, headers, rid) {
        audit_denial(st, &p.tenant_context(&rid.0), "intelligence", None, action, "tenant_mismatch".into()).await;
        return Err(e);
    }
    Ok(())
}

async fn begin(st: &AppState, p: &Principal, rid: &RequestId) -> Result<TenantTx, ApiError> {
    st.inner.tdb.begin_as(&p.tenant_context(&rid.0), &bound_principal(p)).await.map_err(|e| internal(rid, e))
}

async fn audit_and_commit(mut tx: TenantTx, rid: &RequestId, ev: axiom_audit::AuditEvent) -> Result<(), ApiError> {
    axiom_audit::append(&mut tx, &ev).await.map_err(|e| internal(rid, e))?;
    tx.commit().await.map_err(|e| internal(rid, e))
}

fn allow(rtype: &str, id: Option<String>, action: &str, policy: String) -> axiom_audit::AuditEvent {
    axiom_audit::AuditEvent::new(rtype, id, action, axiom_audit::Decision::Allow, axiom_audit::Outcome::Success).policy(policy)
}

#[derive(Debug, Deserialize)]
struct AsOfQ {
    as_of: Option<String>,
}

fn as_of(rid: &RequestId, q: &AsOfQ) -> Result<NaiveDate, ApiError> {
    match &q.as_of {
        Some(s) => NaiveDate::parse_from_str(s, "%Y-%m-%d")
            .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid_query", "as_of must be YYYY-MM-DD", rid)),
        None => Ok(Utc::now().date_naive()),
    }
}

/// Reads over entities: `list entity` (analyst, viewer, ontology admin, admin).
async fn require_read(st: &AppState, p: &Principal, rid: &RequestId, action: &str) -> Result<String, ApiError> {
    require(st, p, rid, Verb::List, "entity", "intelligence", action).await
}

async fn formula_registry(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    tenant_guard(&st, &p, &headers, &rid, "read_formulas").await?;
    require_read(&st, &p, &rid, "read_formulas").await?;
    Ok(Json(json!({"formulas": formulas::ALL})))
}

async fn questions(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
    Query(q): Query<AsOfQ>,
) -> Result<Json<Value>, ApiError> {
    tenant_guard(&st, &p, &headers, &rid, "answer_questions").await?;
    let policy = require_read(&st, &p, &rid, "answer_questions").await?;
    let day = as_of(&rid, &q)?;
    let sec = sec_for(&st, &p);
    let mut tx = begin(&st, &p, &rid).await?;
    let a = service::answers(tx.conn(), &sec, day, &NoModel).await.map_err(|e| store_err(&rid, e))?;
    audit_and_commit(tx, &rid, allow("intelligence", Some("questions".into()), "answer_questions", policy)).await?;
    Ok(Json(json!(a)))
}

async fn analysis(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
    Query(q): Query<AsOfQ>,
) -> Result<Json<Value>, ApiError> {
    tenant_guard(&st, &p, &headers, &rid, "compute").await?;
    let policy = require_read(&st, &p, &rid, "compute").await?;
    let day = as_of(&rid, &q)?;
    let sec = sec_for(&st, &p);
    let mut tx = begin(&st, &p, &rid).await?;
    let c = service::compute(tx.conn(), &sec, day, &NoModel).await.map_err(|e| store_err(&rid, e))?;
    audit_and_commit(tx, &rid, allow("intelligence", Some("analysis".into()), "compute", policy)).await?;
    Ok(Json(json!({"ontology_version": c.ontology_version, "analysis": c.analysis})))
}

async fn insights(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
    Query(q): Query<AsOfQ>,
) -> Result<Json<Value>, ApiError> {
    tenant_guard(&st, &p, &headers, &rid, "list_insights").await?;
    let policy = require_read(&st, &p, &rid, "list_insights").await?;
    let day = as_of(&rid, &q)?;
    let sec = sec_for(&st, &p);
    let mut tx = begin(&st, &p, &rid).await?;
    let items = service::feed(tx.conn(), &sec, day, &NoModel).await.map_err(|e| store_err(&rid, e))?;
    audit_and_commit(tx, &rid, allow("intelligence", Some("insights".into()), "list_insights", policy)).await?;
    Ok(Json(json!({"schema": axiom_intelligence::insight::INSIGHT_SCHEMA, "items": items})))
}

async fn customer(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<AsOfQ>,
) -> Result<Json<Value>, ApiError> {
    tenant_guard(&st, &p, &headers, &rid, "explain_customer").await?;
    let policy = require_read(&st, &p, &rid, "explain_customer").await?;
    let id = Uuid::parse_str(&id).map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid_id", "id must be a UUID", &rid))?;
    let day = as_of(&rid, &q)?;
    let sec = sec_for(&st, &p);
    let mut tx = begin(&st, &p, &rid).await?;
    let found = service::customer(tx.conn(), &sec, id, day, &NoModel).await.map_err(|e| store_err(&rid, e))?;
    let Some(found) = found else {
        let _ = tx.rollback().await;
        // Hidden, missing, other tenant's, or not a customer: one answer.
        return Err(ApiError::new(StatusCode::NOT_FOUND, "not_found", "not found", &rid));
    };
    audit_and_commit(tx, &rid, allow("intelligence", Some(id.to_string()), "explain_customer", policy)).await?;
    Ok(Json(json!(found)))
}

async fn list_metrics(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    tenant_guard(&st, &p, &headers, &rid, "list").await?;
    require(&st, &p, &rid, Verb::List, "object_type", "metric_definition", "list").await?;
    let mut tx = begin(&st, &p, &rid).await?;
    let m = metrics::list(tx.conn()).await.map_err(|e| store_err(&rid, e))?;
    tx.commit().await.map_err(|e| internal(&rid, e))?;
    Ok(Json(json!({"metrics": m})))
}

async fn save_metric(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    tenant_guard(&st, &p, &headers, &rid, "create").await?;
    let policy = require(&st, &p, &rid, Verb::Create, "object_type", "metric_definition", "create").await?;
    if body.len() > axiom_intelligence::metric::MAX_METRIC_BYTES {
        return Err(ApiError::new(StatusCode::PAYLOAD_TOO_LARGE, "body_too_large", "the metric definition is too large", &rid));
    }
    let text =
        std::str::from_utf8(&body).map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid_body", "body must be UTF-8 YAML", &rid))?;
    let mut tx = begin(&st, &p, &rid).await?;
    let Some((ov, def)) = store::published(tx.conn()).await.map_err(|e| store_err(&rid, e.into()))? else {
        let _ = tx.rollback().await;
        return Err(ApiError::new(StatusCode::CONFLICT, "conflict", "no published ontology; publish one before defining metrics", &rid));
    };
    let mv = metrics::save(tx.conn(), &def, ov, text, &p.subject).await.map_err(|e| store_err(&rid, e))?;
    let ev =
        allow("metric_definition", Some(format!("{}@{}", mv.name, mv.version)), "create", policy).result_state(mv.spec_sha256.as_bytes());
    audit_and_commit(tx, &rid, ev).await?;
    Ok((StatusCode::CREATED, Json(json!({"metric": mv}))))
}

async fn get_metric(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Result<Json<Value>, ApiError> {
    tenant_guard(&st, &p, &headers, &rid, "read").await?;
    require(&st, &p, &rid, Verb::Read, "object_type", "metric_definition", "read").await?;
    let mut tx = begin(&st, &p, &rid).await?;
    let h = metrics::history(tx.conn(), &name).await.map_err(|e| store_err(&rid, e))?;
    tx.commit().await.map_err(|e| internal(&rid, e))?;
    if h.is_empty() {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "not_found", "not found", &rid));
    }
    Ok(Json(json!({"name": name, "versions": h})))
}

#[derive(Debug, Deserialize)]
struct EvalQ {
    version: Option<i32>,
}

async fn evaluate_metric(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Query(q): Query<EvalQ>,
) -> Result<Json<Value>, ApiError> {
    tenant_guard(&st, &p, &headers, &rid, "evaluate").await?;
    require(&st, &p, &rid, Verb::Read, "object_type", "metric_definition", "evaluate").await?;
    let policy = require_read(&st, &p, &rid, "evaluate").await?;
    let sec = sec_for(&st, &p);
    let mut tx = begin(&st, &p, &rid).await?;
    let r = service::evaluate_metric(tx.conn(), &sec, &name, q.version).await.map_err(|e| store_err(&rid, e))?;
    let Some(r) = r else {
        let _ = tx.rollback().await;
        return Err(ApiError::new(StatusCode::NOT_FOUND, "not_found", "not found", &rid));
    };
    audit_and_commit(tx, &rid, allow("metric_definition", Some(format!("{}@{}", r.name, r.version)), "evaluate", policy)).await?;
    Ok(Json(json!(r)))
}

async fn certify_metric(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
    Path((name, version)): Path<(String, i32)>,
) -> Result<Json<Value>, ApiError> {
    tenant_guard(&st, &p, &headers, &rid, "certify").await?;
    // Certification is an approval: only roles granted `approve` on `metric_definition` (the
    // MFA-bound administrator and, since M0.4, the data steward with MFA) may certify, never a
    // machine principal and never the definition's author.
    let policy = require(&st, &p, &rid, Verb::Approve, "metric_definition", "metric_definition", "certify").await?;
    let mut tx = begin(&st, &p, &rid).await?;
    let mv = match metrics::certify(tx.conn(), &name, version, &p.subject).await {
        Ok(mv) => mv,
        Err(e) => {
            let _ = tx.rollback().await;
            if matches!(e, IntelStoreError::Ontology(OntologyError::Forbidden(_))) {
                audit_denial(
                    &st,
                    &p.tenant_context(&rid.0),
                    "metric_definition",
                    Some(format!("{name}@{version}")),
                    "certify",
                    "separation_of_duties".into(),
                )
                .await;
            }
            return Err(store_err(&rid, e));
        }
    };
    let ev =
        allow("metric_definition", Some(format!("{}@{}", mv.name, mv.version)), "certify", policy).result_state(mv.spec_sha256.as_bytes());
    audit_and_commit(tx, &rid, ev).await?;
    Ok(Json(json!({"metric": mv})))
}
