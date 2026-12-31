//! Ontology API (M1). Every read goes through the ontology engine's security-aware functions with
//! a [`SecurityContext`] built from the validated principal; every write is authorised centrally.

use std::collections::{BTreeMap, BTreeSet};

use axiom_authorization::{Action, Classification, Denied, RequestContext, Resource, Verb};
use axiom_identity::Principal;
use axiom_ontology::api::GraphQuery;
use axiom_ontology::traverse::{Direction, TraversalRequest};
use axiom_ontology::{OntologyDefinition, OntologyError, SecurityContext};
use axiom_ontology_store_pg::{PgGraph, store};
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

/// Body limit of the draft route: the import cap plus room for the document envelope.
const DRAFT_BODY_LIMIT: usize = axiom_ontology::io::MAX_IMPORT_BYTES + 4 * 1024;

/// Ontology routes. `demo` mounts the synthetic demo seed; the caller passes true only for local
/// deployment profiles, so the route does not exist in staging, production or BYOC.
pub(crate) fn routes(demo: bool) -> Router<AppState> {
    let r = Router::new()
        .route("/v1/ontology", get(current))
        .route("/v1/ontology/versions", get(list_versions))
        .route("/v1/ontology/drafts", post(create_draft).layer(DefaultBodyLimit::max(DRAFT_BODY_LIMIT)))
        .route("/v1/ontology/versions/{v}", get(get_version))
        .route("/v1/ontology/versions/{v}/impact", get(version_impact))
        .route("/v1/ontology/versions/{v}/publish", post(publish))
        .route("/v1/objects", get(search))
        .route("/v1/objects/counts", get(counts))
        .route("/v1/objects/{id}", get(object))
        .route("/v1/objects/{id}/graph", get(graph))
        .route("/v1/objects/{id}/path/{to}", get(path))
        .route("/v1/objects/{id}/events", get(events))
        .route("/v1/evidence/{id}", get(evidence))
        .route("/v1/usecases/customer-exposure", get(customer_exposure));
    if demo { r.route("/v1/demo/synthetic-dataset", post(seed_synthetic)) } else { r }
}

fn allow_event(rtype: &str, id: impl ToString, action: &str) -> axiom_audit::AuditEvent {
    axiom_audit::AuditEvent::new(rtype, Some(id.to_string()), action, axiom_audit::Decision::Allow, axiom_audit::Outcome::Success)
}

/// The principal's markings: [`crate::markings_from_principal`] (OD-10: the validated groups
/// claim `/axiom-markings/<m>`, labels checked). Kept as an alias for existing callers.
pub fn markings_for(p: &Principal) -> BTreeSet<String> {
    crate::markings_from_principal(p)
}

fn sec_for(st: &AppState, p: &Principal) -> SecurityContext {
    SecurityContext::new(subject_for(p), st.enforcer().policy_for(p.tenant_id.as_uuid()), markings_for(p))
}

fn onto_err(rid: &RequestId, e: OntologyError) -> ApiError {
    match e {
        OntologyError::Invalid(issues) => {
            let msg = serde_json::to_string(&issues).unwrap_or_default();
            ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed", msg, rid)
        }
        OntologyError::Cardinality(m) => ApiError::new(StatusCode::CONFLICT, "cardinality_violation", m, rid),
        OntologyError::Conflict(m) => ApiError::new(StatusCode::CONFLICT, "conflict", m, rid),
        OntologyError::TooLarge(m) => ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "query_too_large", m, rid),
        OntologyError::NotFound => ApiError::new(StatusCode::NOT_FOUND, "not_found", "not found", rid),
        other => ApiError::internal(rid, &other.to_string()),
    }
}

/// Central authorisation for type-level operations (bound permit, redeemed once).
async fn require(st: &AppState, p: &Principal, rid: &RequestId, verb: Verb, rtype: &str, action_name: &str) -> Result<(), ApiError> {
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
    let c: RequestContext = req_ctx();
    match st.enforcer().check(&subject, &action, &resource, &c) {
        Ok(permit) => {
            st.enforcer().redeem(permit, &subject, &action, &resource, &c).map_err(|e| ApiError::internal(rid, &e.to_string()))?;
            Ok(())
        }
        Err(Denied(d)) => {
            audit_denial(st, &p.tenant_context(&rid.0), rtype, None, action_name, d.policy_ref()).await;
            Err(ApiError::new(StatusCode::FORBIDDEN, "forbidden", "not authorised for this operation", rid))
        }
    }
}

/// Reject a request whose tenant header names another tenant (audited), as the core routes do.
async fn tenant_guard(st: &AppState, p: &Principal, headers: &HeaderMap, rid: &RequestId, rtype: &str) -> Result<(), ApiError> {
    if let Err(e) = check_tenant_header(p, headers, rid) {
        audit_denial(st, &p.tenant_context(&rid.0), rtype, None, "read", "tenant_mismatch".into()).await;
        return Err(e);
    }
    Ok(())
}

macro_rules! tx {
    ($st:expr, $p:expr, $rid:expr) => {
        $st.inner
            .tdb
            .begin_as(&$p.tenant_context(&$rid.0), &bound_principal(&$p))
            .await
            .map_err(|e| ApiError::internal(&$rid, &e.to_string()))?
    };
}

async fn current(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    tenant_guard(&st, &p, &headers, &rid, "ontology").await?;
    require(&st, &p, &rid, Verb::Read, "object_type", "read").await?;
    let mut tx = tx!(st, p, rid);
    let cur = store::published(tx.conn()).await.map_err(|e| onto_err(&rid, e))?;
    tx.commit().await.map_err(|e| ApiError::internal(&rid, &e.to_string()))?;
    Ok(Json(match cur {
        Some((v, d)) => json!({"version": v, "definition": d}),
        None => json!({"version": null, "definition": null}),
    }))
}

async fn list_versions(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    tenant_guard(&st, &p, &headers, &rid, "ontology").await?;
    require(&st, &p, &rid, Verb::List, "object_type", "list").await?;
    let mut tx = tx!(st, p, rid);
    let v = store::versions(tx.conn()).await.map_err(|e| onto_err(&rid, e))?;
    tx.commit().await.map_err(|e| ApiError::internal(&rid, &e.to_string()))?;
    Ok(Json(json!({"versions": v})))
}

async fn get_version(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
    Path(v): Path<i32>,
) -> Result<Json<Value>, ApiError> {
    tenant_guard(&st, &p, &headers, &rid, "ontology").await?;
    require(&st, &p, &rid, Verb::Read, "object_type", "read").await?;
    let mut tx = tx!(st, p, rid);
    let d = store::get_version(tx.conn(), v).await.map_err(|e| onto_err(&rid, e))?;
    tx.commit().await.map_err(|e| ApiError::internal(&rid, &e.to_string()))?;
    d.map(|d| Json(json!({"version": v, "definition": d})))
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "not found", &rid))
}

async fn create_draft(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    tenant_guard(&st, &p, &headers, &rid, "ontology").await?;
    require(&st, &p, &rid, Verb::Create, "object_type", "create_draft").await?;
    let def = parse_draft_body(&rid, &body)?;
    let mut tx = tx!(st, p, rid);
    let v = store::save_draft(tx.conn(), &def, &p.subject).await.map_err(|e| onto_err(&rid, e))?;
    let (_, sha) = def.canonical_sha256();
    let ev = allow_event("ontology_version", v, "create_draft").result_state(sha.as_bytes());
    axiom_audit::append(&mut tx, &ev).await.map_err(|e| ApiError::internal(&rid, &e.to_string()))?;
    tx.commit().await.map_err(|e| ApiError::internal(&rid, &e.to_string()))?;
    Ok((StatusCode::CREATED, Json(json!({"version": v, "status": "draft"}))))
}

/// The draft body goes through the strict import path (`axiom_ontology::io::import`): size cap,
/// unknown fields rejected at every level, element-count cap, full validation. A bare definition
/// is accepted and wrapped in the `axiom.ontology/v1` document envelope first.
fn parse_draft_body(rid: &RequestId, body: &[u8]) -> Result<OntologyDefinition, ApiError> {
    use axiom_ontology::io;
    if body.len() > io::MAX_IMPORT_BYTES {
        return Err(ApiError::new(StatusCode::PAYLOAD_TOO_LARGE, "body_too_large", "the ontology document is too large", rid));
    }
    let raw: Value =
        serde_json::from_slice(body).map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid_body", "body must be JSON", rid))?;
    let doc = match raw.as_object().map(|o| o.contains_key("format")) {
        Some(true) => raw,
        Some(false) => json!({"format": io::FORMAT, "definition": raw}),
        None => return Err(ApiError::new(StatusCode::BAD_REQUEST, "invalid_body", "body must be a JSON object", rid)),
    };
    io::import(&doc.to_string(), io::Format::Json).map_err(|e| onto_err(rid, e))
}

async fn version_impact(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
    Path(v): Path<i32>,
) -> Result<Json<Value>, ApiError> {
    tenant_guard(&st, &p, &headers, &rid, "ontology").await?;
    require(&st, &p, &rid, Verb::Read, "object_type", "read").await?;
    let mut tx = tx!(st, p, rid);
    let imp = store::impact_of(tx.conn(), v).await.map_err(|e| onto_err(&rid, e))?;
    tx.commit().await.map_err(|e| ApiError::internal(&rid, &e.to_string()))?;
    Ok(Json(json!({"version": v, "impact": imp})))
}

async fn publish(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
    Path(v): Path<i32>,
) -> Result<Json<Value>, ApiError> {
    tenant_guard(&st, &p, &headers, &rid, "ontology").await?;
    require(&st, &p, &rid, Verb::Update, "object_type", "publish").await?;
    let mut tx = tx!(st, p, rid);
    let r = store::publish(tx.conn(), v, &p.subject).await.map_err(|e| onto_err(&rid, e))?;
    let ev = allow_event("ontology_version", v, "publish");
    axiom_audit::append(&mut tx, &ev).await.map_err(|e| ApiError::internal(&rid, &e.to_string()))?;
    tx.commit().await.map_err(|e| ApiError::internal(&rid, &e.to_string()))?;
    Ok(Json(json!(r)))
}

#[derive(Debug, Deserialize)]
struct SearchQ {
    #[serde(rename = "type")]
    object_type: Option<String>,
    q: Option<String>,
    limit: Option<usize>,
}

async fn search(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
    Query(q): Query<SearchQ>,
) -> Result<Json<Value>, ApiError> {
    tenant_guard(&st, &p, &headers, &rid, "ontology").await?;
    let sec = sec_for(&st, &p);
    let mut tx = tx!(st, p, rid);
    let def = store::published(tx.conn()).await.map_err(|e| onto_err(&rid, e))?.map(|(_, d)| d);
    let (total, items) =
        store::secure_search(tx.conn(), &sec, def.as_ref(), q.object_type.as_deref(), q.q.as_deref(), q.limit.unwrap_or(0))
            .await
            .map_err(|e| onto_err(&rid, e))?;
    tx.commit().await.map_err(|e| ApiError::internal(&rid, &e.to_string()))?;
    Ok(Json(json!({"total_visible": total, "items": items})))
}

async fn counts(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    tenant_guard(&st, &p, &headers, &rid, "ontology").await?;
    let sec = sec_for(&st, &p);
    let mut tx = tx!(st, p, rid);
    let c = store::secure_counts(tx.conn(), &sec).await.map_err(|e| onto_err(&rid, e))?;
    tx.commit().await.map_err(|e| ApiError::internal(&rid, &e.to_string()))?;
    Ok(Json(json!({"counts_visible": c})))
}

fn parse_id(rid: &RequestId, s: &str) -> Result<Uuid, ApiError> {
    Uuid::parse_str(s).map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid_id", "id must be a UUID", rid))
}

async fn object(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    tenant_guard(&st, &p, &headers, &rid, "ontology").await?;
    let id = parse_id(&rid, &id)?;
    let sec = sec_for(&st, &p);
    let mut tx = tx!(st, p, rid);
    let def = store::published(tx.conn()).await.map_err(|e| onto_err(&rid, e))?.map(|(_, d)| d);
    let o = store::secure_get(tx.conn(), &sec, def.as_ref(), id).await.map_err(|e| onto_err(&rid, e))?;
    let sources = store::secure_sources(tx.conn(), &sec, id).await.map_err(|e| onto_err(&rid, e))?;
    tx.commit().await.map_err(|e| ApiError::internal(&rid, &e.to_string()))?;
    match o {
        Some(o) => Ok(Json(json!({"object": o, "sources": sources.unwrap_or_default()}))),
        None => Err(ApiError::new(StatusCode::NOT_FOUND, "not_found", "object not found", &rid)),
    }
}

#[derive(Debug, Deserialize)]
struct GraphQ {
    depth: Option<usize>,
    links: Option<String>,
    direction: Option<Direction>,
    max_nodes: Option<usize>,
    as_of: Option<chrono::DateTime<Utc>>,
}

fn traversal(id: Uuid, q: GraphQ) -> TraversalRequest {
    let mut req = TraversalRequest::new(id, q.depth.unwrap_or(2));
    req.link_types = q.links.map(|l| l.split(',').filter(|s| !s.is_empty()).map(str::to_string).collect()).unwrap_or_default();
    req.direction = q.direction.unwrap_or_default();
    req.max_nodes = q.max_nodes;
    req.as_of = q.as_of;
    req
}

async fn graph(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<GraphQ>,
) -> Result<Json<Value>, ApiError> {
    tenant_guard(&st, &p, &headers, &rid, "ontology").await?;
    let id = parse_id(&rid, &id)?;
    let sec = sec_for(&st, &p);
    let req = traversal(id, q);
    let mut tx = tx!(st, p, rid);
    let def = store::published(tx.conn()).await.map_err(|e| onto_err(&rid, e))?.map(|(_, d)| d);
    let g = PgGraph::new(tx.conn()).neighbors(&sec, def.as_ref(), &req).await.map_err(|e| onto_err(&rid, e))?;
    tx.commit().await.map_err(|e| ApiError::internal(&rid, &e.to_string()))?;
    g.map(|g| Json(json!(g))).ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "object not found", &rid))
}

async fn evidence(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    tenant_guard(&st, &p, &headers, &rid, "ontology").await?;
    let id = parse_id(&rid, &id)?;
    let sec = sec_for(&st, &p);
    let mut tx = tx!(st, p, rid);
    let e = store::secure_evidence_item(tx.conn(), &sec, id).await.map_err(|e| onto_err(&rid, e))?;
    tx.commit().await.map_err(|e| ApiError::internal(&rid, &e.to_string()))?;
    e.map(|e| Json(json!(e))).ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "evidence not found", &rid))
}

#[derive(Debug, Deserialize)]
struct ExposureQ {
    as_of: Option<String>,
}

async fn customer_exposure(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
    Query(q): Query<ExposureQ>,
) -> Result<Json<Value>, ApiError> {
    tenant_guard(&st, &p, &headers, &rid, "ontology").await?;
    let as_of = match q.as_of {
        Some(s) => NaiveDate::parse_from_str(&s, "%Y-%m-%d")
            .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid_query", "as_of must be YYYY-MM-DD", &rid))?,
        None => Utc::now().date_naive(),
    };
    let sec = sec_for(&st, &p);
    let mut tx = tx!(st, p, rid);
    let r = axiom_ontology_store_pg::usecase::exposure(tx.conn(), &sec, as_of).await.map_err(|e| onto_err(&rid, e))?;
    tx.commit().await.map_err(|e| ApiError::internal(&rid, &e.to_string()))?;
    Ok(Json(json!(r)))
}

async fn seed_synthetic(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    use axiom_ontology_store_pg::usecase::{ReplacePublished, seed_with};
    tenant_guard(&st, &p, &headers, &rid, "ontology").await?;
    // The seed may save and publish an ontology version and writes objects: it needs the same
    // permission as publish plus entity creation.
    require(&st, &p, &rid, Verb::Update, "object_type", "seed_synthetic").await?;
    require(&st, &p, &rid, Verb::Create, "entity", "seed_synthetic").await?;
    let mut tx = tx!(st, p, rid);
    // Never replaces a published ontology that is not the demo one (409, nothing written).
    let r = seed_with(tx.conn(), &p.subject, ReplacePublished::OnlyDemoOrNone).await.map_err(|e| onto_err(&rid, e))?;
    let mut events = Vec::new();
    if let Some(v) = r.published_version {
        events.push(allow_event("ontology_version", v, "create_draft"));
        events.push(allow_event("ontology_version", v, "publish"));
    }
    events.extend(r.written_evidence.iter().map(|id| allow_event("evidence", id, "seed_synthetic")));
    events.extend(r.written_objects.iter().map(|id| allow_event("entity", id, "seed_synthetic")));
    events.extend(r.written_links.iter().map(|id| allow_event("relationship", id, "seed_synthetic")));
    for ev in &events {
        axiom_audit::append(&mut tx, ev).await.map_err(|e| ApiError::internal(&rid, &e.to_string()))?;
    }
    tx.commit().await.map_err(|e| ApiError::internal(&rid, &e.to_string()))?;
    Ok(Json(json!({"synthetic": true, "report": r, "audited_writes": events.len()})))
}

async fn path(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
    Path((id, to)): Path<(String, String)>,
    Query(q): Query<GraphQ>,
) -> Result<Json<Value>, ApiError> {
    tenant_guard(&st, &p, &headers, &rid, "ontology").await?;
    let id = parse_id(&rid, &id)?;
    let to = parse_id(&rid, &to)?;
    let sec = sec_for(&st, &p);
    let req = traversal(id, q);
    let mut tx = tx!(st, p, rid);
    let def = store::published(tx.conn()).await.map_err(|e| onto_err(&rid, e))?.map(|(_, d)| d);
    let found = PgGraph::new(tx.conn()).path(&sec, def.as_ref(), &req, to).await.map_err(|e| onto_err(&rid, e))?;
    tx.commit().await.map_err(|e| ApiError::internal(&rid, &e.to_string()))?;
    // No visible path and a hidden endpoint are the same answer.
    found.map(|g| Json(json!(g))).ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "no visible path", &rid))
}

#[derive(Debug, Deserialize)]
struct EventsQ {
    as_of: Option<chrono::DateTime<Utc>>,
}

async fn events(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<EventsQ>,
) -> Result<Json<Value>, ApiError> {
    tenant_guard(&st, &p, &headers, &rid, "ontology").await?;
    let id = parse_id(&rid, &id)?;
    let sec = sec_for(&st, &p);
    let mut tx = tx!(st, p, rid);
    let def = store::published(tx.conn()).await.map_err(|e| onto_err(&rid, e))?.map(|(_, d)| d);
    let ev = PgGraph::new(tx.conn()).events(&sec, def.as_ref(), id, q.as_of).await.map_err(|e| onto_err(&rid, e))?;
    tx.commit().await.map_err(|e| ApiError::internal(&rid, &e.to_string()))?;
    ev.map(|e| Json(json!({"events": e}))).ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "object not found", &rid))
}
