//! Outcomes API (M6) and the Home feed. Every route:
//! 1. rejects a tenant header naming another tenant (403 `tenant_mismatch` + deny audit);
//! 2. is authorised centrally with a bound, single-use permit (403 + deny audit when refused);
//! 3. runs inside the caller's tenant-bound transaction WITH the authenticated principal bound
//!    (`begin_as`), so the block-H triggers check authorship, separation of duties and MFA
//!    against the bound principal as well;
//! 4. treats records the caller may not see exactly as missing records (404, hidden == missing);
//! 5. appends an allow audit event in the same transaction; refusals by a rule (separation of
//!    duties, MFA) are audited as denials in their own transaction.
//!
//! Authorization borrows existing grants until WS A adds outcome resource types (documented in
//! docs/outcomes/M6_OUTCOMES.md): reads `list entity`; measurement, recommendations, ledger
//! recording and reversal `list entity` + `create entity` (a reversal additionally never by the
//! entry's author, and with MFA for a certified entry); action ingestion `create entity`;
//! definitions and contracts `create object_type`; contract approval and ledger certification
//! `approve object_type` (today only the MFA-bound administrator) and never the author.

use std::collections::{BTreeMap, BTreeSet};

use axiom_authorization::{Action, Classification, Denied, Resource, Verb};
use axiom_identity::Principal;
use axiom_intelligence::IntelError;
use axiom_ontology::{OntologyError, SecurityContext};
use axiom_outcomes::actions::ActionTakenEvent;
use axiom_outcomes::feed::FeedStatus;
use axiom_outcomes_store_pg::recommendations::NewRecommendation;
use axiom_outcomes_store_pg::{
    Error as StoreError, actions, analysis, contracts, definitions, feed, ledger, observations, reader, recommendations,
};
use axiom_tenancy::TenantTx;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use chrono::{DateTime, NaiveDate, Utc};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{ApiError, AppState, Authenticated, RequestId, audit_denial, bound_principal, check_tenant_header, req_ctx, subject_for};

/// Largest accepted request body (definition documents are capped lower by their parsers).
const BODY_LIMIT: usize = 128 * 1024;
/// Outcome names that would collide with static route segments.
const RESERVED_NAMES: &[&str] = &["actions", "contracts", "ledger"];

pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/outcomes", get(list_outcomes).post(save_outcome))
        .route("/v1/outcomes/actions", post(ingest_action))
        .route("/v1/outcomes/contracts", get(list_contracts).post(save_contract))
        .route("/v1/outcomes/contracts/{name}", get(get_contract))
        .route("/v1/outcomes/contracts/{name}/versions/{version}/approve", post(approve_contract))
        .route("/v1/outcomes/ledger", get(list_ledger))
        .route("/v1/outcomes/ledger/totals", get(ledger_totals))
        .route("/v1/outcomes/ledger/contracted", post(record_contracted))
        .route("/v1/outcomes/ledger/estimated", post(record_estimated))
        .route("/v1/outcomes/ledger/{id}/certify", post(certify_entry))
        .route("/v1/outcomes/ledger/{id}/reverse", post(reverse_entry))
        .route("/v1/outcomes/{name}", get(get_outcome))
        .route("/v1/outcomes/{name}/measure", post(measure))
        .route("/v1/outcomes/{name}/recommendations", get(list_recommendations).post(create_recommendation))
        .route("/v1/feed", get(get_feed))
        .route("/v1/feed/{id}/done", post(feed_done))
        .route("/v1/feed/{id}/remind", post(feed_remind))
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
}

pub(crate) fn sec_for(st: &AppState, p: &Principal) -> SecurityContext {
    SecurityContext::new(subject_for(p), st.enforcer().policy_for(p.tenant_id.as_uuid()), crate::ontology::markings_for(p))
}

pub(crate) fn not_found(rid: &RequestId) -> ApiError {
    ApiError::new(StatusCode::NOT_FOUND, "not_found", "not found", rid)
}

fn store_err(rid: &RequestId, e: StoreError) -> ApiError {
    match e {
        StoreError::Invalid(issues) => {
            ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed", serde_json::to_string(&issues).unwrap_or_default(), rid)
        }
        StoreError::NotFound => not_found(rid),
        StoreError::Forbidden(m) => ApiError::new(StatusCode::FORBIDDEN, "forbidden", m, rid),
        StoreError::Conflict(m) => ApiError::new(StatusCode::CONFLICT, "conflict", m, rid),
        StoreError::Unprocessable(m) => ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "unprocessable", m, rid),
        StoreError::Intel(e) => match *e {
            axiom_intelligence_store_pg::Error::Intel(IntelError::Invalid(issues))
            | axiom_intelligence_store_pg::Error::Ontology(OntologyError::Invalid(issues)) => ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "validation_failed",
                serde_json::to_string(&issues).unwrap_or_default(),
                rid,
            ),
            axiom_intelligence_store_pg::Error::Ontology(OntologyError::TooLarge(m)) => {
                ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "query_too_large", m, rid)
            }
            axiom_intelligence_store_pg::Error::Ontology(OntologyError::NotFound) => not_found(rid),
            other => ApiError::internal(rid, &other.to_string()),
        },
        other => ApiError::internal(rid, &other.to_string()),
    }
}

/// Map a store result; a refusal by a rule (separation of duties, MFA, markings) is audited.
pub(crate) async fn check<T>(
    st: &AppState,
    p: &Principal,
    rid: &RequestId,
    what: (&str, Option<String>, &str),
    r: Result<T, StoreError>,
) -> Result<T, ApiError> {
    match r {
        Ok(v) => Ok(v),
        Err(e) => Err(fail(st, p, rid, what, e).await),
    }
}

async fn fail(st: &AppState, p: &Principal, rid: &RequestId, what: (&str, Option<String>, &str), e: StoreError) -> ApiError {
    if let StoreError::Forbidden(_) = &e {
        audit_denial(st, &p.tenant_context(&rid.0), what.0, what.1, what.2, "outcomes_rule".into()).await;
    }
    store_err(rid, e)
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
            st.enforcer().redeem(permit, &subject, &action, &resource, &c).map_err(|e| ApiError::internal(rid, &e.to_string()))?;
            Ok(policy)
        }
        Err(Denied(d)) => {
            audit_denial(st, &p.tenant_context(&rid.0), audit_rtype, None, action_name, d.policy_ref()).await;
            Err(ApiError::new(StatusCode::FORBIDDEN, "forbidden", "not authorised for this operation", rid))
        }
    }
}

/// Reads: `list entity`.
pub(crate) async fn require_read(st: &AppState, p: &Principal, rid: &RequestId, rtype: &str, action: &str) -> Result<String, ApiError> {
    require(st, p, rid, Verb::List, "entity", rtype, action).await
}

/// Writes derived from data the caller reads: `list entity` + `create entity`.
pub(crate) async fn require_write(st: &AppState, p: &Principal, rid: &RequestId, rtype: &str, action: &str) -> Result<String, ApiError> {
    let a = require(st, p, rid, Verb::List, "entity", rtype, action).await?;
    let b = require(st, p, rid, Verb::Create, "entity", rtype, action).await?;
    Ok(format!("{a}+{b}"))
}

pub(crate) async fn guard(st: &AppState, p: &Principal, headers: &HeaderMap, rid: &RequestId, action: &str) -> Result<(), ApiError> {
    if let Err(e) = check_tenant_header(p, headers, rid) {
        audit_denial(st, &p.tenant_context(&rid.0), "outcomes", None, action, "tenant_mismatch".into()).await;
        return Err(e);
    }
    Ok(())
}

pub(crate) async fn begin(st: &AppState, p: &Principal, rid: &RequestId) -> Result<TenantTx, ApiError> {
    st.inner.tdb.begin_as(&p.tenant_context(&rid.0), &bound_principal(p)).await.map_err(|e| ApiError::internal(rid, &e.to_string()))
}

pub(crate) async fn audit_and_commit(mut tx: TenantTx, rid: &RequestId, ev: axiom_audit::AuditEvent) -> Result<(), ApiError> {
    axiom_audit::append(&mut tx, &ev).await.map_err(|e| ApiError::internal(rid, &e.to_string()))?;
    tx.commit().await.map_err(|e| ApiError::internal(rid, &e.to_string()))
}

pub(crate) fn allow(rtype: &str, id: Option<String>, action: &str, policy: String) -> axiom_audit::AuditEvent {
    axiom_audit::AuditEvent::new(rtype, id, action, axiom_audit::Decision::Allow, axiom_audit::Outcome::Success).policy(policy)
}

pub(crate) fn parse<T: DeserializeOwned>(rid: &RequestId, body: &Bytes) -> Result<T, ApiError> {
    serde_json::from_slice(body).map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, "invalid_body", format!("invalid JSON body: {e}"), rid))
}

#[derive(Debug, Deserialize)]
pub(crate) struct Q {
    version: Option<i32>,
    pub(crate) as_of: Option<String>,
    outcome: Option<String>,
}

pub(crate) fn day(rid: &RequestId, s: Option<&str>) -> Result<NaiveDate, ApiError> {
    match s {
        Some(s) => NaiveDate::parse_from_str(s, "%Y-%m-%d")
            .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid_query", "as_of must be YYYY-MM-DD", rid)),
        None => Ok(Utc::now().date_naive()),
    }
}

fn uuid(rid: &RequestId, s: &str) -> Result<Uuid, ApiError> {
    Uuid::parse_str(s).map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid_id", "id must be a UUID", rid))
}

// ---------------------------------------------------------------- outcome definitions

async fn list_outcomes(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    guard(&st, &p, &headers, &rid, "list").await?;
    let policy = require_read(&st, &p, &rid, "outcome", "list").await?;
    let sec = sec_for(&st, &p);
    let mut tx = begin(&st, &p, &rid).await?;
    let v = check(&st, &p, &rid, ("outcome", None, "list"), definitions::list(tx.conn(), &sec).await).await?;
    audit_and_commit(tx, &rid, allow("outcome", None, "list", policy)).await?;
    Ok(Json(json!({"outcomes": v})))
}

async fn save_outcome(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    guard(&st, &p, &headers, &rid, "create").await?;
    let policy = require(&st, &p, &rid, Verb::Create, "object_type", "outcome", "create").await?;
    let name = serde_json::from_slice::<Value>(&body).ok().and_then(|v| v.get("name").and_then(Value::as_str).map(str::to_string));
    if name.as_deref().is_some_and(|n| RESERVED_NAMES.contains(&n)) {
        return Err(ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed", "this outcome name is reserved", &rid));
    }
    let sec = sec_for(&st, &p);
    let mut tx = begin(&st, &p, &rid).await?;
    let v = check(&st, &p, &rid, ("outcome", name, "create"), definitions::save(tx.conn(), &sec, &body).await).await?;
    let ev = allow("outcome", Some(format!("{}@{}", v.name, v.version)), "create", policy).result_state(v.spec_sha256.as_bytes());
    audit_and_commit(tx, &rid, ev).await?;
    Ok((StatusCode::CREATED, Json(json!({"outcome": v}))))
}

async fn get_outcome(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Query(q): Query<Q>,
) -> Result<Json<Value>, ApiError> {
    guard(&st, &p, &headers, &rid, "read").await?;
    let policy = require_read(&st, &p, &rid, "outcome", "read").await?;
    let today = day(&rid, q.as_of.as_deref())?;
    let sec = sec_for(&st, &p);
    let mut tx = begin(&st, &p, &rid).await?;
    let rep =
        check(&st, &p, &rid, ("outcome", Some(name.clone()), "read"), analysis::report(tx.conn(), &sec, &name, q.version, today).await)
            .await?;
    let Some(rep) = rep else {
        let _ = tx.rollback().await;
        return Err(not_found(&rid));
    };
    audit_and_commit(tx, &rid, allow("outcome", Some(format!("{}@{}", rep.outcome.name, rep.outcome.version)), "read", policy)).await?;
    Ok(Json(json!(rep)))
}

async fn measure(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Query(q): Query<Q>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    guard(&st, &p, &headers, &rid, "measure").await?;
    let policy = require_write(&st, &p, &rid, "outcome", "measure").await?;
    let sec = sec_for(&st, &p);
    let mut tx = begin(&st, &p, &rid).await?;
    let m =
        check(&st, &p, &rid, ("outcome", Some(name.clone()), "measure"), observations::measure(tx.conn(), &sec, &name, q.version).await)
            .await?;
    audit_and_commit(tx, &rid, allow("outcome", Some(format!("{}@{}", m.outcome, m.outcome_version)), "measure", policy)).await?;
    Ok((StatusCode::CREATED, Json(json!({"measurement": m}))))
}

async fn list_recommendations(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Result<Json<Value>, ApiError> {
    guard(&st, &p, &headers, &rid, "list_recommendations").await?;
    let policy = require_read(&st, &p, &rid, "outcome", "list_recommendations").await?;
    let sec = sec_for(&st, &p);
    let mut tx = begin(&st, &p, &rid).await?;
    let what = ("outcome", Some(name.clone()), "list_recommendations");
    if check(&st, &p, &rid, what.clone(), definitions::get(tx.conn(), &sec, &name, None).await).await?.is_none() {
        let _ = tx.rollback().await;
        return Err(not_found(&rid));
    }
    let recs = check(&st, &p, &rid, what, recommendations::visible_for(tx.conn(), &reader(&sec), &name).await).await?;
    audit_and_commit(tx, &rid, allow("outcome", Some(name), "list_recommendations", policy)).await?;
    Ok(Json(json!({"recommendations": recs})))
}

async fn create_recommendation(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Query(q): Query<Q>,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    guard(&st, &p, &headers, &rid, "recommend").await?;
    let policy = require_write(&st, &p, &rid, "outcome", "recommend").await?;
    let req: NewRecommendation = parse(&rid, &body)?;
    let today = day(&rid, q.as_of.as_deref())?;
    let sec = sec_for(&st, &p);
    let mut tx = begin(&st, &p, &rid).await?;
    let r = check(
        &st,
        &p,
        &rid,
        ("outcome", Some(name.clone()), "recommend"),
        recommendations::create(tx.conn(), &sec, &name, &req, today).await,
    )
    .await?;
    audit_and_commit(tx, &rid, allow("outcome_recommendation", Some(r.id.to_string()), "create", policy)).await?;
    Ok((StatusCode::CREATED, Json(json!({"recommendation": r}))))
}

// ---------------------------------------------------------------- actions taken

async fn ingest_action(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    guard(&st, &p, &headers, &rid, "ingest").await?;
    let policy = require(&st, &p, &rid, Verb::Create, "entity", "outcome_action", "ingest").await?;
    let ev: ActionTakenEvent = parse(&rid, &body)?;
    let sec = sec_for(&st, &p);
    let mut tx = begin(&st, &p, &rid).await?;
    let r = match actions::ingest(tx.conn(), &sec, &ev, Utc::now()).await {
        Ok(r) => r,
        Err(StoreError::Conflict(m)) => {
            let _ = tx.rollback().await;
            return Err(ApiError::new(StatusCode::CONFLICT, "idempotency_key_reused", m, &rid));
        }
        Err(e) => return Err(fail(&st, &p, &rid, ("outcome_action", Some(ev.event_id.to_string()), "ingest"), e).await),
    };
    let status = if r.created { StatusCode::CREATED } else { StatusCode::OK };
    audit_and_commit(
        tx,
        &rid,
        allow("outcome_action", Some(r.action.id.to_string()), if r.created { "ingest" } else { "ingest_replay" }, policy),
    )
    .await?;
    Ok((status, Json(json!({"action": r.action, "created": r.created}))))
}

// ---------------------------------------------------------------- contracts

async fn list_contracts(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    guard(&st, &p, &headers, &rid, "list").await?;
    let policy = require_read(&st, &p, &rid, "outcome_contract", "list").await?;
    let sec = sec_for(&st, &p);
    let mut tx = begin(&st, &p, &rid).await?;
    let v = check(&st, &p, &rid, ("outcome_contract", None, "list"), contracts::list(tx.conn(), &sec).await).await?;
    audit_and_commit(tx, &rid, allow("outcome_contract", None, "list", policy)).await?;
    Ok(Json(json!({"contracts": v})))
}

async fn save_contract(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    guard(&st, &p, &headers, &rid, "create").await?;
    let policy = require(&st, &p, &rid, Verb::Create, "object_type", "outcome_contract", "create").await?;
    let sec = sec_for(&st, &p);
    let mut tx = begin(&st, &p, &rid).await?;
    let c = check(&st, &p, &rid, ("outcome_contract", None, "create"), contracts::save(tx.conn(), &sec, &body).await).await?;
    let ev = allow("outcome_contract", Some(format!("{}@{}", c.name, c.version)), "create", policy).result_state(c.spec_sha256.as_bytes());
    audit_and_commit(tx, &rid, ev).await?;
    Ok((StatusCode::CREATED, Json(json!({"contract": c}))))
}

async fn get_contract(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Query(q): Query<Q>,
) -> Result<Json<Value>, ApiError> {
    guard(&st, &p, &headers, &rid, "read").await?;
    let policy = require_read(&st, &p, &rid, "outcome_contract", "read").await?;
    let sec = sec_for(&st, &p);
    let mut tx = begin(&st, &p, &rid).await?;
    let c = check(&st, &p, &rid, ("outcome_contract", Some(name.clone()), "read"), contracts::get(tx.conn(), &sec, &name, q.version).await)
        .await?;
    let Some(c) = c else {
        let _ = tx.rollback().await;
        return Err(not_found(&rid));
    };
    audit_and_commit(tx, &rid, allow("outcome_contract", Some(format!("{}@{}", c.name, c.version)), "read", policy)).await?;
    Ok(Json(json!({"contract": c})))
}

async fn approve_contract(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
    Path((name, version)): Path<(String, i32)>,
) -> Result<Json<Value>, ApiError> {
    guard(&st, &p, &headers, &rid, "approve").await?;
    let policy = require(&st, &p, &rid, Verb::Approve, "object_type", "outcome_contract", "approve").await?;
    let sec = sec_for(&st, &p);
    let mut tx = begin(&st, &p, &rid).await?;
    let id = format!("{name}@{version}");
    let c =
        check(&st, &p, &rid, ("outcome_contract", Some(id.clone()), "approve"), contracts::approve(tx.conn(), &sec, &name, version).await)
            .await?;
    let ev = allow("outcome_contract", Some(id), "approve", policy).result_state(c.spec_sha256.as_bytes());
    audit_and_commit(tx, &rid, ev).await?;
    Ok(Json(json!({"contract": c})))
}

// ---------------------------------------------------------------- value ledger

async fn list_ledger(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
    Query(q): Query<Q>,
) -> Result<Json<Value>, ApiError> {
    guard(&st, &p, &headers, &rid, "list").await?;
    let policy = require_read(&st, &p, &rid, "value_ledger", "list").await?;
    let sec = sec_for(&st, &p);
    let mut tx = begin(&st, &p, &rid).await?;
    let v =
        check(&st, &p, &rid, ("value_ledger", None, "list"), ledger::visible(tx.conn(), &reader(&sec), q.outcome.as_deref()).await).await?;
    audit_and_commit(tx, &rid, allow("value_ledger", q.outcome, "list", policy)).await?;
    Ok(Json(json!({"entries": v})))
}

async fn ledger_totals(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
    Query(q): Query<Q>,
) -> Result<Json<Value>, ApiError> {
    guard(&st, &p, &headers, &rid, "totals").await?;
    let policy = require_read(&st, &p, &rid, "value_ledger", "totals").await?;
    let sec = sec_for(&st, &p);
    let mut tx = begin(&st, &p, &rid).await?;
    let t = check(&st, &p, &rid, ("value_ledger", None, "totals"), ledger::totals(tx.conn(), &sec, q.outcome.as_deref()).await).await?;
    audit_and_commit(tx, &rid, allow("value_ledger", q.outcome, "totals", policy)).await?;
    Ok(Json(json!({"totals": t})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ContractedReq {
    contract: String,
    version: i32,
    #[serde(default)]
    idempotency_key: Option<String>,
}

/// The client idempotency key: the body's `idempotency_key`, else the `Idempotency-Key` header
/// (both given and different is a 400).
fn idem_key(rid: &RequestId, headers: &HeaderMap, body_key: Option<String>) -> Result<Option<String>, ApiError> {
    let header = match headers.get("idempotency-key") {
        Some(v) => Some(
            v.to_str()
                .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid_header", "Idempotency-Key must be printable", rid))?
                .to_string(),
        ),
        None => None,
    };
    match (body_key, header) {
        (Some(b), Some(h)) if b != h => {
            Err(ApiError::new(StatusCode::BAD_REQUEST, "invalid_body", "idempotency_key and the Idempotency-Key header differ", rid))
        }
        (Some(b), _) => Ok(Some(b)),
        (None, h) => Ok(h),
    }
}

async fn record_contracted(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    guard(&st, &p, &headers, &rid, "record_contracted").await?;
    let policy = require_write(&st, &p, &rid, "value_ledger", "record_contracted").await?;
    let req: ContractedReq = parse(&rid, &body)?;
    let key = idem_key(&rid, &headers, req.idempotency_key)?;
    let sec = sec_for(&st, &p);
    let mut tx = begin(&st, &p, &rid).await?;
    let what = ("value_ledger", Some(format!("{}@{}", req.contract, req.version)), "record_contracted");
    let r =
        check(&st, &p, &rid, what, ledger::record_contracted(tx.conn(), &sec, &req.contract, req.version, key.as_deref()).await).await?;
    let action = if r.created { "record_contracted" } else { "record_contracted_replay" };
    audit_and_commit(tx, &rid, allow("value_ledger", Some(r.entry.id.to_string()), action, policy)).await?;
    let status = if r.created { StatusCode::CREATED } else { StatusCode::OK };
    Ok((status, Json(json!({"entry": r.entry, "created": r.created}))))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EstimatedReq {
    outcome: String,
    #[serde(default)]
    version: Option<i32>,
    #[serde(default)]
    as_of: Option<String>,
    #[serde(default)]
    idempotency_key: Option<String>,
}

async fn record_estimated(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    guard(&st, &p, &headers, &rid, "record_estimated").await?;
    let policy = require_write(&st, &p, &rid, "value_ledger", "record_estimated").await?;
    let req: EstimatedReq = parse(&rid, &body)?;
    let today = day(&rid, req.as_of.as_deref())?;
    let key = idem_key(&rid, &headers, req.idempotency_key.clone())?;
    let sec = sec_for(&st, &p);
    let mut tx = begin(&st, &p, &rid).await?;
    let what = ("value_ledger", Some(req.outcome.clone()), "record_estimated");
    let r = check(&st, &p, &rid, what, ledger::record_estimated(tx.conn(), &sec, &req.outcome, req.version, today, key.as_deref()).await)
        .await?;
    let action = if r.created { "record_estimated" } else { "record_estimated_replay" };
    audit_and_commit(tx, &rid, allow("value_ledger", Some(r.entry.id.to_string()), action, policy)).await?;
    let status = if r.created { StatusCode::CREATED } else { StatusCode::OK };
    Ok((status, Json(json!({"entry": r.entry, "created": r.created}))))
}

async fn certify_entry(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    guard(&st, &p, &headers, &rid, "certify").await?;
    let policy = require(&st, &p, &rid, Verb::Approve, "object_type", "value_ledger", "certify").await?;
    let id = uuid(&rid, &id)?;
    let sec = sec_for(&st, &p);
    let mut tx = begin(&st, &p, &rid).await?;
    let e = check(&st, &p, &rid, ("value_ledger", Some(id.to_string()), "certify"), ledger::certify(tx.conn(), &sec, id).await).await?;
    audit_and_commit(tx, &rid, allow("value_ledger", Some(id.to_string()), "certify", policy)).await?;
    Ok(Json(json!({"entry": e})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReverseReq {
    reason: String,
}

async fn reverse_entry(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    guard(&st, &p, &headers, &rid, "reverse").await?;
    let policy = require_write(&st, &p, &rid, "value_ledger", "reverse").await?;
    let id = uuid(&rid, &id)?;
    let req: ReverseReq = parse(&rid, &body)?;
    let sec = sec_for(&st, &p);
    let mut tx = begin(&st, &p, &rid).await?;
    let e =
        check(&st, &p, &rid, ("value_ledger", Some(id.to_string()), "reverse"), ledger::reverse(tx.conn(), &sec, id, &req.reason).await)
            .await?;
    audit_and_commit(tx, &rid, allow("value_ledger", Some(e.id.to_string()), "reverse", policy)).await?;
    Ok((StatusCode::CREATED, Json(json!({"entry": e}))))
}

// ---------------------------------------------------------------- Home feed

fn valid_item_id(s: &str) -> bool {
    let hex = s.strip_prefix("ins_").or_else(|| s.strip_prefix("out_"));
    hex.is_some_and(|h| h.len() == 32 && h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}

async fn get_feed(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
    Query(q): Query<Q>,
) -> Result<Json<Value>, ApiError> {
    guard(&st, &p, &headers, &rid, "list").await?;
    let policy = require_read(&st, &p, &rid, "feed", "list").await?;
    let today = day(&rid, q.as_of.as_deref())?;
    let sec = sec_for(&st, &p);
    let mut tx = begin(&st, &p, &rid).await?;
    let items = check(&st, &p, &rid, ("feed", None, "list"), feed::items(tx.conn(), &sec, today, Utc::now()).await).await?;
    audit_and_commit(tx, &rid, allow("feed", None, "list", policy)).await?;
    Ok(Json(json!({"rules_version": axiom_outcomes::feed::FEED_RULES_VERSION, "items": items})))
}

async fn set_feed_state(
    st: &AppState,
    p: &Principal,
    rid: &RequestId,
    id: &str,
    status: FeedStatus,
    remind_at: Option<DateTime<Utc>>,
    as_of: Option<&str>,
) -> Result<Json<Value>, ApiError> {
    let action = status.as_str();
    let policy = require_read(st, p, rid, "feed", action).await?;
    if !valid_item_id(id) {
        return Err(not_found(rid));
    }
    let today = day(rid, as_of)?;
    let sec = sec_for(st, p);
    let mut tx = begin(st, p, rid).await?;
    let it =
        check(st, p, rid, ("feed", Some(id.to_string()), action), feed::set_state(tx.conn(), &sec, id, status, remind_at, today).await)
            .await?;
    audit_and_commit(tx, rid, allow("feed", Some(id.to_string()), action, policy)).await?;
    Ok(Json(json!({"item": it})))
}

async fn feed_done(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<Q>,
) -> Result<Json<Value>, ApiError> {
    guard(&st, &p, &headers, &rid, "done").await?;
    set_feed_state(&st, &p, &rid, &id, FeedStatus::Done, None, q.as_of.as_deref()).await
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RemindReq {
    remind_at: DateTime<Utc>,
}

async fn feed_remind(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<Q>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    guard(&st, &p, &headers, &rid, "reminded").await?;
    let req: RemindReq = parse(&rid, &body)?;
    set_feed_state(&st, &p, &rid, &id, FeedStatus::Reminded, Some(req.remind_at), q.as_of.as_deref()).await
}
