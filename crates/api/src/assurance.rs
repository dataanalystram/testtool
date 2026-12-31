//! Assurance API (M9, read-only): the readiness report of one CI run, loaded at startup with
//! [`crate::AppState::with_assurance_report`] after `axiom_assurance::Report::load_verified`
//! checked it against its evidence ledger. Readiness evidence only, never a certification; every
//! response carries the report's title and disclaimer.
//!
//! Every route: tenant header must match the token (403 `tenant_mismatch` + deny audit); central
//! authorization with a bound single-use permit on resource type `assurance_report`
//! (classification confidential; 403 + deny audit when refused); allow audit event in the caller's
//! tenant-bound transaction; RFC 9457 problem bodies for every error.
//!
//! Authorization (M0.4): resource types `assurance_report` (summary, controls, evidence) and
//! `assurance_ai_register` (the AI register) from `axiom_authorization::resource_types`; the
//! default policy grants Read/List on both to the read-only `auditor` role with MFA, plus the MFA
//! administrator's wildcard. Everybody else is refused.

use std::collections::BTreeMap;

use axiom_assurance::matrix::valid_control_id;
use axiom_assurance::{ControlStatus, Report};
use axiom_audit::{AuditEvent, Decision as AuditDecision, Outcome, append};
use axiom_authorization::{Action, Classification, Denied, Resource, Verb};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::get;
use axum::{Extension, Json, Router};
use serde_json::{Value, json};

use crate::{
    ApiError, AppState, Authenticated, RequestId, audit_denial, bound_principal, check_tenant_header, req_ctx, subject_for, tenancy_err,
};

/// Resource type of the readiness report.
pub const ASSURANCE_RESOURCE: &str = axiom_authorization::resource_types::ASSURANCE_REPORT;
/// Resource type of the AI register.
pub const AI_REGISTER_RESOURCE: &str = axiom_authorization::resource_types::ASSURANCE_AI_REGISTER;

pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/assurance/summary", get(summary))
        .route("/v1/assurance/controls", get(list_controls))
        .route("/v1/assurance/controls/{id}", get(get_control))
        .route("/v1/assurance/controls/{id}/evidence", get(control_evidence))
        .route("/v1/assurance/ai-register", get(ai_register))
}

/// Authorise a read of `what` (audit resource id) and append the allow event. Returns the report.
async fn authorise_read(
    st: &AppState,
    rid: &RequestId,
    p: &axiom_identity::Principal,
    headers: &HeaderMap,
    what: &str,
) -> Result<std::sync::Arc<Report>, ApiError> {
    authorise_read_as(st, rid, p, headers, ASSURANCE_RESOURCE, what).await
}

/// [`authorise_read`] on resource type `rtype`.
async fn authorise_read_as(
    st: &AppState,
    rid: &RequestId,
    p: &axiom_identity::Principal,
    headers: &HeaderMap,
    rtype: &'static str,
    what: &str,
) -> Result<std::sync::Arc<Report>, ApiError> {
    let ctx = p.tenant_context(&rid.0);
    if let Err(e) = check_tenant_header(p, headers, rid) {
        audit_denial(st, &ctx, rtype, Some(what.to_string()), "read", "tenant_mismatch".into()).await;
        return Err(e);
    }
    let resource = Resource {
        tenant_id: p.tenant_id.as_uuid(),
        resource_type: rtype.into(),
        id: Some(what.to_string()),
        owner: None,
        classification: Classification::Confidential,
        attributes: BTreeMap::new(),
        fields: Default::default(),
    };
    let subject = subject_for(p);
    let action = Action::new(Verb::Read, rtype);
    let c = req_ctx();
    let permit = match st.inner.enforcer.check(&subject, &action, &resource, &c) {
        Ok(permit) => permit,
        Err(Denied(d)) => {
            audit_denial(st, &ctx, rtype, Some(what.to_string()), "read", d.policy_ref()).await;
            return Err(ApiError::new(StatusCode::FORBIDDEN, "forbidden", "not authorised for this operation", rid));
        }
    };
    let policy_ref = permit.decision().policy_ref();
    st.inner.enforcer.redeem(permit, &subject, &action, &resource, &c).map_err(|e| ApiError::internal(rid, &e.to_string()))?;
    let Some(report) = st.assurance.clone() else {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "assurance_report_unavailable",
            "no verified readiness report is loaded on this instance",
            rid,
        ));
    };
    let mut tx = st.inner.tdb.begin_as(&ctx, &bound_principal(p)).await.map_err(|e| tenancy_err(rid, e))?;
    let ev = AuditEvent::new(rtype, Some(what.to_string()), "read", AuditDecision::Allow, Outcome::Success).policy(policy_ref);
    append(&mut tx, &ev).await.map_err(|e| ApiError::internal(rid, &e.to_string()))?;
    tx.commit().await.map_err(|e| tenancy_err(rid, e))?;
    Ok(report)
}

fn envelope(r: &Report, body: Value) -> Json<Value> {
    Json(json!({
        "title": r.title,
        "disclaimer": r.disclaimer,
        "git_commit": r.git_commit,
        "generated_at": r.generated_at,
        "ledger_head": r.ledger.head,
        "data": body,
    }))
}

fn control_id(id: &str, rid: &RequestId) -> Result<(), ApiError> {
    if valid_control_id(id) {
        Ok(())
    } else {
        Err(ApiError::new(StatusCode::BAD_REQUEST, "invalid_id", "control id must look like AX-<DOMAIN>-<NNN>", rid))
    }
}

async fn summary(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let r = authorise_read(&st, &rid, &p, &headers, "summary").await?;
    let frameworks: Vec<Value> = r
        .frameworks
        .iter()
        .map(|f| {
            json!({
                "column": f.column, "name": f.name, "references": f.references,
                "references_with_tested_control": f.references_with_tested_control,
                "references_with_failing_control": f.references_with_failing_control,
                "references_with_counsel_decision": f.references_with_counsel_decision,
                "controls_by_status": f.controls_by_status,
            })
        })
        .collect();
    let body = json!({
        "ledger": r.ledger, "tests": r.tests, "status_summary": r.status_summary, "frameworks": frameworks,
        "unmapped_suites": r.unmapped_suites, "skipped_checks": r.skip_accounting.len(),
    });
    Ok(envelope(&r, body))
}

async fn list_controls(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
    Query(q): Query<BTreeMap<String, String>>,
) -> Result<Json<Value>, ApiError> {
    let filter = match q.get("status") {
        None => None,
        Some(s) => Some(
            ControlStatus::ALL
                .into_iter()
                .find(|x| x.as_str() == s)
                .ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "invalid_query", "unknown status filter", &rid))?,
        ),
    };
    let r = authorise_read(&st, &rid, &p, &headers, "controls").await?;
    let items: Vec<Value> = r
        .controls
        .iter()
        .filter(|c| filter.is_none_or(|f| c.status == f))
        .map(|c| {
            json!({
                "control_id": c.control_id, "title": c.title, "domain": c.domain, "status": c.status,
                "coverage": c.coverage, "declared": c.declared, "counts": c.counts, "reason": c.reason,
            })
        })
        .collect();
    Ok(envelope(&r, json!({"items": items})))
}

async fn get_control(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    control_id(&id, &rid)?;
    let r = authorise_read(&st, &rid, &p, &headers, &format!("control:{id}")).await?;
    let c = r.control(&id).ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "control not found", &rid))?;
    let body = serde_json::to_value(c).map_err(|e| ApiError::internal(&rid, &e.to_string()))?;
    Ok(envelope(&r, body))
}

async fn control_evidence(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    control_id(&id, &rid)?;
    let r = authorise_read(&st, &rid, &p, &headers, &format!("control:{id}/evidence")).await?;
    let c = r.control(&id).ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "control not found", &rid))?;
    Ok(envelope(&r, json!({"control_id": c.control_id, "status": c.status, "min_target": c.min_target, "evidence": c.evidence})))
}

async fn ai_register(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let r = authorise_read_as(&st, &rid, &p, &headers, AI_REGISTER_RESOURCE, "ai-register").await?;
    let body = serde_json::to_value(&r.ai_register).map_err(|e| ApiError::internal(&rid, &e.to_string()))?;
    Ok(envelope(&r, body))
}
