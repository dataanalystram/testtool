//! Principal status administration (M0.4): disable / offboard / re-activate a person in the
//! caller's tenant.
//!
//! `PUT /api/v1/admin/principals/{subject}/status` `{"status": "disabled"|"offboarded"|"active",
//! "reason": "..."}` and `GET` of the same path. Order: tenant header check, human caller,
//! central decision `Administer` on the `principal` resource (Restricted; today the MFA
//! administrator) with a durable permit redeemed in the business transaction, then
//! `axiom.set_principal_status()`, which re-checks in the database that the bound principal is an
//! MFA human holding `principals.administer` and is not the subject. Every allow and deny is
//! audited. On success this instance refuses the subject's tokens at once; the others within one
//! revocation poll interval (`RevocationHub`). M7 runs of the subject's workflows fail and M5
//! agent sessions acting for the subject refuse from the next check on.

use std::collections::{BTreeMap, BTreeSet};

use axiom_audit::{AuditEvent, Decision as AuditDecision, Outcome, append};
use axiom_authorization::principals::{self, PRINCIPAL_ADMIN_CAPABILITY, PrincipalStatus, PrincipalStoreError};
use axiom_authorization::resource_types::PRINCIPAL;
use axiom_authorization::{Action, Classification, Denied, Resource, SubjectKind, Verb};
use axiom_identity::Principal;
use axiom_tenancy::TenantTx;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::get;
use axum::{Extension, Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{ApiError, AppState, Authenticated, RequestId, audit_denial, bound_principal, check_tenant_header, req_ctx, subject_for};

pub(crate) fn routes() -> Router<AppState> {
    Router::new().route("/v1/admin/principals/{subject}/status", get(get_status).put(put_status))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StatusBody {
    status: String,
    reason: String,
}

fn valid_subject(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && s.chars().all(|c| c.is_ascii_alphanumeric() || "-_.:@".contains(c))
}

fn resource(p: &Principal, subject: &str) -> Resource {
    Resource {
        tenant_id: p.tenant_id.as_uuid(),
        resource_type: PRINCIPAL.into(),
        id: Some(subject.to_string()),
        owner: None,
        classification: Classification::Restricted,
        attributes: BTreeMap::new(),
        fields: BTreeSet::new(),
    }
}

fn forbidden(rid: &RequestId) -> ApiError {
    ApiError::new(StatusCode::FORBIDDEN, "forbidden", "not authorised for this operation", rid)
}

/// Tenant header, human caller, subject syntax; denials audited.
async fn precheck(st: &AppState, p: &Principal, headers: &HeaderMap, rid: &RequestId, subject: &str, action: &str) -> Result<(), ApiError> {
    let ctx = p.tenant_context(&rid.0);
    if let Err(e) = check_tenant_header(p, headers, rid) {
        audit_denial(st, &ctx, PRINCIPAL, Some(subject.to_string()), action, "tenant_mismatch".into()).await;
        return Err(e);
    }
    if subject_for(p).kind != SubjectKind::Human {
        audit_denial(st, &ctx, PRINCIPAL, Some(subject.to_string()), action, "human_required".into()).await;
        return Err(forbidden(rid));
    }
    if !valid_subject(subject) {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "invalid_request", "invalid subject", rid));
    }
    Ok(())
}

/// Durable Administer permit on the principal resource, redeemed in `tx`.
async fn permit(st: &AppState, p: &Principal, rid: &RequestId, subject: &str, action: &str, tx: &mut TenantTx) -> Result<String, ApiError> {
    let s = subject_for(p);
    let res = resource(p, subject);
    let a = Action::new(Verb::Administer, PRINCIPAL);
    let c = req_ctx();
    let permit = match st.inner.enforcer.check_durable(&s, &a, &res, &c, tx).await {
        Ok(permit) => permit,
        Err(Denied(d)) => {
            audit_denial(st, &p.tenant_context(&rid.0), PRINCIPAL, Some(subject.to_string()), action, d.policy_ref()).await;
            return Err(forbidden(rid));
        }
    };
    let policy = permit.decision().policy_ref();
    let auth = st.inner.enforcer.redeem_durable(permit, &s, &a, &res, &c, tx).await.map_err(|e| ApiError::internal(rid, &e.to_string()))?;
    auth.ensure_may_commit().map_err(|_| forbidden(rid))?;
    Ok(policy)
}

async fn get_status(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
    Path(subject): Path<String>,
) -> Result<Json<Value>, ApiError> {
    precheck(&st, &p, &headers, &rid, &subject, "read_status").await?;
    let mut tx = st
        .inner
        .tdb
        .begin_as(&p.tenant_context(&rid.0), &bound_principal(&p))
        .await
        .map_err(|e| ApiError::internal(&rid, &e.to_string()))?;
    let policy = permit(&st, &p, &rid, &subject, "read_status", &mut tx).await?;
    let cur = principals::status(&mut tx, &subject).await.map_err(|e| ApiError::internal(&rid, &e.to_string()))?;
    let ev = AuditEvent::new(PRINCIPAL, Some(subject.clone()), "read_status", AuditDecision::Allow, Outcome::Success).policy(policy);
    append(&mut tx, &ev).await.map_err(|e| ApiError::internal(&rid, &e.to_string()))?;
    tx.commit().await.map_err(|e| ApiError::internal(&rid, &e.to_string()))?;
    Ok(Json(match cur {
        None => json!({"subject": subject, "status": "active", "recorded_at": null, "recorded_by": null}),
        Some((s, at, by)) => json!({"subject": subject, "status": s.as_str(), "recorded_at": at, "recorded_by": by}),
    }))
}

async fn put_status(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
    Path(subject): Path<String>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    precheck(&st, &p, &headers, &rid, &subject, "set_status").await?;
    let b: StatusBody = serde_json::from_slice(&body)
        .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid_request", "body must be {\"status\", \"reason\"}", &rid))?;
    let Some(status) = PrincipalStatus::parse(&b.status) else {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "invalid_request", "status must be active, disabled or offboarded", &rid));
    };
    if b.reason.trim().is_empty() || b.reason.len() > 2000 {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "invalid_request", "reason must be 1..=2000 bytes", &rid));
    }
    if subject == p.subject {
        audit_denial(&st, &p.tenant_context(&rid.0), PRINCIPAL, Some(subject.clone()), "set_status", "self_change".into()).await;
        return Err(forbidden(&rid));
    }
    // Administer is decided in memory first, so the capability is never bound for a caller the
    // policy refuses; the durable permit is then redeemed inside the same transaction.
    let s = subject_for(&p);
    let res = resource(&p, &subject);
    let policy_now = st.inner.enforcer.policy_for(p.tenant_id.as_uuid());
    if !axiom_authorization::authorize(&policy_now, &s, &Action::new(Verb::Administer, PRINCIPAL), &res, &req_ctx()).allowed {
        audit_denial(&st, &p.tenant_context(&rid.0), PRINCIPAL, Some(subject.clone()), "set_status", "administer_not_permitted".into())
            .await;
        return Err(forbidden(&rid));
    }
    let bp = bound_principal(&p).with_capability(PRINCIPAL_ADMIN_CAPABILITY);
    let mut tx = st.inner.tdb.begin_as(&p.tenant_context(&rid.0), &bp).await.map_err(|e| ApiError::internal(&rid, &e.to_string()))?;
    let policy = permit(&st, &p, &rid, &subject, "set_status", &mut tx).await?;
    let seq = match principals::set_status(&mut tx, &subject, status, &b.reason).await {
        Ok(seq) => seq,
        Err(PrincipalStoreError::Forbidden) => {
            let _ = tx.rollback().await;
            audit_denial(&st, &p.tenant_context(&rid.0), PRINCIPAL, Some(subject.clone()), "set_status", "db_refused".into()).await;
            return Err(forbidden(&rid));
        }
        Err(PrincipalStoreError::Invalid(m)) => {
            let _ = tx.rollback().await;
            return Err(ApiError::new(StatusCode::BAD_REQUEST, "invalid_request", m, &rid));
        }
        Err(e) => {
            let _ = tx.rollback().await;
            return Err(ApiError::internal(&rid, &e.to_string()));
        }
    };
    let ev = AuditEvent::new(PRINCIPAL, Some(subject.clone()), "set_status", AuditDecision::Allow, Outcome::Success)
        .policy(policy)
        .result_state(status.as_str().as_bytes());
    append(&mut tx, &ev).await.map_err(|e| ApiError::internal(&rid, &e.to_string()))?;
    tx.commit().await.map_err(|e| ApiError::internal(&rid, &e.to_string()))?;
    if let Some(hub) = &st.revocation {
        hub.apply_status(p.tenant_id.as_uuid(), &subject, status);
    }
    Ok(Json(json!({"subject": subject, "status": status.as_str(), "seq": seq})))
}
