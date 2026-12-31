//! Data quality rules/results and the access request workflow.

use axiom_catalog::CatalogError;
use axiom_catalog::access::{Decision, RequestStatus, Transition, decide, validate_reason};
use axiom_catalog::quality::{QualitySummary, ResultStatus, RuleKind, Severity, summarize, validate_observed};
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use crate::{corrupt, db};

// ---------- quality ----------

pub async fn add_rule(
    conn: &mut PgConnection,
    asset: Uuid,
    name: &str,
    kind: &RuleKind,
    severity: Severity,
    actor: &str,
) -> Result<Uuid, CatalogError> {
    axiom_catalog::glossary::validate_name(name)?;
    kind.validate()?;
    let params = serde_json::to_value(kind).map_err(|e| CatalogError::Invalid(e.to_string()))?;
    sqlx::query_scalar(
        "INSERT INTO axiom.catalog_quality_rules (asset_id, name, kind, params, severity, created_by) VALUES ($1, $2, $3, $4, $5, $6)
         RETURNING id",
    )
    .bind(asset)
    .bind(name)
    .bind(kind.name())
    .bind(params)
    .bind(severity.as_str())
    .bind(actor)
    .fetch_one(&mut *conn)
    .await
    .map_err(db)
}

/// The asset a rule belongs to (for authorisation before recording a result).
pub async fn rule_asset(conn: &mut PgConnection, rule: Uuid) -> Result<Option<Uuid>, CatalogError> {
    sqlx::query_scalar("SELECT asset_id FROM axiom.catalog_quality_rules WHERE id = $1")
        .bind(rule)
        .fetch_optional(&mut *conn)
        .await
        .map_err(db)
}

pub async fn record_result(
    conn: &mut PgConnection,
    rule: Uuid,
    status: ResultStatus,
    observed: &Value,
    actor: &str,
) -> Result<Uuid, CatalogError> {
    validate_observed(observed)?;
    sqlx::query_scalar("INSERT INTO axiom.catalog_quality_results (rule_id, status, observed, run_by) VALUES ($1, $2, $3, $4) RETURNING id")
        .bind(rule)
        .bind(status.as_str())
        .bind(observed)
        .bind(actor)
        .fetch_one(&mut *conn)
        .await
        .map_err(db)
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RuleWithLatest {
    pub id: Uuid,
    pub name: String,
    pub rule: Value,
    pub severity: String,
    pub enabled: bool,
    pub latest_status: Option<String>,
    pub latest_observed: Option<Value>,
    pub latest_run_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AssetQuality {
    pub rules: Vec<RuleWithLatest>,
    pub summary: QualitySummary,
}

fn severity(s: &str) -> Result<Severity, CatalogError> {
    match s {
        "info" => Ok(Severity::Info),
        "warning" => Ok(Severity::Warning),
        "critical" => Ok(Severity::Critical),
        _ => Err(corrupt("severity")),
    }
}

fn result_status(s: &str) -> Result<ResultStatus, CatalogError> {
    match s {
        "pass" => Ok(ResultStatus::Pass),
        "fail" => Ok(ResultStatus::Fail),
        "error" => Ok(ResultStatus::Error),
        _ => Err(corrupt("result status")),
    }
}

pub async fn quality(conn: &mut PgConnection, asset: Uuid) -> Result<AssetQuality, CatalogError> {
    let rows = sqlx::query(
        "SELECT r.id, r.name, r.params, r.severity, r.enabled, l.status AS latest_status, l.observed AS latest_observed, l.run_at
         FROM axiom.catalog_quality_rules r
         LEFT JOIN LATERAL (SELECT status, observed, run_at FROM axiom.catalog_quality_results x
                            WHERE x.tenant_id = r.tenant_id AND x.rule_id = r.id ORDER BY run_at DESC, id DESC LIMIT 1) l ON true
         WHERE r.asset_id = $1 ORDER BY r.name",
    )
    .bind(asset)
    .fetch_all(&mut *conn)
    .await
    .map_err(db)?;
    let mut rules = Vec::with_capacity(rows.len());
    let mut latest = Vec::new();
    for r in &rows {
        let rule = RuleWithLatest {
            id: r.try_get("id").map_err(db)?,
            name: r.try_get("name").map_err(db)?,
            rule: r.try_get("params").map_err(db)?,
            severity: r.try_get("severity").map_err(db)?,
            enabled: r.try_get("enabled").map_err(db)?,
            latest_status: r.try_get("latest_status").map_err(db)?,
            latest_observed: r.try_get("latest_observed").map_err(db)?,
            latest_run_at: r.try_get("run_at").map_err(db)?,
        };
        if rule.enabled {
            latest.push((severity(&rule.severity)?, rule.latest_status.as_deref().map(result_status).transpose()?));
        }
        rules.push(rule);
    }
    Ok(AssetQuality { summary: summarize(&latest), rules })
}

// ---------- access requests ----------

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RequestRow {
    pub id: Uuid,
    pub asset_id: Uuid,
    pub requester: String,
    pub access: String,
    pub reason: String,
    pub status: RequestStatus,
    pub decided_by: Option<String>,
    pub decided_at: Option<DateTime<Utc>>,
    pub decision_note: Option<String>,
    pub created_at: DateTime<Utc>,
}

const REQ_COLS: &str = "id, asset_id, requester, access, reason, status, decided_by, decided_at, decision_note, created_at";

fn request_row(r: &sqlx::postgres::PgRow) -> Result<RequestRow, CatalogError> {
    let st: String = r.try_get("status").map_err(db)?;
    Ok(RequestRow {
        id: r.try_get("id").map_err(db)?,
        asset_id: r.try_get("asset_id").map_err(db)?,
        requester: r.try_get("requester").map_err(db)?,
        access: r.try_get("access").map_err(db)?,
        reason: r.try_get("reason").map_err(db)?,
        status: RequestStatus::parse(&st).ok_or_else(|| corrupt("request status"))?,
        decided_by: r.try_get("decided_by").map_err(db)?,
        decided_at: r.try_get("decided_at").map_err(db)?,
        decision_note: r.try_get("decision_note").map_err(db)?,
        created_at: r.try_get("created_at").map_err(db)?,
    })
}

/// Open a request. Needs the requester bound as the transaction's principal (trigger-checked).
pub async fn create_request(conn: &mut PgConnection, asset: Uuid, requester: &str, reason: &str) -> Result<Uuid, CatalogError> {
    validate_reason(reason)?;
    sqlx::query_scalar("INSERT INTO axiom.catalog_access_requests (asset_id, requester, reason) VALUES ($1, $2, $3) RETURNING id")
        .bind(asset)
        .bind(requester)
        .bind(reason)
        .fetch_one(&mut *conn)
        .await
        .map_err(db)
}

pub async fn get_request(conn: &mut PgConnection, id: Uuid) -> Result<Option<RequestRow>, CatalogError> {
    let r = sqlx::query(sqlf!("SELECT {REQ_COLS} FROM axiom.catalog_access_requests WHERE id = $1 FOR UPDATE"))
        .bind(id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(db)?;
    r.as_ref().map(request_row).transpose()
}

/// Requests, newest first, optionally by status (unfiltered; callers filter by visibility).
pub async fn list_requests(conn: &mut PgConnection, status: Option<RequestStatus>, limit: i64) -> Result<Vec<RequestRow>, CatalogError> {
    let rows = sqlx::query(sqlf!(
        "SELECT {REQ_COLS} FROM axiom.catalog_access_requests WHERE ($1::text IS NULL OR status = $1) ORDER BY created_at DESC, id LIMIT $2"
    ))
    .bind(status.map(RequestStatus::as_str))
    .bind(limit.clamp(1, 1000))
    .fetch_all(&mut *conn)
    .await
    .map_err(db)?;
    rows.iter().map(request_row).collect()
}

/// Outcome of a decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Decided {
    pub status: RequestStatus,
    pub grant_id: Option<Uuid>,
    pub grant_expires_at: Option<DateTime<Utc>>,
}

/// Decide a pending request as `approver` (bound principal; never the requester). Approval
/// writes a time-boxed grant record in the same transaction.
pub async fn decide_request(conn: &mut PgConnection, id: Uuid, approver: &str, d: &Decision) -> Result<Option<Decided>, CatalogError> {
    let Some(req) = get_request(conn, id).await? else { return Ok(None) };
    let now = Utc::now();
    let Transition { status, grant_expires_at } = decide(req.status, &req.requester, approver, d, now)?;
    sqlx::query(
        "UPDATE axiom.catalog_access_requests SET status = $2, decided_by = $3, decided_at = now(), decision_note = $4 WHERE id = $1",
    )
    .bind(id)
    .bind(status.as_str())
    .bind(approver)
    .bind(&d.note)
    .execute(&mut *conn)
    .await
    .map_err(db)?;
    let mut grant_id = None;
    if let Some(exp) = grant_expires_at {
        let g: Uuid = sqlx::query_scalar(
            "INSERT INTO axiom.catalog_access_grants (request_id, asset_id, grantee, access, granted_by, granted_at, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id",
        )
        .bind(id)
        .bind(req.asset_id)
        .bind(&req.requester)
        .bind(&req.access)
        .bind(approver)
        .bind(now)
        .bind(exp)
        .fetch_one(&mut *conn)
        .await
        .map_err(db)?;
        grant_id = Some(g);
    }
    Ok(Some(Decided { status, grant_id, grant_expires_at }))
}

/// Cancel one's own pending request.
pub async fn cancel_request(conn: &mut PgConnection, id: Uuid, requester: &str) -> Result<bool, CatalogError> {
    let n = sqlx::query(
        "UPDATE axiom.catalog_access_requests SET status = 'cancelled' WHERE id = $1 AND requester = $2 AND status = 'pending'",
    )
    .bind(id)
    .bind(requester)
    .execute(&mut *conn)
    .await
    .map_err(db)?
    .rows_affected();
    Ok(n == 1)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GrantRow {
    pub id: Uuid,
    pub request_id: Uuid,
    pub asset_id: Uuid,
    pub grantee: String,
    pub access: String,
    pub granted_by: String,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}

/// Active (unexpired, unrevoked) grants for a principal.
pub async fn active_grants(conn: &mut PgConnection, grantee: &str) -> Result<Vec<GrantRow>, CatalogError> {
    let rows = sqlx::query(
        "SELECT id, request_id, asset_id, grantee, access, granted_by, expires_at, revoked_at FROM axiom.catalog_access_grants
         WHERE grantee = $1 AND revoked_at IS NULL AND expires_at > now() ORDER BY expires_at",
    )
    .bind(grantee)
    .fetch_all(&mut *conn)
    .await
    .map_err(db)?;
    rows.iter()
        .map(|r| {
            Ok(GrantRow {
                id: r.try_get("id").map_err(db)?,
                request_id: r.try_get("request_id").map_err(db)?,
                asset_id: r.try_get("asset_id").map_err(db)?,
                grantee: r.try_get("grantee").map_err(db)?,
                access: r.try_get("access").map_err(db)?,
                granted_by: r.try_get("granted_by").map_err(db)?,
                expires_at: r.try_get("expires_at").map_err(db)?,
                revoked_at: r.try_get("revoked_at").map_err(db)?,
            })
        })
        .collect()
}
