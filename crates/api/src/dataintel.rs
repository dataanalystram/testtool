//! M10 routes, mounted under `/api/v1/data-intel` (and the `/v1` alias): discovery snapshots,
//! drift, capability versions, connection health and testing, credential references,
//! relationship proposals, mapping suggestions / validation / versions / approval workflow, sync,
//! data quality, reconciliation, provenance, identity links and the feed. Every route:
//!
//! * rejects a tenant header naming another tenant (403, audited);
//! * authorises with the central enforcer against the M10 resource types (denials audited,
//!   403 problem+json); a mapping, link or entity the caller may not see is a 404;
//! * runs in one tenant transaction bound to the caller (forced RLS; the database guards see the
//!   principal), with an audit event for every allowed operation;
//! * never calls a connector write path: connection tests, discovery, sync, DQ and
//!   reconciliation are read-only, and operations needing a connector answer 503 when the host
//!   configured no [`DataIntelRuntime`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use axiom_audit::{AuditEvent, Decision as AuditDecision, Outcome, append};
use axiom_authorization::{Action, Classification, Denied, Resource, Subject, SubjectKind, Verb, authorize};
use axiom_cloud::SecretProvider;
use axiom_connector_sdk::connector::Connector;
use axiom_dataintel::dq::DqThresholds;
use axiom_dataintel::identity::MatchConfig;
use axiom_dataintel::mapping::MappingSpec;
use axiom_dataintel::policy::{DATA_MAPPING, DATA_QUALITY, DATA_SCHEMA, IDENTITY_LINK};
use axiom_dataintel::workflow::{Actor, MappingAction};
use axiom_dataintel_store_pg::mappings::MappingRow;
use axiom_dataintel_store_pg::sync::{PageOutcome, SyncOptions};
use axiom_dataintel_store_pg::{StoreError, discovery, identity, mappings, quality, sync};
use axiom_identity::Principal;
use axiom_ontology::security::SecurityContext;
use axiom_ontology::traverse::GraphBackend;
use axiom_tenancy::TenantTx;
use axum::body::Bytes;
use axum::extract::{FromRequestParts, Path, Query};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{ApiError, AppState, Authenticated, RequestId, audit_denial, bound_principal, check_tenant_header, req_ctx, subject_for};

/// What the host supplies so M10 can reach connectors (read-only) and the secret store. Built by
/// the host from its connector configuration; `None` in [`AppState`] = operations answer 503.
pub trait DataIntelRuntime: Send + Sync + fmt::Debug {
    /// The read-only connector for a tenant's connection (None = not configured for the tenant).
    fn connector(&self, tenant: Uuid, connector: &str, connection: &str) -> Option<Arc<dyn Connector>>;
    /// The secret store confined to `tenant`'s namespace (credential references are checked
    /// against it). It must never resolve another tenant's or the platform's secrets: a
    /// deployment-wide store here would let one tenant record (and probe for) another tenant's
    /// secret names.
    fn secrets(&self, tenant: Uuid) -> Arc<dyn SecretProvider>;
}

/// Every route path (the OpenAPI document `docs/api/dataintel.openapi.yaml` lists the same set;
/// a unit test keeps them in step).
pub const PATHS: &[&str] = &[
    "/v1/data-intel/connections",
    "/v1/data-intel/connections/{connector}/{connection}/snapshots",
    "/v1/data-intel/connections/{connector}/{connection}/snapshots/{version}",
    "/v1/data-intel/connections/{connector}/{connection}/drift",
    "/v1/data-intel/connections/{connector}/{connection}/health",
    "/v1/data-intel/connections/{connector}/{connection}/test",
    "/v1/data-intel/connections/{connector}/{connection}/discover",
    "/v1/data-intel/connections/{connector}/{connection}/credentials",
    "/v1/data-intel/connections/{connector}/{connection}/relationships",
    "/v1/data-intel/connections/{connector}/{connection}/suggest",
    "/v1/data-intel/connectors/{connector}/capabilities",
    "/v1/data-intel/relationships/{id}/decision",
    "/v1/data-intel/mappings",
    "/v1/data-intel/mappings/validate",
    "/v1/data-intel/mappings/{id}",
    "/v1/data-intel/mappings/{id}/submit",
    "/v1/data-intel/mappings/{id}/decision",
    "/v1/data-intel/mapping-keys/{key}/versions",
    "/v1/data-intel/mapping-keys/{key}/sync",
    "/v1/data-intel/mapping-keys/{key}/runs",
    "/v1/data-intel/mapping-keys/{key}/quality",
    "/v1/data-intel/mapping-keys/{key}/reconciliations",
    "/v1/data-intel/entities/{id}/provenance",
    "/v1/data-intel/identity/runs",
    "/v1/data-intel/identity/links",
    "/v1/data-intel/identity/links/{id}/decision",
    "/v1/data-intel/feed",
];

pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route(PATHS[0], get(list_connections))
        .route(PATHS[1], get(list_snapshots))
        .route(PATHS[2], get(get_snapshot))
        .route(PATHS[3], get(drift))
        .route(PATHS[4], get(health))
        .route(PATHS[5], post(test_connection))
        .route(PATHS[6], post(discover))
        .route(PATHS[7], get(get_credential).post(rotate_credential))
        .route(PATHS[8], get(relationships))
        .route(PATHS[9], post(suggest))
        .route(PATHS[10], get(capabilities))
        .route(PATHS[11], post(decide_relationship))
        .route(PATHS[12], get(list_mappings).post(create_mapping))
        .route(PATHS[13], post(validate_mapping))
        .route(PATHS[14], get(get_mapping))
        .route(PATHS[15], post(submit_mapping))
        .route(PATHS[16], post(decide_mapping))
        .route(PATHS[17], get(list_versions).post(create_version))
        .route(PATHS[18], post(run_sync))
        .route(PATHS[19], get(list_runs))
        .route(PATHS[20], get(get_quality).post(measure_quality))
        .route(PATHS[21], get(list_reconciliations).post(run_reconciliation))
        .route(PATHS[22], get(provenance))
        .route(PATHS[23], post(run_identity))
        .route(PATHS[24], get(list_links))
        .route(PATHS[25], post(decide_link))
        .route(PATHS[26], get(feed))
}

struct Cx {
    st: AppState,
    rid: RequestId,
    p: Principal,
}

impl fmt::Debug for Cx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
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

fn area_of(path: &str) -> &'static str {
    if path.contains("/identity/") {
        IDENTITY_LINK
    } else if path.contains("/mappings") || (path.contains("/mapping-keys/") && path.ends_with("/versions")) {
        DATA_MAPPING
    } else if path.contains("/mapping-keys/") || path.contains("/entities/") || path.ends_with("/feed") {
        DATA_QUALITY
    } else {
        DATA_SCHEMA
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

fn class_of(s: &str) -> Classification {
    Classification::parse(s).unwrap_or(Classification::Restricted)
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
    fn unavailable(&self) -> ApiError {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "connectors_unavailable",
            "no connector is configured for this connection",
            &self.rid,
        )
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
            StoreError::Conflict(m) => ApiError::new(StatusCode::CONFLICT, "conflict", m, &self.rid),
            StoreError::Invalid(m) => self.bad(m),
            StoreError::Connector(m) => ApiError::new(StatusCode::BAD_GATEWAY, "connector_failed", m, &self.rid),
            StoreError::Forbidden(m) => {
                self.deny(rtype, id, action, format!("dataintel:{}", m.chars().take(120).collect::<String>())).await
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
    async fn human_only(&self, rtype: &str, action: &str) -> Result<(), ApiError> {
        if self.subject().kind != SubjectKind::Human {
            return Err(self.deny(rtype, None, action, "dataintel:human_only".into()).await);
        }
        Ok(())
    }
    fn typed(&self, rtype: &str, id: Option<String>) -> Resource {
        labelled(self.tenant(), rtype, id, Classification::Internal, &[], None)
    }
    fn mapping_res(&self, m: &MappingRow) -> Resource {
        labelled(self.tenant(), DATA_MAPPING, Some(m.id.to_string()), class_of(&m.classification), &m.markings, Some(&m.author))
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
    fn runtime(&self) -> Result<Arc<dyn DataIntelRuntime>, ApiError> {
        self.st.dataintel.clone().ok_or_else(|| self.unavailable())
    }
    fn connector(&self, connector: &str, connection: &str) -> Result<Arc<dyn Connector>, ApiError> {
        self.runtime()?.connector(self.tenant(), connector, connection).ok_or_else(|| self.unavailable())
    }
    /// A mapping the caller may read (404 otherwise, the same as a missing one).
    async fn visible_mapping(&self, tx: &mut TenantTx, id: Uuid) -> Result<MappingRow, ApiError> {
        match mappings::get(tx, id).await {
            Ok(Some(m)) if self.allowed(Verb::Read, &self.mapping_res(&m)) => Ok(m),
            Ok(_) => Err(self.not_found()),
            Err(e) => Err(self.internal(&e.to_string())),
        }
    }
    async fn visible_active(&self, tx: &mut TenantTx, key: &str) -> Result<Option<MappingRow>, ApiError> {
        let versions = mappings::versions(tx, key).await.map_err(|e| self.internal(&e.to_string()))?;
        match versions.first() {
            Some(m) if self.allowed(Verb::Read, &self.mapping_res(m)) => Ok(Some(m.clone())),
            _ => Err(self.not_found()),
        }
    }
    fn actor(&self) -> Actor<'_> {
        let s = self.subject();
        Actor {
            id: &self.p.subject,
            human: s.kind == SubjectKind::Human,
            steward: s.roles.contains(axiom_authorization::DATA_STEWARD_ROLE),
        }
    }
}

fn parse<T: serde::de::DeserializeOwned>(cx: &Cx, body: &Bytes) -> Result<T, ApiError> {
    serde_json::from_slice(body).map_err(|e| cx.bad(format!("invalid body: {e}")))
}

fn mapping_json(m: &MappingRow) -> Value {
    serde_json::to_value(m).unwrap_or(Value::Null)
}

type R = Result<Json<Value>, ApiError>;
type RC = Result<(StatusCode, Json<Value>), ApiError>;

async fn read_schema(cx: &Cx, action: &str) -> Result<(TenantTx, String), ApiError> {
    let policy = cx.permit(Verb::Read, &cx.typed(DATA_SCHEMA, None), action).await?;
    Ok((cx.tx().await?, policy))
}

async fn list_connections(cx: Cx) -> R {
    let policy = cx.permit(Verb::List, &cx.typed(DATA_SCHEMA, None), "list").await?;
    let mut tx = cx.tx().await?;
    let all = discovery::connections(&mut tx).await.map_err(|e| cx.internal(&e.to_string()))?;
    let items: Vec<Value> = all.iter().map(|(c, n, v)| json!({"connector": c, "connection": n, "latest_snapshot_version": v})).collect();
    cx.audit(&mut tx, DATA_SCHEMA, "*", "list", policy, None).await?;
    cx.commit(tx).await?;
    Ok(Json(json!({"items": items})))
}

async fn list_snapshots(cx: Cx, Path((connector, connection)): Path<(String, String)>) -> R {
    let (mut tx, policy) = read_schema(&cx, "read").await?;
    let rows = match discovery::list(&mut tx, &connector, &connection).await {
        Ok(r) => r,
        Err(e) => return Err(cx.store_err(e, DATA_SCHEMA, None, "read").await),
    };
    cx.audit(&mut tx, DATA_SCHEMA, &format!("{connector}/{connection}"), "read_snapshots", policy, None).await?;
    cx.commit(tx).await?;
    Ok(Json(json!({"items": rows})))
}

async fn get_snapshot(cx: Cx, Path((connector, connection, version)): Path<(String, String, i32)>) -> R {
    let (mut tx, policy) = read_schema(&cx, "read").await?;
    let row = discovery::by_version(&mut tx, &connector, &connection, version)
        .await
        .map_err(|e| cx.internal(&e.to_string()))?
        .ok_or_else(|| cx.not_found())?;
    let body = discovery::schema(&mut tx, row.id).await.map_err(|e| cx.internal(&e.to_string()))?;
    cx.audit(&mut tx, DATA_SCHEMA, &row.id.to_string(), "read_snapshot", policy, None).await?;
    cx.commit(tx).await?;
    Ok(Json(json!({"snapshot": row, "schema": body, "counts": body.as_ref().map(|b| b.counts())})))
}

async fn drift(cx: Cx, Path((connector, connection)): Path<(String, String)>) -> R {
    let (mut tx, policy) = read_schema(&cx, "read").await?;
    let items = discovery::drift_events(&mut tx, &connector, &connection, 200).await.map_err(|e| cx.internal(&e.to_string()))?;
    cx.audit(&mut tx, DATA_SCHEMA, &format!("{connector}/{connection}"), "read_drift", policy, None).await?;
    cx.commit(tx).await?;
    Ok(Json(json!({"items": items})))
}

async fn health(cx: Cx, Path((connector, connection)): Path<(String, String)>) -> R {
    let (mut tx, policy) = read_schema(&cx, "read").await?;
    let h = match discovery::health(&mut tx, &connector, &connection).await {
        Ok(h) => h,
        Err(e) => return Err(cx.store_err(e, DATA_SCHEMA, None, "read").await),
    };
    cx.audit(&mut tx, DATA_SCHEMA, &format!("{connector}/{connection}"), "read_health", policy, None).await?;
    cx.commit(tx).await?;
    Ok(Json(serde_json::to_value(h).unwrap_or(Value::Null)))
}

async fn test_connection(cx: Cx, Path((connector, connection)): Path<(String, String)>) -> R {
    let res = cx.typed(DATA_SCHEMA, Some(format!("{connector}/{connection}")));
    let c = cx.connector(&connector, &connection)?;
    let mut tx = cx.tx().await?;
    let policy = cx.permit_durable(Verb::Update, &res, "test_connection", &mut tx).await?;
    let t = match discovery::test_and_record(&mut tx, c.as_ref(), &connection, &cx.p.subject).await {
        Ok(t) => t,
        Err(e) => return Err(cx.store_err(e, DATA_SCHEMA, res.id.clone(), "test_connection").await),
    };
    cx.audit(&mut tx, DATA_SCHEMA, &format!("{connector}/{connection}"), "test_connection", policy, None).await?;
    cx.commit(tx).await?;
    Ok(Json(serde_json::to_value(t).unwrap_or(Value::Null)))
}

async fn discover(cx: Cx, Path((connector, connection)): Path<(String, String)>) -> R {
    let res = cx.typed(DATA_SCHEMA, Some(format!("{connector}/{connection}")));
    let c = cx.connector(&connector, &connection)?;
    let mut tx = cx.tx().await?;
    let policy = cx.permit_durable(Verb::Update, &res, "discover", &mut tx).await?;
    let run = match discovery::discover_and_record(&mut tx, c.as_ref(), &connection, &cx.p.subject).await {
        Ok(r) => r,
        Err(e) => return Err(cx.store_err(e, DATA_SCHEMA, res.id.clone(), "discover").await),
    };
    let state = run.outcome.as_ref().map(|o| o.snapshot.fingerprint.clone()).unwrap_or_default();
    cx.audit(&mut tx, DATA_SCHEMA, &format!("{connector}/{connection}"), "discover", policy, Some(state.as_bytes())).await?;
    cx.commit(tx).await?;
    Ok(Json(serde_json::to_value(run).unwrap_or(Value::Null)))
}

async fn get_credential(cx: Cx, Path((connector, connection)): Path<(String, String)>) -> R {
    let (mut tx, policy) = read_schema(&cx, "read").await?;
    let cur = discovery::current_credential(&mut tx, &connector, &connection).await.map_err(|e| cx.internal(&e.to_string()))?;
    cx.audit(&mut tx, DATA_SCHEMA, &format!("{connector}/{connection}"), "read_credential_ref", policy, None).await?;
    cx.commit(tx).await?;
    Ok(Json(json!({"version": cur.as_ref().map(|c| c.0), "secret_ref": cur.map(|c| c.1)})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialBody {
    secret_ref: String,
}

async fn rotate_credential(cx: Cx, Path((connector, connection)): Path<(String, String)>, body: Bytes) -> RC {
    cx.human_only(DATA_SCHEMA, "rotate_credential").await?;
    // Rotation is an MFA human action (the database guard says the same); refuse before the
    // secret store is consulted so a caller without MFA learns nothing about which names exist.
    if !cx.subject().mfa {
        return Err(cx.deny(DATA_SCHEMA, None, "rotate_credential", "dataintel:mfa_required".into()).await);
    }
    let b: CredentialBody = parse(&cx, &body)?;
    let secrets = cx.runtime()?.secrets(cx.tenant());
    let res = cx.typed(DATA_SCHEMA, Some(format!("{connector}/{connection}")));
    let mut tx = cx.tx().await?;
    let policy = cx.permit_durable(Verb::Update, &res, "rotate_credential", &mut tx).await?;
    let v = match discovery::rotate_credential(&mut tx, secrets.as_ref(), &connector, &connection, &b.secret_ref, &cx.p.subject).await {
        Ok(v) => v,
        Err(e) => return Err(cx.store_err(e, DATA_SCHEMA, res.id.clone(), "rotate_credential").await),
    };
    cx.audit(&mut tx, DATA_SCHEMA, &format!("{connector}/{connection}@{v}"), "rotate_credential", policy, Some(b.secret_ref.as_bytes()))
        .await?;
    cx.commit(tx).await?;
    Ok((StatusCode::CREATED, Json(json!({"version": v, "secret_ref": b.secret_ref}))))
}

async fn relationships(cx: Cx, Path((connector, connection)): Path<(String, String)>) -> R {
    let (mut tx, policy) = read_schema(&cx, "read").await?;
    let items = identity::proposals(&mut tx, &connector, &connection).await.map_err(|e| cx.internal(&e.to_string()))?;
    cx.audit(&mut tx, DATA_SCHEMA, &format!("{connector}/{connection}"), "read_relationships", policy, None).await?;
    cx.commit(tx).await?;
    Ok(Json(json!({"items": items})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RelDecision {
    approve: bool,
    #[serde(default)]
    link_type: Option<String>,
}

async fn decide_relationship(cx: Cx, Path(id): Path<String>, body: Bytes) -> R {
    cx.human_only(DATA_SCHEMA, "decide_relationship").await?;
    let id = cx.uuid(&id)?;
    let b: RelDecision = parse(&cx, &body)?;
    let res = cx.typed(DATA_SCHEMA, Some(id.to_string()));
    let mut tx = cx.tx().await?;
    let policy = cx.permit_durable(Verb::Approve, &res, "decide_relationship", &mut tx).await?;
    let v = match identity::decide_proposal(&mut tx, id, b.approve, b.link_type.as_deref()).await {
        Ok(v) => v,
        Err(e) => return Err(cx.store_err(e, DATA_SCHEMA, res.id.clone(), "decide_relationship").await),
    };
    cx.audit(&mut tx, DATA_SCHEMA, &id.to_string(), if b.approve { "approve_relationship" } else { "reject_relationship" }, policy, None)
        .await?;
    cx.commit(tx).await?;
    Ok(Json(v))
}

async fn capabilities(cx: Cx, Path(connector): Path<String>) -> R {
    let (mut tx, policy) = read_schema(&cx, "read").await?;
    let items = discovery::capabilities(&mut tx, &connector).await.map_err(|e| cx.internal(&e.to_string()))?;
    cx.audit(&mut tx, DATA_SCHEMA, &connector, "read_capabilities", policy, None).await?;
    cx.commit(tx).await?;
    Ok(Json(json!({"items": items})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SuggestBody {
    object: String,
    target_type: String,
}

async fn suggest(cx: Cx, Path((connector, connection)): Path<(String, String)>, body: Bytes) -> R {
    let b: SuggestBody = parse(&cx, &body)?;
    let policy = cx.permit(Verb::Create, &cx.typed(DATA_MAPPING, None), "suggest").await?;
    let mut tx = cx.tx().await?;
    let snap = discovery::latest(&mut tx, &connector, &connection).await;
    let snap = match snap {
        Ok(Some(s)) => s,
        Ok(None) => return Err(cx.not_found()),
        Err(e) => return Err(cx.store_err(e, DATA_SCHEMA, None, "suggest").await),
    };
    let schema = discovery::schema(&mut tx, snap.id).await.map_err(|e| cx.internal(&e.to_string()))?.ok_or_else(|| cx.not_found())?;
    let def = axiom_ontology_store_pg::store::published(tx.conn()).await.map_err(|e| cx.internal(&e.to_string()))?.map(|(_, d)| d);
    let (Some(obj), Some(def)) = (schema.object(&b.object), def) else { return Err(cx.not_found()) };
    let s = axiom_dataintel::suggest::suggest(&connector, &connection, obj, &def, &b.target_type)
        .ok_or_else(|| cx.bad("unknown target type"))?;
    cx.audit(&mut tx, DATA_MAPPING, &format!("{connector}/{connection}/{}", b.object), "suggest", policy, None).await?;
    cx.commit(tx).await?;
    Ok(Json(json!({"snapshot_version": snap.version, "suggestion": s})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SpecBody {
    spec: MappingSpec,
}

async fn validate_mapping(cx: Cx, body: Bytes) -> R {
    let b: SpecBody = parse(&cx, &body)?;
    let policy = cx.permit(Verb::Read, &cx.typed(DATA_MAPPING, None), "validate").await?;
    let mut tx = cx.tx().await?;
    let v = mappings::validate(&mut tx, &b.spec).await.map_err(|e| cx.internal(&e.to_string()))?;
    cx.audit(&mut tx, DATA_MAPPING, &b.spec.sha256(), "validate", policy, None).await?;
    cx.commit(tx).await?;
    Ok(Json(json!({"valid": v.issues.is_empty(), "issues": v.issues, "snapshot_version": v.snapshot_version})))
}

async fn list_mappings(cx: Cx) -> R {
    let policy = cx.permit(Verb::List, &cx.typed(DATA_MAPPING, None), "list").await?;
    let mut tx = cx.tx().await?;
    let all = mappings::list_latest(&mut tx).await.map_err(|e| cx.internal(&e.to_string()))?;
    let items: Vec<Value> = all.iter().filter(|m| cx.allowed(Verb::Read, &cx.mapping_res(m))).map(mapping_json).collect();
    cx.audit(&mut tx, DATA_MAPPING, "*", "list", policy, None).await?;
    cx.commit(tx).await?;
    Ok(Json(json!({"items": items})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateBody {
    key: String,
    spec: MappingSpec,
}

async fn write_version(cx: Cx, key: String, spec: MappingSpec, new_key: bool) -> RC {
    cx.human_only(DATA_MAPPING, "create").await?;
    let mut tx = cx.tx().await?;
    if !new_key {
        let _ = cx.visible_active(&mut tx, &key).await?;
    }
    let res = labelled(cx.tenant(), DATA_MAPPING, Some(key.clone()), Classification::Internal, &[], Some(&cx.p.subject));
    let policy = cx.permit_durable(Verb::Create, &res, "create", &mut tx).await?;
    let m = match mappings::create_version(&mut tx, &key, &spec, &cx.p.subject).await {
        Ok(m) => m,
        Err(e) => {
            let _ = tx.rollback().await;
            return Err(cx.store_err(e, DATA_MAPPING, Some(key), "create").await);
        }
    };
    cx.audit(&mut tx, DATA_MAPPING, &format!("{}@{}", m.mapping_key, m.version), "create", policy, Some(m.spec_sha256.as_bytes())).await?;
    cx.commit(tx).await?;
    Ok((StatusCode::CREATED, Json(mapping_json(&m))))
}

async fn create_mapping(cx: Cx, body: Bytes) -> RC {
    let b: CreateBody = parse(&cx, &body)?;
    write_version(cx, b.key, b.spec, true).await
}

async fn create_version(cx: Cx, Path(key): Path<String>, body: Bytes) -> RC {
    let b: SpecBody = parse(&cx, &body)?;
    write_version(cx, key, b.spec, false).await
}

async fn list_versions(cx: Cx, Path(key): Path<String>) -> R {
    let policy = cx.permit(Verb::List, &cx.typed(DATA_MAPPING, None), "list").await?;
    let mut tx = cx.tx().await?;
    let all = mappings::versions(&mut tx, &key).await.map_err(|e| cx.internal(&e.to_string()))?;
    let items: Vec<Value> = all.iter().filter(|m| cx.allowed(Verb::Read, &cx.mapping_res(m))).map(mapping_json).collect();
    if items.is_empty() {
        return Err(cx.not_found());
    }
    cx.audit(&mut tx, DATA_MAPPING, &key, "list_versions", policy, None).await?;
    cx.commit(tx).await?;
    Ok(Json(json!({"items": items})))
}

async fn get_mapping(cx: Cx, Path(id): Path<String>) -> R {
    let id = cx.uuid(&id)?;
    let mut tx = cx.tx().await?;
    let m = cx.visible_mapping(&mut tx, id).await?;
    let policy = cx.permit(Verb::Read, &cx.mapping_res(&m), "read").await?;
    let history = mappings::history(&mut tx, id).await.map_err(|e| cx.internal(&e.to_string()))?;
    cx.audit(&mut tx, DATA_MAPPING, &id.to_string(), "read", policy, None).await?;
    cx.commit(tx).await?;
    Ok(Json(json!({"mapping": mapping_json(&m), "history": history})))
}

async fn transition_mapping(cx: Cx, id: String, action: MappingAction, note: Option<String>) -> R {
    cx.human_only(DATA_MAPPING, action.as_str()).await?;
    let id = cx.uuid(&id)?;
    let mut tx = cx.tx().await?;
    let m = cx.visible_mapping(&mut tx, id).await?;
    let verb = if action == MappingAction::Submit { Verb::Update } else { Verb::Approve };
    let policy = cx.permit_durable(verb, &cx.mapping_res(&m), action.as_str(), &mut tx).await?;
    let updated = match mappings::decide(&mut tx, id, action, cx.actor(), note.as_deref()).await {
        Ok(u) => u,
        Err(e) => {
            let _ = tx.rollback().await;
            return Err(cx.store_err(e, DATA_MAPPING, Some(id.to_string()), action.as_str()).await);
        }
    };
    cx.audit(
        &mut tx,
        DATA_MAPPING,
        &format!("{}@{}", updated.mapping_key, updated.version),
        action.as_str(),
        policy,
        Some(updated.status.as_str().as_bytes()),
    )
    .await?;
    cx.commit(tx).await?;
    Ok(Json(mapping_json(&updated)))
}

async fn submit_mapping(cx: Cx, Path(id): Path<String>) -> R {
    transition_mapping(cx, id, MappingAction::Submit, None).await
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DecisionBody {
    decision: String,
    #[serde(default)]
    note: Option<String>,
}

async fn decide_mapping(cx: Cx, Path(id): Path<String>, body: Bytes) -> R {
    let b: DecisionBody = parse(&cx, &body)?;
    let action = match b.decision.as_str() {
        "approve" => MappingAction::Approve,
        "reject" => MappingAction::Reject,
        _ => return Err(cx.bad("decision must be approve or reject")),
    };
    transition_mapping(cx, id, action, b.note).await
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SyncBody {
    #[serde(default)]
    max_pages: Option<u32>,
    #[serde(default)]
    page_size: Option<u32>,
}

async fn run_sync(cx: Cx, Path(key): Path<String>, body: Bytes) -> R {
    let b: SyncBody = if body.is_empty() { SyncBody { max_pages: None, page_size: None } } else { parse(&cx, &body)? };
    let mut tx = cx.tx().await?;
    let m = cx.visible_active(&mut tx, &key).await?.ok_or_else(|| cx.not_found())?;
    let c = cx.connector(&m.connector_id, &m.connection)?;
    let policy = cx.permit_durable(Verb::Update, &cx.mapping_res(&m), "sync", &mut tx).await?;
    cx.audit(&mut tx, DATA_MAPPING, &key, "sync_started", policy, None).await?;
    cx.commit(tx).await?;
    let opts = SyncOptions { page_size: b.page_size.unwrap_or(200).clamp(1, 10_000), synthetic: false };
    let out = sync::sync_all(
        &cx.st.inner.tdb,
        &cx.p.tenant_context(&cx.rid.0),
        &bound_principal(&cx.p),
        c.as_ref(),
        &key,
        opts,
        b.max_pages.unwrap_or(100).clamp(1, 10_000),
    )
    .await;
    match out {
        Ok(o) => Ok(Json(match o {
            PageOutcome::Finished(s) => json!({"state": "finished", "summary": s}),
            PageOutcome::More { run_id, counts } => json!({"state": "more", "run_id": run_id, "counts": counts}),
            PageOutcome::Failed { run_id, error_class, retry_after_seconds } => {
                json!({"state": "failed", "run_id": run_id, "error_class": error_class, "retry_after_seconds": retry_after_seconds})
            }
            PageOutcome::Deferred { until } => json!({"state": "deferred", "until": until}),
        })),
        Err(e) => Err(cx.store_err(e, DATA_MAPPING, Some(key), "sync").await),
    }
}

async fn quality_read(cx: &Cx, tx: &mut TenantTx, key: &str, action: &str) -> Result<String, ApiError> {
    let _ = cx.visible_active(tx, key).await?;
    cx.permit(Verb::Read, &cx.typed(DATA_QUALITY, Some(key.to_string())), action).await
}

async fn list_runs(cx: Cx, Path(key): Path<String>) -> R {
    let mut tx = cx.tx().await?;
    let policy = quality_read(&cx, &mut tx, &key, "read_runs").await?;
    let runs = sync::runs(&mut tx, &key, 50).await.map_err(|e| cx.internal(&e.to_string()))?;
    let cursor = sync::cursor_json(&mut tx, &key).await.map_err(|e| cx.internal(&e.to_string()))?;
    cx.audit(&mut tx, DATA_QUALITY, &key, "read_runs", policy, None).await?;
    cx.commit(tx).await?;
    Ok(Json(json!({"items": runs, "checkpoint": cursor})))
}

async fn get_quality(cx: Cx, Path(key): Path<String>) -> R {
    let mut tx = cx.tx().await?;
    let policy = quality_read(&cx, &mut tx, &key, "read_quality").await?;
    let items = quality::latest_dq(&mut tx, &key).await.map_err(|e| cx.internal(&e.to_string()))?;
    cx.audit(&mut tx, DATA_QUALITY, &key, "read_quality", policy, None).await?;
    cx.commit(tx).await?;
    Ok(Json(json!({"items": items})))
}

async fn measure_quality(cx: Cx, Path(key): Path<String>, body: Bytes) -> R {
    let th: DqThresholds = if body.is_empty() { DqThresholds::default() } else { parse(&cx, &body)? };
    let mut tx = cx.tx().await?;
    let m = cx.visible_active(&mut tx, &key).await?.ok_or_else(|| cx.not_found())?;
    let c = cx.connector(&m.connector_id, &m.connection)?;
    let policy = cx.permit_durable(Verb::Create, &cx.typed(DATA_QUALITY, Some(key.clone())), "measure_quality", &mut tx).await?;
    let metrics = match quality::measure_dq(&mut tx, c.as_ref(), &key, &th, &cx.p.subject).await {
        Ok(x) => x,
        Err(e) => return Err(cx.store_err(e, DATA_QUALITY, Some(key), "measure_quality").await),
    };
    cx.audit(&mut tx, DATA_QUALITY, &key, "measure_quality", policy, None).await?;
    cx.commit(tx).await?;
    Ok(Json(json!({"items": metrics})))
}

async fn list_reconciliations(cx: Cx, Path(key): Path<String>) -> R {
    let mut tx = cx.tx().await?;
    let policy = quality_read(&cx, &mut tx, &key, "read_reconciliations").await?;
    let items = quality::recon_reports(&mut tx, &key, 50).await.map_err(|e| cx.internal(&e.to_string()))?;
    cx.audit(&mut tx, DATA_QUALITY, &key, "read_reconciliations", policy, None).await?;
    cx.commit(tx).await?;
    Ok(Json(json!({"items": items})))
}

async fn run_reconciliation(cx: Cx, Path(key): Path<String>) -> R {
    let mut tx = cx.tx().await?;
    let m = cx.visible_active(&mut tx, &key).await?.ok_or_else(|| cx.not_found())?;
    let c = cx.connector(&m.connector_id, &m.connection)?;
    let policy = cx.permit_durable(Verb::Create, &cx.typed(DATA_QUALITY, Some(key.clone())), "reconcile", &mut tx).await?;
    let report = match quality::reconcile_mapping(&mut tx, c.as_ref(), &key, &cx.p.subject).await {
        Ok(r) => r,
        Err(e) => return Err(cx.store_err(e, DATA_QUALITY, Some(key), "reconcile").await),
    };
    cx.audit(&mut tx, DATA_QUALITY, &key, "reconcile", policy, Some(report.source_checksum.as_bytes())).await?;
    cx.commit(tx).await?;
    Ok(Json(serde_json::to_value(report).unwrap_or(Value::Null)))
}

/// Provenance of an entity the caller can see (current or retired): hidden == missing.
async fn provenance(cx: Cx, Path(id): Path<String>) -> R {
    let id = cx.uuid(&id)?;
    let policy = cx.permit(Verb::Read, &cx.typed(DATA_QUALITY, Some(id.to_string())), "read_provenance").await?;
    let mut tx = cx.tx().await?;
    let def = axiom_ontology_store_pg::store::published(tx.conn()).await.map_err(|e| cx.internal(&e.to_string()))?.map(|(_, d)| d);
    let s = cx.subject();
    let sec = SecurityContext::new(s.clone(), cx.st.enforcer().policy_for(cx.tenant()), s.markings());
    let rows =
        axiom_ontology_store_pg::PgGraph::new(tx.conn()).objects(&[id], Utc::now()).await.map_err(|e| cx.internal(&e.to_string()))?;
    if !rows.first().is_some_and(|o| sec.present(o, def.as_ref()).is_some()) {
        return Err(cx.not_found());
    }
    let items = quality::provenance(&mut tx, id).await.map_err(|e| cx.internal(&e.to_string()))?;
    cx.audit(&mut tx, DATA_QUALITY, &id.to_string(), "read_provenance", policy, None).await?;
    cx.commit(tx).await?;
    Ok(Json(json!({"entity_id": id, "items": items})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct IdentityRunBody {
    left: String,
    right: String,
    config: MatchConfig,
}

async fn run_identity(cx: Cx, body: Bytes) -> RC {
    let b: IdentityRunBody = parse(&cx, &body)?;
    let mut tx = cx.tx().await?;
    let _ = cx.visible_active(&mut tx, &b.left).await?;
    let _ = cx.visible_active(&mut tx, &b.right).await?;
    let policy = cx.permit_durable(Verb::Create, &cx.typed(IDENTITY_LINK, None), "run_identity", &mut tx).await?;
    let s = match identity::run_matching(&mut tx, &b.left, &b.right, &b.config, &cx.p.subject).await {
        Ok(s) => s,
        Err(e) => {
            let _ = tx.rollback().await;
            return Err(cx.store_err(e, IDENTITY_LINK, None, "run_identity").await);
        }
    };
    cx.audit(&mut tx, IDENTITY_LINK, &format!("{}~{}", b.left, b.right), "run_identity", policy, None).await?;
    cx.commit(tx).await?;
    Ok((StatusCode::CREATED, Json(serde_json::to_value(s).unwrap_or(Value::Null))))
}

#[derive(Debug, Deserialize)]
struct LinkQuery {
    #[serde(default)]
    status: Option<String>,
}

async fn list_links(cx: Cx, Query(q): Query<LinkQuery>) -> R {
    if q.status.as_deref().is_some_and(|s| !matches!(s, "accepted" | "review" | "rejected")) {
        return Err(cx.bad("status must be accepted, review or rejected"));
    }
    let policy = cx.permit(Verb::List, &cx.typed(IDENTITY_LINK, None), "list").await?;
    let mut tx = cx.tx().await?;
    let items = identity::links(&mut tx, q.status.as_deref(), 500).await.map_err(|e| cx.internal(&e.to_string()))?;
    cx.audit(&mut tx, IDENTITY_LINK, "*", "list", policy, None).await?;
    cx.commit(tx).await?;
    Ok(Json(json!({"items": items})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LinkDecision {
    accept: bool,
}

async fn decide_link(cx: Cx, Path(id): Path<String>, body: Bytes) -> R {
    cx.human_only(IDENTITY_LINK, "decide_link").await?;
    let id = cx.uuid(&id)?;
    let b: LinkDecision = parse(&cx, &body)?;
    let res = cx.typed(IDENTITY_LINK, Some(id.to_string()));
    let mut tx = cx.tx().await?;
    if identity::link(&mut tx, id).await.map_err(|e| cx.internal(&e.to_string()))?.is_none() {
        return Err(cx.not_found());
    }
    let policy = cx.permit_durable(Verb::Approve, &res, "decide_link", &mut tx).await?;
    let v = match identity::decide_link(&mut tx, id, b.accept).await {
        Ok(v) => v,
        Err(e) => {
            let _ = tx.rollback().await;
            return Err(cx.store_err(e, IDENTITY_LINK, Some(id.to_string()), "decide_link").await);
        }
    };
    cx.audit(&mut tx, IDENTITY_LINK, &id.to_string(), if b.accept { "accept_link" } else { "reject_link" }, policy, None).await?;
    cx.commit(tx).await?;
    Ok(Json(v))
}

async fn feed(cx: Cx) -> R {
    let policy = cx.permit(Verb::List, &cx.typed(DATA_QUALITY, None), "read_feed").await?;
    let mut tx = cx.tx().await?;
    let mut items = quality::feed(&mut tx).await.map_err(|e| cx.internal(&e.to_string()))?;
    // Mapping-scoped items only for mappings the caller can read.
    let visible: BTreeSet<String> = mappings::list_latest(&mut tx)
        .await
        .map_err(|e| cx.internal(&e.to_string()))?
        .iter()
        .filter(|m| cx.allowed(Verb::Read, &cx.mapping_res(m)))
        .map(|m| m.mapping_key.clone())
        .collect();
    items.retain(|i| i.get("mapping_key").and_then(Value::as_str).is_none_or(|k| visible.contains(k)));
    cx.audit(&mut tx, DATA_QUALITY, "*", "read_feed", policy, None).await?;
    cx.commit(tx).await?;
    Ok(Json(json!({"items": items})))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openapi_document_lists_every_route() {
        let doc = include_str!("../../../docs/api/dataintel.openapi.yaml");
        for p in PATHS {
            let api = format!("  /api{p}:");
            assert!(doc.contains(&api), "{api} missing from the OpenAPI document");
        }
        assert_eq!(doc.matches("\n  /api/v1/data-intel/").count(), PATHS.len(), "no undocumented or stale paths");
    }

    #[test]
    fn areas() {
        assert_eq!(area_of("/api/v1/data-intel/identity/links"), IDENTITY_LINK);
        assert_eq!(area_of("/api/v1/data-intel/mappings/x/submit"), DATA_MAPPING);
        assert_eq!(area_of("/api/v1/data-intel/mapping-keys/k/runs"), DATA_QUALITY);
        assert_eq!(area_of("/api/v1/data-intel/connections/a/b/health"), DATA_SCHEMA);
    }
}
