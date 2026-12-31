//! Catalog and governance API (M3). Every route:
//!
//! * rejects a tenant header naming another tenant (403, audited);
//! * is gated by a bound, single-use permit from the central enforcer for the operation's
//!   resource type, and every asset-level write by a permit on the asset itself;
//! * treats a hidden asset exactly like a missing one (identical 404, no audit, no timing
//!   difference from an extra write), and never returns, expands or counts hidden assets in
//!   search, lineage, impact, glossary links, children or access-request queues;
//! * redacts asset fields the caller may not see (field rules of the tenant policy);
//! * appends an audit event inside the business transaction for every write, and records every
//!   authorisation denial in its own transaction.

use std::collections::{BTreeMap, BTreeSet};

use axiom_audit::{AuditEvent, Decision as AuditDecision, Outcome, append};
use axiom_authorization::{Action, Classification, Denied, Resource, Verb};
use axiom_catalog::CatalogError;
use axiom_catalog::access::{Decision, DecisionKind, RequestStatus};
use axiom_catalog::classification::LabelSource;
use axiom_catalog::discovery;
use axiom_catalog::glossary::TermRelation;
use axiom_catalog::lineage::{Direction, LineageLevel, LineageRequest, impact, traverse};
use axiom_catalog::model::{AssetPatch, AssetType, Certification, NewAsset, NewSource, OwnerRole, class_str};
use axiom_catalog::quality::{ResultStatus, RuleKind, Severity};
use axiom_catalog::security::{
    ACCESS_REQUEST_RESOURCE, ASSET_RESOURCE, AssetSec, DISCOVERY_RESOURCE, GLOSSARY_RESOURCE, LINEAGE_RESOURCE, QUALITY_RESOURCE,
    SOURCE_RESOURCE, TAG_POLICY_RESOURCE, Viewer, Visibility,
};
use axiom_catalog::tags::TagPolicy;
use axiom_catalog_store_pg::lineage::PgLineage;
use axiom_catalog_store_pg::search::{SearchQuery, search};
use axiom_catalog_store_pg::{AssetRow, assets, discovery as disc_store, glossary, governance, lineage, requests};
use axiom_contracts::EventEnvelope;
use axiom_identity::Principal;
use axiom_tenancy::TenantTx;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, FromRequestParts, Path, Query};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{ApiError, AppState, Authenticated, RequestId, audit_denial, bound_principal, check_tenant_header, req_ctx, subject_for};

/// Discovery events carry up to 50k fields of metadata.
const DISCOVERY_BODY_LIMIT: usize = 8 * 1024 * 1024;

pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/catalog/sources", get(list_sources).post(create_source))
        .route("/v1/catalog/assets", get(search_assets).post(create_asset))
        .route("/v1/catalog/assets/{id}", get(get_asset).put(update_asset).delete(remove_asset))
        .route("/v1/catalog/assets/{id}/versions", get(asset_versions))
        .route("/v1/catalog/assets/{id}/certification", put(certify))
        .route("/v1/catalog/assets/{id}/owners", put(set_owner))
        .route("/v1/catalog/assets/{id}/owners/{role}/{principal}", delete(remove_owner))
        .route("/v1/catalog/assets/{id}/tags", post(add_tag))
        .route("/v1/catalog/assets/{id}/tags/{key}", delete(remove_tag))
        .route("/v1/catalog/assets/{id}/labels", post(add_label))
        .route("/v1/catalog/assets/{id}/labels/{label}", delete(remove_label))
        .route("/v1/catalog/assets/{id}/lineage", get(asset_lineage))
        .route("/v1/catalog/assets/{id}/impact", get(asset_impact))
        .route("/v1/catalog/assets/{id}/quality", get(asset_quality))
        .route("/v1/catalog/assets/{id}/quality-rules", post(add_rule))
        .route("/v1/catalog/assets/{id}/access-requests", post(create_request))
        .route("/v1/catalog/quality-rules/{id}/results", post(record_result))
        .route("/v1/catalog/tag-policies", get(list_tag_policies))
        .route("/v1/catalog/tag-policies/{key}", put(put_tag_policy))
        .route("/v1/catalog/labels/{name}", put(put_label))
        .route("/v1/catalog/glossaries", post(create_glossary))
        .route("/v1/catalog/glossaries/{id}", get(get_glossary))
        .route("/v1/catalog/glossaries/{id}/categories", post(create_category))
        .route("/v1/catalog/glossaries/{id}/terms", post(create_term))
        .route("/v1/catalog/terms/{id}/relations", post(relate_terms))
        .route("/v1/catalog/terms/{id}/assets", get(term_assets).post(link_term_asset))
        .route("/v1/catalog/lineage", post(add_edge))
        .route("/v1/catalog/lineage/{id}", delete(remove_edge))
        .route("/v1/catalog/access-requests", get(list_requests))
        .route("/v1/catalog/access-requests/{id}/decision", post(decide_request))
        .route("/v1/catalog/access-requests/{id}/cancel", post(cancel_request))
        .route("/v1/catalog/discovery/events", post(ingest_event).layer(DefaultBodyLimit::max(DISCOVERY_BODY_LIMIT)))
}

/// Per-request catalog context: authenticated principal, tenant header checked, viewer built.
#[derive(Debug)]
pub(crate) struct Cx {
    st: AppState,
    rid: RequestId,
    p: Principal,
    viewer: Viewer,
}

impl FromRequestParts<AppState> for Cx {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, st: &AppState) -> Result<Self, Self::Rejection> {
        let rid = parts.extensions.get::<RequestId>().cloned().unwrap_or_else(|| RequestId(Uuid::now_v7().to_string()));
        let Some(Authenticated(p)) = parts.extensions.get::<Authenticated>().cloned() else {
            return Err(ApiError::new(StatusCode::UNAUTHORIZED, "unauthenticated", "a valid bearer token is required", &rid));
        };
        if let Err(e) = check_tenant_header(&p, &parts.headers, &rid) {
            audit_denial(st, &p.tenant_context(&rid.0), "catalog", None, "access", "tenant_mismatch".into()).await;
            return Err(e);
        }
        let viewer = Viewer::new(subject_for(&p), st.enforcer().policy_for(p.tenant_id.as_uuid()));
        Ok(Cx { st: st.clone(), rid, p, viewer })
    }
}

impl Cx {
    fn actor(&self) -> &str {
        &self.p.subject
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

    fn forbidden(&self) -> ApiError {
        ApiError::new(StatusCode::FORBIDDEN, "forbidden", "not authorised for this operation", &self.rid)
    }

    /// Map a catalog error; `Forbidden` is audited as a denial.
    async fn err(&self, e: CatalogError, rtype: &str, id: Option<String>, action: &str) -> ApiError {
        match e {
            CatalogError::Invalid(m) => self.bad(m),
            CatalogError::TooLarge(m) => ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "too_large", m, &self.rid),
            CatalogError::NotFound => self.not_found(),
            CatalogError::Conflict(m) => ApiError::new(StatusCode::CONFLICT, "conflict", m, &self.rid),
            CatalogError::Forbidden(m) => {
                audit_denial(&self.st, &self.p.tenant_context(&self.rid.0), rtype, id, action, format!("catalog:{m}")).await;
                self.forbidden()
            }
            CatalogError::Storage(m) => self.internal(&m),
        }
    }

    fn body<T: DeserializeOwned>(&self, b: &Bytes) -> Result<T, ApiError> {
        serde_json::from_slice(b).map_err(|e| self.bad(format!("invalid body: {e}")))
    }

    fn uuid(&self, s: &str) -> Result<Uuid, ApiError> {
        Uuid::parse_str(s).map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid_id", "id must be a UUID", &self.rid))
    }

    /// Bound permit for `verb` on `resource`; denials are audited (403).
    async fn permit(&self, verb: Verb, resource: Resource, action: &str) -> Result<String, ApiError> {
        let subject = subject_for(&self.p);
        let a = Action::new(verb, &resource.resource_type);
        let c = req_ctx();
        match self.st.enforcer().check(&subject, &a, &resource, &c) {
            Ok(permit) => {
                let policy = permit.decision().policy_ref();
                let auth = self.st.enforcer().redeem(permit, &subject, &a, &resource, &c).map_err(|e| self.internal(&e.to_string()))?;
                if verb.is_mutating() && auth.ensure_may_commit().is_err() {
                    audit_denial(
                        &self.st,
                        &self.p.tenant_context(&self.rid.0),
                        &resource.resource_type,
                        resource.id.clone(),
                        action,
                        "dry_run_only".into(),
                    )
                    .await;
                    return Err(ApiError::new(
                        StatusCode::FORBIDDEN,
                        "dry_run_only",
                        "this principal may only dry-run catalog writes",
                        &self.rid,
                    ));
                }
                Ok(policy)
            }
            Err(Denied(d)) => {
                audit_denial(
                    &self.st,
                    &self.p.tenant_context(&self.rid.0),
                    &resource.resource_type,
                    resource.id.clone(),
                    action,
                    d.policy_ref(),
                )
                .await;
                Err(self.forbidden())
            }
        }
    }

    /// Type-level permit (route gate). Every catalog area is authorised as an operation on the
    /// shared `catalog_asset` resource type (access requests on `access_request`); `area` only
    /// names the area for errors and audit.
    async fn require(&self, verb: Verb, area: &str, action: &str) -> Result<String, ApiError> {
        self.require_owned(verb, area, action, None).await
    }

    async fn require_owned(&self, verb: Verb, area: &str, action: &str, owner: Option<String>) -> Result<String, ApiError> {
        let rtype = if area == ACCESS_REQUEST_RESOURCE { ACCESS_REQUEST_RESOURCE } else { ASSET_RESOURCE };
        let r = Resource {
            tenant_id: self.p.tenant_id.as_uuid(),
            resource_type: rtype.into(),
            id: None,
            owner,
            classification: Classification::Internal,
            attributes: BTreeMap::new(),
            fields: BTreeSet::new(),
        };
        self.permit(verb, r, action).await
    }

    /// Permit on one asset (its effective classification, owner and attributes).
    async fn require_asset(&self, verb: Verb, a: &AssetSec, action: &str) -> Result<String, ApiError> {
        self.permit(verb, self.viewer.resource(a, &[]), action).await
    }

    /// Load an asset the caller may see, else 404 (missing and hidden are identical).
    async fn visible_asset(&self, tx: &mut TenantTx, id: Uuid) -> Result<AssetRow, ApiError> {
        let row = assets::get_asset(tx.conn(), id).await.map_err(|e| self.internal(&e.to_string()))?;
        match row {
            Some(a) if self.viewer.visible(&a.sec()) => Ok(a),
            _ => Err(self.not_found()),
        }
    }

    async fn audit(
        &self,
        tx: &mut TenantTx,
        rtype: &str,
        id: impl ToString,
        action: &str,
        policy: String,
        state: Option<&Value>,
    ) -> Result<(), ApiError> {
        let mut ev = AuditEvent::new(rtype, Some(id.to_string()), action, AuditDecision::Allow, Outcome::Success).policy(policy);
        if let Some(s) = state {
            ev = ev.result_state(s.to_string().as_bytes());
        }
        append(tx, &ev).await.map(|_| ()).map_err(|e| self.internal(&e.to_string()))
    }

    async fn commit(&self, tx: TenantTx) -> Result<(), ApiError> {
        tx.commit().await.map_err(|e| self.internal(&e.to_string()))
    }
}

/// Roll back and return the error (keeps handlers short).
async fn abort<T>(tx: TenantTx, e: ApiError) -> Result<T, ApiError> {
    let _ = tx.rollback().await;
    Err(e)
}

macro_rules! tri {
    ($tx:ident, $e:expr) => {
        match $e {
            Ok(v) => v,
            Err(e) => return abort($tx, e).await,
        }
    };
}

/// Asset summary (identity fields only; always safe for a visible asset).
fn summary(a: &AssetRow) -> Value {
    json!({
        "id": a.id,
        "asset_type": a.asset_type,
        "qualified_name": a.qualified_name,
        "name": a.name,
        "certification": a.certification,
        "status": a.status,
        "effective_classification": class_str(a.effective_classification),
    })
}

// ---------------- sources ----------------

async fn list_sources(cx: Cx) -> Result<Json<Value>, ApiError> {
    cx.require(Verb::List, SOURCE_RESOURCE, "list").await?;
    let mut tx = cx.tx().await?;
    let rows = tri!(tx, assets::list_sources(tx.conn()).await.map_err(|e| cx.internal(&e.to_string())));
    cx.commit(tx).await?;
    // A source above the caller's clearance is not listed.
    let visible: Vec<_> = rows.into_iter().filter(|s| s.classification <= cx.viewer.subject.clearance).collect();
    Ok(Json(json!({ "sources": visible })))
}

async fn create_source(cx: Cx, body: Bytes) -> Result<(StatusCode, Json<Value>), ApiError> {
    let s: NewSource = cx.body(&body)?;
    let policy = cx.require(Verb::Create, SOURCE_RESOURCE, "create").await?;
    let mut tx = cx.tx().await?;
    let id = match assets::create_source(tx.conn(), &s, cx.actor()).await {
        Ok(id) => id,
        Err(e) => return abort(tx, cx.err(e, SOURCE_RESOURCE, None, "create").await).await,
    };
    tri!(tx, cx.audit(&mut tx, SOURCE_RESOURCE, id, "create", policy, Some(&json!(s))).await);
    cx.commit(tx).await?;
    Ok((StatusCode::CREATED, Json(json!({ "id": id }))))
}

// ---------------- assets ----------------

#[derive(Debug, Deserialize)]
struct SearchParams {
    q: Option<String>,
    #[serde(rename = "type")]
    asset_type: Option<String>,
    domain: Option<String>,
    tag: Option<String>,
    label: Option<String>,
    #[serde(default)]
    certified: bool,
    limit: Option<usize>,
}

async fn search_assets(cx: Cx, Query(sp): Query<SearchParams>) -> Result<Json<Value>, ApiError> {
    cx.require(Verb::List, ASSET_RESOURCE, "list").await?;
    let asset_type = match sp.asset_type.as_deref() {
        Some(t) => Some(AssetType::parse(t).ok_or_else(|| cx.bad("unknown asset type"))?),
        None => None,
    };
    let (tag_key, tag_value) = match sp.tag {
        Some(t) => match t.split_once('=') {
            Some((k, v)) => (Some(k.to_string()), Some(v.to_string())),
            None => (Some(t), None),
        },
        None => (None, None),
    };
    let q = SearchQuery {
        q: sp.q,
        asset_type,
        domain: sp.domain,
        tag_key,
        tag_value,
        label: sp.label,
        certified_only: sp.certified,
        limit: sp.limit.unwrap_or(25),
    };
    let mut tx = cx.tx().await?;
    let (hits, has_more) = match search(tx.conn(), &cx.viewer, &q).await {
        Ok(r) => r,
        Err(e) => return abort(tx, cx.err(e, ASSET_RESOURCE, None, "list").await).await,
    };
    cx.commit(tx).await?;
    let items: Vec<Value> = hits
        .iter()
        .map(|h| {
            let mut v = summary(&h.asset);
            if h.fields.contains("description") {
                v["description"] = json!(h.asset.description);
            }
            v
        })
        .collect();
    Ok(Json(json!({ "items": items, "has_more": has_more })))
}

async fn create_asset(cx: Cx, body: Bytes) -> Result<(StatusCode, Json<Value>), ApiError> {
    let a: NewAsset = cx.body(&body)?;
    a.validate().map_err(|e| cx.bad(e.to_string()))?;
    let res = Resource {
        tenant_id: cx.p.tenant_id.as_uuid(),
        resource_type: ASSET_RESOURCE.into(),
        id: None,
        owner: Some(cx.p.subject.clone()),
        classification: a.classification,
        attributes: [("asset_type".to_string(), a.asset_type.as_str().to_string())].into_iter().collect(),
        fields: BTreeSet::new(),
    };
    let policy = cx.permit(Verb::Create, res, "create").await?;
    let mut tx = cx.tx().await?;
    if let Some(parent) = a.parent_id {
        tri!(tx, cx.visible_asset(&mut tx, parent).await);
    }
    let id = match assets::create_asset(tx.conn(), &a, cx.actor()).await {
        Ok(id) => id,
        Err(e) => return abort(tx, cx.err(e, ASSET_RESOURCE, None, "create").await).await,
    };
    tri!(tx, cx.audit(&mut tx, ASSET_RESOURCE, id, "create", policy, Some(&json!(a))).await);
    cx.commit(tx).await?;
    Ok((StatusCode::CREATED, Json(json!({ "id": id, "version": 1 }))))
}

async fn get_asset(cx: Cx, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    let id = cx.uuid(&id)?;
    cx.require(Verb::Read, ASSET_RESOURCE, "read").await?;
    let mut tx = cx.tx().await?;
    let a = tri!(tx, cx.visible_asset(&mut tx, id).await);
    let fields = cx.viewer.visible_fields(&a.sec()).unwrap_or_default();
    let mut v = summary(&a);
    v["classification"] = json!(class_str(a.classification));
    v["domain"] = json!(a.domain);
    v["markings"] = json!(a.effective_markings);
    v["version"] = json!(a.version);
    v["certification_note"] = json!(a.certification_note);
    v["created_at"] = json!(a.created_at);
    v["updated_at"] = json!(a.updated_at);
    let ie = |e: CatalogError| cx.internal(&e.to_string());
    // Parent only when visible.
    if let Some(pid) = a.parent_id {
        let parent = tri!(tx, assets::get_asset(tx.conn(), pid).await.map_err(ie));
        if let Some(pa) = parent.filter(|x| cx.viewer.visible(&x.sec())) {
            v["parent"] = summary(&pa);
        }
    }
    let kids = tri!(tx, assets::children(tx.conn(), id).await.map_err(ie));
    v["children"] = json!(kids.iter().filter(|k| cx.viewer.visible(&k.sec())).map(summary).collect::<Vec<_>>());
    if fields.contains("description") {
        v["description"] = json!(a.description);
    }
    if fields.contains("attributes") {
        v["attributes"] = a.attributes.clone();
    }
    if fields.contains("tags") {
        let t = tri!(tx, governance::tags(tx.conn(), id).await.map_err(ie));
        v["tags"] = json!(t.iter().map(|(k, val)| json!({"key": k, "value": val})).collect::<Vec<_>>());
    }
    if fields.contains("classifications") {
        let ls = tri!(tx, governance::labels(tx.conn(), id).await.map_err(ie));
        let origins: Vec<Uuid> = ls.iter().filter_map(|l| l.origin_asset).collect();
        let vis_origins: BTreeSet<Uuid> = tri!(tx, assets::assets_sec(tx.conn(), &origins).await.map_err(ie))
            .into_iter()
            .filter(|s| cx.viewer.visible(s))
            .map(|s| s.id)
            .collect();
        v["labels"] = json!(
            ls.iter()
                .map(|l| json!({
                    "label": l.label,
                    "level": class_str(l.level),
                    "source": l.source,
                    "propagate": l.propagate,
                    // The origin of a propagated label is shown only when the caller may see it.
                    "origin_asset": l.origin_asset.filter(|o| vis_origins.contains(o)),
                }))
                .collect::<Vec<_>>()
        );
    }
    if fields.contains("owners") {
        let owners = tri!(tx, governance::owners(tx.conn(), id).await.map_err(ie));
        v["owners"] = json!(owners);
    }
    if fields.contains("terms") {
        let terms = tri!(tx, glossary::asset_terms(tx.conn(), id).await.map_err(ie));
        v["terms"] = json!(terms.iter().map(|(t, n, g)| json!({"id": t, "name": n, "glossary_id": g})).collect::<Vec<_>>());
    }
    if fields.contains("quality") {
        let q = tri!(tx, requests::quality(tx.conn(), id).await.map_err(ie));
        v["quality"] = json!(q.summary);
    }
    cx.commit(tx).await?;
    let redacted: Vec<&str> = axiom_catalog::security::REDACTABLE_FIELDS.iter().copied().filter(|f| !fields.contains(*f)).collect();
    v["redacted_fields"] = json!(redacted);
    Ok(Json(v))
}

/// Shared prologue of asset-level writes: route gate, visible asset (else 404), asset permit.
async fn asset_write(cx: &Cx, tx: &mut TenantTx, id: Uuid, verb: Verb, action: &str) -> Result<(AssetRow, String), ApiError> {
    let a = cx.visible_asset(tx, id).await?;
    let policy = cx.require_asset(verb, &a.sec(), action).await?;
    Ok((a, policy))
}

async fn update_asset(cx: Cx, Path(id): Path<String>, body: Bytes) -> Result<Json<Value>, ApiError> {
    let id = cx.uuid(&id)?;
    let patch: AssetPatch = cx.body(&body)?;
    let mut tx = cx.tx().await?;
    let (_, policy) = tri!(tx, asset_write(&cx, &mut tx, id, Verb::Update, "update").await);
    // Lowering the declared classification below the effective level is allowed (labels still
    // raise it); raising it is a normal update.
    let up = match assets::update_asset(tx.conn(), id, &patch, cx.actor()).await {
        Ok(Some(u)) => u,
        Ok(None) => return abort(tx, cx.not_found()).await,
        Err(e) => return abort(tx, cx.err(e, ASSET_RESOURCE, Some(id.to_string()), "update").await).await,
    };
    if up.changed {
        tri!(tx, cx.audit(&mut tx, ASSET_RESOURCE, id, "update", policy, Some(&json!(patch))).await);
    }
    cx.commit(tx).await?;
    Ok(Json(json!({ "id": id, "version": up.version, "changed": up.changed })))
}

async fn remove_asset(cx: Cx, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    let id = cx.uuid(&id)?;
    let mut tx = cx.tx().await?;
    let (_, policy) = tri!(tx, asset_write(&cx, &mut tx, id, Verb::Delete, "delete").await);
    let up = match assets::remove_asset(tx.conn(), id, cx.actor()).await {
        Ok(Some(u)) => u,
        Ok(None) => return abort(tx, cx.not_found()).await,
        Err(e) => return abort(tx, cx.err(e, ASSET_RESOURCE, Some(id.to_string()), "delete").await).await,
    };
    tri!(tx, cx.audit(&mut tx, ASSET_RESOURCE, id, "delete", policy, None).await);
    cx.commit(tx).await?;
    Ok(Json(json!({ "id": id, "status": "removed", "version": up.version })))
}

async fn asset_versions(cx: Cx, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    let id = cx.uuid(&id)?;
    cx.require(Verb::Read, ASSET_RESOURCE, "read").await?;
    let mut tx = cx.tx().await?;
    let a = tri!(tx, cx.visible_asset(&mut tx, id).await);
    let fields = cx.viewer.visible_fields(&a.sec()).unwrap_or_default();
    let vs = tri!(tx, assets::versions(tx.conn(), id).await.map_err(|e| cx.internal(&e.to_string())));
    cx.commit(tx).await?;
    let out: Vec<Value> = vs
        .into_iter()
        .map(|mut v| {
            if let Some(m) = v.snapshot.as_object_mut() {
                for f in ["description", "attributes"] {
                    if !fields.contains(f) {
                        m.remove(f);
                    }
                }
            }
            json!(v)
        })
        .collect();
    Ok(Json(json!({ "versions": out })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CertBody {
    status: Certification,
    note: Option<String>,
}

async fn certify(cx: Cx, Path(id): Path<String>, body: Bytes) -> Result<Json<Value>, ApiError> {
    let id = cx.uuid(&id)?;
    let b: CertBody = cx.body(&body)?;
    let mut tx = cx.tx().await?;
    let (_, policy) = tri!(tx, asset_write(&cx, &mut tx, id, Verb::Update, "certify").await);
    if let Err(e) = assets::certify(tx.conn(), id, b.status, b.note.as_deref(), cx.actor()).await {
        return abort(tx, cx.err(e, ASSET_RESOURCE, Some(id.to_string()), "certify").await).await;
    }
    tri!(tx, cx.audit(&mut tx, ASSET_RESOURCE, id, "certify", policy, Some(&json!({"status": b.status}))).await);
    cx.commit(tx).await?;
    Ok(Json(json!({ "id": id, "certification": b.status })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnerBody {
    principal: String,
    role: OwnerRole,
}

async fn set_owner(cx: Cx, Path(id): Path<String>, body: Bytes) -> Result<Json<Value>, ApiError> {
    let id = cx.uuid(&id)?;
    let b: OwnerBody = cx.body(&body)?;
    let mut tx = cx.tx().await?;
    let (_, policy) = tri!(tx, asset_write(&cx, &mut tx, id, Verb::Update, "set_owner").await);
    if let Err(e) = governance::set_owner(tx.conn(), id, &b.principal, b.role, cx.actor()).await {
        return abort(tx, cx.err(e, ASSET_RESOURCE, Some(id.to_string()), "set_owner").await).await;
    }
    tri!(tx, cx.audit(&mut tx, ASSET_RESOURCE, id, "set_owner", policy, Some(&json!({"principal": b.principal, "role": b.role}))).await);
    cx.commit(tx).await?;
    Ok(Json(json!({ "id": id, "owner": b.principal, "role": b.role })))
}

async fn remove_owner(cx: Cx, Path((id, role, principal)): Path<(String, String, String)>) -> Result<Json<Value>, ApiError> {
    let id = cx.uuid(&id)?;
    let role = OwnerRole::parse(&role).ok_or_else(|| cx.bad("unknown owner role"))?;
    let mut tx = cx.tx().await?;
    let (_, policy) = tri!(tx, asset_write(&cx, &mut tx, id, Verb::Update, "remove_owner").await);
    let removed = tri!(tx, governance::remove_owner(tx.conn(), id, &principal, role).await.map_err(|e| cx.internal(&e.to_string())));
    if removed {
        tri!(tx, cx.audit(&mut tx, ASSET_RESOURCE, id, "remove_owner", policy, Some(&json!({"principal": principal, "role": role}))).await);
    }
    cx.commit(tx).await?;
    Ok(Json(json!({ "removed": removed })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TagBody {
    key: String,
    #[serde(default)]
    value: String,
}

async fn add_tag(cx: Cx, Path(id): Path<String>, body: Bytes) -> Result<Json<Value>, ApiError> {
    let id = cx.uuid(&id)?;
    let b: TagBody = cx.body(&body)?;
    let mut tx = cx.tx().await?;
    let (_, policy) = tri!(tx, asset_write(&cx, &mut tx, id, Verb::Update, "tag").await);
    if let Err(e) = governance::add_tag(tx.conn(), id, &b.key, &b.value, &cx.viewer.subject.roles, cx.actor()).await {
        return abort(tx, cx.err(e, ASSET_RESOURCE, Some(id.to_string()), "tag").await).await;
    }
    tri!(tx, cx.audit(&mut tx, ASSET_RESOURCE, id, "tag", policy, Some(&json!({"key": b.key, "value": b.value}))).await);
    cx.commit(tx).await?;
    Ok(Json(json!({ "id": id, "key": b.key, "value": b.value })))
}

#[derive(Debug, Deserialize)]
struct ValueParam {
    #[serde(default)]
    value: String,
}

async fn remove_tag(cx: Cx, Path((id, key)): Path<(String, String)>, Query(vp): Query<ValueParam>) -> Result<Json<Value>, ApiError> {
    let id = cx.uuid(&id)?;
    let mut tx = cx.tx().await?;
    let (_, policy) = tri!(tx, asset_write(&cx, &mut tx, id, Verb::Update, "untag").await);
    let removed = match governance::remove_tag(tx.conn(), id, &key, &vp.value, &cx.viewer.subject.roles).await {
        Ok(r) => r,
        Err(e) => return abort(tx, cx.err(e, ASSET_RESOURCE, Some(id.to_string()), "untag").await).await,
    };
    if removed {
        tri!(tx, cx.audit(&mut tx, ASSET_RESOURCE, id, "untag", policy, Some(&json!({"key": key, "value": vp.value}))).await);
    }
    cx.commit(tx).await?;
    Ok(Json(json!({ "removed": removed })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LabelBody {
    label: String,
    #[serde(default)]
    propagate: bool,
}

async fn add_label(cx: Cx, Path(id): Path<String>, body: Bytes) -> Result<Json<Value>, ApiError> {
    let id = cx.uuid(&id)?;
    let b: LabelBody = cx.body(&body)?;
    let mut tx = cx.tx().await?;
    let (_, policy) = tri!(tx, asset_write(&cx, &mut tx, id, Verb::Update, "classify").await);
    if let Err(e) = governance::assign_label(tx.conn(), id, &b.label, b.propagate, LabelSource::Manual, cx.actor()).await {
        return abort(tx, cx.err(e, ASSET_RESOURCE, Some(id.to_string()), "classify").await).await;
    }
    tri!(tx, cx.audit(&mut tx, ASSET_RESOURCE, id, "classify", policy, Some(&json!({"label": b.label, "propagate": b.propagate}))).await);
    cx.commit(tx).await?;
    Ok(Json(json!({ "id": id, "label": b.label, "propagate": b.propagate })))
}

async fn remove_label(cx: Cx, Path((id, label)): Path<(String, String)>) -> Result<Json<Value>, ApiError> {
    let id = cx.uuid(&id)?;
    let mut tx = cx.tx().await?;
    let (_, policy) = tri!(tx, asset_write(&cx, &mut tx, id, Verb::Update, "declassify").await);
    let removed = tri!(tx, governance::remove_label(tx.conn(), id, &label, cx.actor()).await.map_err(|e| cx.internal(&e.to_string())));
    if removed {
        tri!(tx, cx.audit(&mut tx, ASSET_RESOURCE, id, "declassify", policy, Some(&json!({"label": label}))).await);
    }
    cx.commit(tx).await?;
    Ok(Json(json!({ "removed": removed })))
}

// ---------------- lineage, dependency and impact ----------------

#[derive(Debug, Deserialize)]
struct LineageParams {
    direction: Option<String>,
    depth: Option<usize>,
    level: Option<String>,
}

async fn asset_lineage(cx: Cx, Path(id): Path<String>, Query(lp): Query<LineageParams>) -> Result<Json<Value>, ApiError> {
    let id = cx.uuid(&id)?;
    cx.require(Verb::Read, LINEAGE_RESOURCE, "read").await?;
    let direction = match lp.direction.as_deref() {
        Some(d) => Direction::parse(d).ok_or_else(|| cx.bad("direction must be upstream, downstream or both"))?,
        None => Direction::Both,
    };
    let level = match lp.level.as_deref() {
        Some(l) => Some(LineageLevel::parse(l).ok_or_else(|| cx.bad("level must be table or column"))?),
        None => None,
    };
    let req = LineageRequest { start: id, direction, depth: lp.depth.unwrap_or(3), level, max_nodes: None };
    let mut tx = cx.tx().await?;
    let g = tri!(tx, traverse(&mut PgLineage::new(tx.conn()), &cx.viewer, &req).await.map_err(|e| cx.internal(&e.to_string())));
    let Some(g) = g else { return abort(tx, cx.not_found()).await };
    let ids: Vec<Uuid> = g.nodes.iter().map(|n| n.id).collect();
    let mut names = BTreeMap::new();
    for i in &ids {
        if let Some(a) = tri!(tx, assets::get_asset(tx.conn(), *i).await.map_err(|e| cx.internal(&e.to_string()))) {
            names.insert(a.id, summary(&a));
        }
    }
    cx.commit(tx).await?;
    let nodes: Vec<Value> = g
        .nodes
        .iter()
        .map(|n| {
            let mut v = names.get(&n.id).cloned().unwrap_or_else(|| json!({"id": n.id}));
            v["hop"] = json!(n.hop);
            v
        })
        .collect();
    Ok(Json(json!({ "nodes": nodes, "edges": g.edges, "depth_reached": g.depth_reached, "truncated": g.truncated })))
}

#[derive(Debug, Deserialize)]
struct DepthParam {
    depth: Option<usize>,
}

async fn asset_impact(cx: Cx, Path(id): Path<String>, Query(dp): Query<DepthParam>) -> Result<Json<Value>, ApiError> {
    let id = cx.uuid(&id)?;
    cx.require(Verb::Read, LINEAGE_RESOURCE, "read").await?;
    let mut tx = cx.tx().await?;
    let r = tri!(
        tx,
        impact(&mut PgLineage::new(tx.conn()), &cx.viewer, id, dp.depth.unwrap_or(5)).await.map_err(|e| cx.internal(&e.to_string()))
    );
    cx.commit(tx).await?;
    match r {
        Some(r) => Ok(Json(json!(r))),
        None => Err(cx.not_found()),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EdgeBody {
    source: Uuid,
    target: Uuid,
    level: LineageLevel,
    process: Option<Uuid>,
    transformation: Option<String>,
}

async fn add_edge(cx: Cx, body: Bytes) -> Result<(StatusCode, Json<Value>), ApiError> {
    let b: EdgeBody = cx.body(&body)?;
    let policy = cx.require(Verb::Create, LINEAGE_RESOURCE, "create").await?;
    let mut tx = cx.tx().await?;
    // Every endpoint must be visible (hidden == missing) and the target updatable: lineage
    // changes the target's derived classification.
    tri!(tx, cx.visible_asset(&mut tx, b.source).await);
    let target = tri!(tx, cx.visible_asset(&mut tx, b.target).await);
    if let Some(p) = b.process {
        tri!(tx, cx.visible_asset(&mut tx, p).await);
    }
    tri!(tx, cx.require_asset(Verb::Update, &target.sec(), "lineage").await);
    let id = match lineage::add_edge(tx.conn(), b.source, b.target, b.level, b.process, b.transformation.as_deref(), cx.actor()).await {
        Ok(id) => id,
        Err(e) => return abort(tx, cx.err(e, LINEAGE_RESOURCE, None, "create").await).await,
    };
    tri!(
        tx,
        cx.audit(&mut tx, LINEAGE_RESOURCE, id, "create", policy, Some(&json!({"source": b.source, "target": b.target, "level": b.level})))
            .await
    );
    cx.commit(tx).await?;
    Ok((StatusCode::CREATED, Json(json!({ "id": id }))))
}

async fn remove_edge(cx: Cx, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    let id = cx.uuid(&id)?;
    let policy = cx.require(Verb::Delete, LINEAGE_RESOURCE, "delete").await?;
    let mut tx = cx.tx().await?;
    let ends = tri!(tx, lineage::edge_endpoints(tx.conn(), id).await.map_err(|e| cx.internal(&e.to_string())));
    let Some((s, t)) = ends else { return abort(tx, cx.not_found()).await };
    tri!(tx, cx.visible_asset(&mut tx, s).await);
    let target = tri!(tx, cx.visible_asset(&mut tx, t).await);
    tri!(tx, cx.require_asset(Verb::Update, &target.sec(), "lineage").await);
    tri!(tx, lineage::remove_edge(tx.conn(), id, cx.actor()).await.map_err(|e| cx.internal(&e.to_string())));
    tri!(tx, cx.audit(&mut tx, LINEAGE_RESOURCE, id, "delete", policy, None).await);
    cx.commit(tx).await?;
    Ok(Json(json!({ "removed": true })))
}

// ---------------- tag policies and labels ----------------

async fn list_tag_policies(cx: Cx) -> Result<Json<Value>, ApiError> {
    cx.require(Verb::List, TAG_POLICY_RESOURCE, "list").await?;
    let mut tx = cx.tx().await?;
    let ps = tri!(tx, governance::tag_policies(tx.conn()).await.map_err(|e| cx.internal(&e.to_string())));
    cx.commit(tx).await?;
    Ok(Json(json!({ "tag_policies": ps })))
}

async fn put_tag_policy(cx: Cx, Path(key): Path<String>, body: Bytes) -> Result<Json<Value>, ApiError> {
    let mut p: TagPolicy = cx.body(&body)?;
    if p.key != key {
        return Err(cx.bad("body key must equal the path key"));
    }
    p.key = key;
    let policy = cx.require(Verb::Update, TAG_POLICY_RESOURCE, "update").await?;
    let mut tx = cx.tx().await?;
    if let Err(e) = governance::put_tag_policy(tx.conn(), &p, cx.actor()).await {
        return abort(tx, cx.err(e, TAG_POLICY_RESOURCE, Some(p.key.clone()), "update").await).await;
    }
    tri!(tx, cx.audit(&mut tx, TAG_POLICY_RESOURCE, &p.key, "update", policy, Some(&json!(p))).await);
    cx.commit(tx).await?;
    Ok(Json(json!({ "key": p.key })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LabelDefBody {
    level: Classification,
    description: Option<String>,
}

async fn put_label(cx: Cx, Path(name): Path<String>, body: Bytes) -> Result<Json<Value>, ApiError> {
    let b: LabelDefBody = cx.body(&body)?;
    let policy = cx.require(Verb::Update, TAG_POLICY_RESOURCE, "label").await?;
    let mut tx = cx.tx().await?;
    if let Err(e) = governance::put_label(tx.conn(), &name, b.level, b.description.as_deref(), cx.actor()).await {
        return abort(tx, cx.err(e, TAG_POLICY_RESOURCE, Some(name.clone()), "label").await).await;
    }
    tri!(tx, cx.audit(&mut tx, TAG_POLICY_RESOURCE, format!("label:{name}"), "update", policy, Some(&json!({"level": b.level}))).await);
    cx.commit(tx).await?;
    Ok(Json(json!({ "label": name, "level": b.level })))
}

// ---------------- glossary ----------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NameBody {
    name: String,
    description: Option<String>,
    parent_id: Option<Uuid>,
}

async fn create_glossary(cx: Cx, body: Bytes) -> Result<(StatusCode, Json<Value>), ApiError> {
    let b: NameBody = cx.body(&body)?;
    let policy = cx.require(Verb::Create, GLOSSARY_RESOURCE, "create").await?;
    let mut tx = cx.tx().await?;
    let id = match glossary::create_glossary(tx.conn(), &b.name, b.description.as_deref(), cx.actor()).await {
        Ok(id) => id,
        Err(e) => return abort(tx, cx.err(e, GLOSSARY_RESOURCE, None, "create").await).await,
    };
    tri!(tx, cx.audit(&mut tx, GLOSSARY_RESOURCE, id, "create", policy, None).await);
    cx.commit(tx).await?;
    Ok((StatusCode::CREATED, Json(json!({ "id": id }))))
}

async fn get_glossary(cx: Cx, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    let id = cx.uuid(&id)?;
    cx.require(Verb::Read, GLOSSARY_RESOURCE, "read").await?;
    let mut tx = cx.tx().await?;
    let g = tri!(tx, glossary::glossary(tx.conn(), id).await.map_err(|e| cx.internal(&e.to_string())));
    cx.commit(tx).await?;
    g.map(|g| Json(json!(g))).ok_or_else(|| cx.not_found())
}

async fn create_category(cx: Cx, Path(id): Path<String>, body: Bytes) -> Result<(StatusCode, Json<Value>), ApiError> {
    let gid = cx.uuid(&id)?;
    let b: NameBody = cx.body(&body)?;
    let policy = cx.require(Verb::Update, GLOSSARY_RESOURCE, "categorise").await?;
    let mut tx = cx.tx().await?;
    let id = match glossary::create_category(tx.conn(), gid, b.parent_id, &b.name, cx.actor()).await {
        Ok(id) => id,
        Err(e) => return abort(tx, cx.err(e, GLOSSARY_RESOURCE, Some(gid.to_string()), "categorise").await).await,
    };
    tri!(tx, cx.audit(&mut tx, GLOSSARY_RESOURCE, id, "create_category", policy, None).await);
    cx.commit(tx).await?;
    Ok((StatusCode::CREATED, Json(json!({ "id": id }))))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TermBody {
    name: String,
    definition: String,
    category_id: Option<Uuid>,
}

async fn create_term(cx: Cx, Path(id): Path<String>, body: Bytes) -> Result<(StatusCode, Json<Value>), ApiError> {
    let gid = cx.uuid(&id)?;
    let b: TermBody = cx.body(&body)?;
    let policy = cx.require(Verb::Update, GLOSSARY_RESOURCE, "define").await?;
    let mut tx = cx.tx().await?;
    if !tri!(tx, glossary::glossary_exists(tx.conn(), gid).await.map_err(|e| cx.internal(&e.to_string()))) {
        return abort(tx, cx.not_found()).await;
    }
    let id = match glossary::create_term(tx.conn(), gid, b.category_id, &b.name, &b.definition, cx.actor()).await {
        Ok(id) => id,
        Err(e) => return abort(tx, cx.err(e, GLOSSARY_RESOURCE, Some(gid.to_string()), "define").await).await,
    };
    tri!(tx, cx.audit(&mut tx, GLOSSARY_RESOURCE, id, "create_term", policy, None).await);
    cx.commit(tx).await?;
    Ok((StatusCode::CREATED, Json(json!({ "id": id }))))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RelationBody {
    relation: TermRelation,
    target: Uuid,
}

async fn relate_terms(cx: Cx, Path(id): Path<String>, body: Bytes) -> Result<Json<Value>, ApiError> {
    let term = cx.uuid(&id)?;
    let b: RelationBody = cx.body(&body)?;
    let policy = cx.require(Verb::Update, GLOSSARY_RESOURCE, "relate").await?;
    let mut tx = cx.tx().await?;
    if let Err(e) = glossary::relate_terms(tx.conn(), term, b.relation, b.target, cx.actor()).await {
        return abort(tx, cx.err(e, GLOSSARY_RESOURCE, Some(term.to_string()), "relate").await).await;
    }
    tri!(
        tx,
        cx.audit(&mut tx, GLOSSARY_RESOURCE, term, "relate", policy, Some(&json!({"relation": b.relation, "target": b.target}))).await
    );
    cx.commit(tx).await?;
    Ok(Json(json!({ "source": term, "relation": b.relation, "target": b.target })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LinkBody {
    asset_id: Uuid,
}

async fn link_term_asset(cx: Cx, Path(id): Path<String>, body: Bytes) -> Result<Json<Value>, ApiError> {
    let term = cx.uuid(&id)?;
    let b: LinkBody = cx.body(&body)?;
    let policy = cx.require(Verb::Update, GLOSSARY_RESOURCE, "link").await?;
    let mut tx = cx.tx().await?;
    let a = tri!(tx, cx.visible_asset(&mut tx, b.asset_id).await);
    tri!(tx, cx.require_asset(Verb::Update, &a.sec(), "link_term").await);
    if !tri!(tx, glossary::term_exists(tx.conn(), term).await.map_err(|e| cx.internal(&e.to_string()))) {
        return abort(tx, cx.not_found()).await;
    }
    if let Err(e) = glossary::link_term_asset(tx.conn(), term, b.asset_id, cx.actor()).await {
        return abort(tx, cx.err(e, GLOSSARY_RESOURCE, Some(term.to_string()), "link").await).await;
    }
    tri!(tx, cx.audit(&mut tx, GLOSSARY_RESOURCE, term, "link_asset", policy, Some(&json!({"asset_id": b.asset_id}))).await);
    cx.commit(tx).await?;
    Ok(Json(json!({ "term": term, "asset_id": b.asset_id })))
}

async fn term_assets(cx: Cx, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    let term = cx.uuid(&id)?;
    cx.require(Verb::Read, GLOSSARY_RESOURCE, "read").await?;
    let mut tx = cx.tx().await?;
    if !tri!(tx, glossary::term_exists(tx.conn(), term).await.map_err(|e| cx.internal(&e.to_string()))) {
        return abort(tx, cx.not_found()).await;
    }
    let ids = tri!(tx, glossary::term_assets(tx.conn(), term).await.map_err(|e| cx.internal(&e.to_string())));
    let mut out = Vec::new();
    for i in ids {
        if let Some(a) = tri!(tx, assets::get_asset(tx.conn(), i).await.map_err(|e| cx.internal(&e.to_string())))
            && cx.viewer.visible(&a.sec())
        {
            out.push(summary(&a));
        }
    }
    cx.commit(tx).await?;
    Ok(Json(json!({ "assets": out })))
}

// ---------------- quality ----------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleBody {
    name: String,
    rule: RuleKind,
    #[serde(default)]
    severity: Severity,
}

async fn add_rule(cx: Cx, Path(id): Path<String>, body: Bytes) -> Result<(StatusCode, Json<Value>), ApiError> {
    let asset = cx.uuid(&id)?;
    let b: RuleBody = cx.body(&body)?;
    let policy = cx.require(Verb::Create, QUALITY_RESOURCE, "create").await?;
    let mut tx = cx.tx().await?;
    tri!(tx, cx.visible_asset(&mut tx, asset).await);
    let id = match requests::add_rule(tx.conn(), asset, &b.name, &b.rule, b.severity, cx.actor()).await {
        Ok(id) => id,
        Err(e) => return abort(tx, cx.err(e, QUALITY_RESOURCE, Some(asset.to_string()), "create").await).await,
    };
    tri!(tx, cx.audit(&mut tx, QUALITY_RESOURCE, id, "create", policy, Some(&json!(b.rule))).await);
    cx.commit(tx).await?;
    Ok((StatusCode::CREATED, Json(json!({ "id": id }))))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResultBody {
    status: ResultStatus,
    #[serde(default = "empty")]
    observed: Value,
}

fn empty() -> Value {
    json!({})
}

async fn record_result(cx: Cx, Path(id): Path<String>, body: Bytes) -> Result<(StatusCode, Json<Value>), ApiError> {
    let rule = cx.uuid(&id)?;
    let b: ResultBody = cx.body(&body)?;
    let policy = cx.require(Verb::Create, QUALITY_RESOURCE, "record").await?;
    let mut tx = cx.tx().await?;
    let asset = tri!(tx, requests::rule_asset(tx.conn(), rule).await.map_err(|e| cx.internal(&e.to_string())));
    let Some(asset) = asset else { return abort(tx, cx.not_found()).await };
    tri!(tx, cx.visible_asset(&mut tx, asset).await);
    let id = match requests::record_result(tx.conn(), rule, b.status, &b.observed, cx.actor()).await {
        Ok(id) => id,
        Err(e) => return abort(tx, cx.err(e, QUALITY_RESOURCE, Some(rule.to_string()), "record").await).await,
    };
    tri!(tx, cx.audit(&mut tx, QUALITY_RESOURCE, id, "record", policy, Some(&json!({"rule": rule, "status": b.status}))).await);
    cx.commit(tx).await?;
    Ok((StatusCode::CREATED, Json(json!({ "id": id }))))
}

async fn asset_quality(cx: Cx, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    let asset = cx.uuid(&id)?;
    cx.require(Verb::Read, QUALITY_RESOURCE, "read").await?;
    let mut tx = cx.tx().await?;
    let a = tri!(tx, cx.visible_asset(&mut tx, asset).await);
    let fields = cx.viewer.visible_fields(&a.sec()).unwrap_or_default();
    if !fields.contains("quality") {
        return abort(tx, cx.not_found()).await;
    }
    let q = tri!(tx, requests::quality(tx.conn(), asset).await.map_err(|e| cx.internal(&e.to_string())));
    cx.commit(tx).await?;
    Ok(Json(json!(q)))
}

// ---------------- access requests ----------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestBody {
    reason: String,
}

async fn create_request(cx: Cx, Path(id): Path<String>, body: Bytes) -> Result<(StatusCode, Json<Value>), ApiError> {
    let asset = cx.uuid(&id)?;
    let b: RequestBody = cx.body(&body)?;
    // Requests are the requester's own records (owner-only grants apply).
    let policy = cx.require_owned(Verb::Create, ACCESS_REQUEST_RESOURCE, "request", Some(cx.p.subject.clone())).await?;
    let mut tx = cx.tx().await?;
    tri!(tx, cx.visible_asset(&mut tx, asset).await);
    let id = match requests::create_request(tx.conn(), asset, cx.actor(), &b.reason).await {
        Ok(id) => id,
        Err(e) => return abort(tx, cx.err(e, ACCESS_REQUEST_RESOURCE, Some(asset.to_string()), "request").await).await,
    };
    tri!(tx, cx.audit(&mut tx, ACCESS_REQUEST_RESOURCE, id, "request", policy, Some(&json!({"asset_id": asset}))).await);
    cx.commit(tx).await?;
    Ok((StatusCode::CREATED, Json(json!({ "id": id, "status": "pending" }))))
}

#[derive(Debug, Deserialize)]
struct RequestParams {
    status: Option<String>,
}

/// Approvers see requests on assets they can see; everyone else sees only their own.
async fn list_requests(cx: Cx, Query(rp): Query<RequestParams>) -> Result<Json<Value>, ApiError> {
    let status = match rp.status.as_deref() {
        Some(s) => Some(RequestStatus::parse(s).ok_or_else(|| cx.bad("unknown status"))?),
        None => None,
    };
    let approver = cx.viewer.may(Verb::List, ACCESS_REQUEST_RESOURCE) && cx.viewer.may(Verb::Approve, ACCESS_REQUEST_RESOURCE);
    if !approver {
        // Everyone else lists only their own requests.
        cx.require_owned(Verb::Read, ACCESS_REQUEST_RESOURCE, "list", Some(cx.p.subject.clone())).await?;
    }
    let mut tx = cx.tx().await?;
    let rows = tri!(tx, requests::list_requests(tx.conn(), status, 500).await.map_err(|e| cx.internal(&e.to_string())));
    let ids: Vec<Uuid> = rows.iter().map(|r| r.asset_id).collect::<BTreeSet<_>>().into_iter().collect();
    let secs = tri!(tx, assets::assets_sec(tx.conn(), &ids).await.map_err(|e| cx.internal(&e.to_string())));
    cx.commit(tx).await?;
    let visible: BTreeSet<Uuid> = secs.into_iter().filter(|s| cx.viewer.visible(s)).map(|s| s.id).collect();
    let out: Vec<_> = rows.into_iter().filter(|r| visible.contains(&r.asset_id) && (r.requester == cx.p.subject || approver)).collect();
    Ok(Json(json!({ "requests": out })))
}

async fn decide_request(cx: Cx, Path(id): Path<String>, body: Bytes) -> Result<Json<Value>, ApiError> {
    let rid = cx.uuid(&id)?;
    let d: Decision = cx.body(&body)?;
    let mut tx = cx.tx().await?;
    let req = tri!(tx, requests::get_request(tx.conn(), rid).await.map_err(|e| cx.internal(&e.to_string())));
    let Some(req) = req else { return abort(tx, cx.not_found()).await };
    let a = tri!(tx, cx.visible_asset(&mut tx, req.asset_id).await);
    // Approve permit on the request, evaluated against the asset's classification.
    let resource = Resource {
        tenant_id: cx.p.tenant_id.as_uuid(),
        resource_type: ACCESS_REQUEST_RESOURCE.into(),
        id: Some(rid.to_string()),
        owner: Some(req.requester.clone()),
        classification: a.effective_classification,
        attributes: BTreeMap::new(),
        fields: BTreeSet::new(),
    };
    // Approving grants the requester access, so it also needs ExpandAccess (human-only in the
    // central policy; agents and delegated principals are refused there).
    let policy = tri!(tx, cx.permit(Verb::Approve, resource.clone(), "decide").await);
    let policy = match d.decision {
        DecisionKind::Approve => tri!(tx, cx.permit(Verb::ExpandAccess, resource, "decide").await),
        DecisionKind::Deny => policy,
    };
    let out = match requests::decide_request(tx.conn(), rid, cx.actor(), &d).await {
        Ok(Some(o)) => o,
        Ok(None) => return abort(tx, cx.not_found()).await,
        Err(e) => return abort(tx, cx.err(e, ACCESS_REQUEST_RESOURCE, Some(rid.to_string()), "decide").await).await,
    };
    tri!(tx, cx.audit(&mut tx, ACCESS_REQUEST_RESOURCE, rid, "decide", policy, Some(&json!(out))).await);
    cx.commit(tx).await?;
    Ok(Json(json!(out)))
}

async fn cancel_request(cx: Cx, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    let rid = cx.uuid(&id)?;
    let policy = cx.require_owned(Verb::Create, ACCESS_REQUEST_RESOURCE, "cancel", Some(cx.p.subject.clone())).await?;
    let mut tx = cx.tx().await?;
    let ok = tri!(tx, requests::cancel_request(tx.conn(), rid, cx.actor()).await.map_err(|e| cx.internal(&e.to_string())));
    if !ok {
        return abort(tx, cx.not_found()).await;
    }
    tri!(tx, cx.audit(&mut tx, ACCESS_REQUEST_RESOURCE, rid, "cancel", policy, None).await);
    cx.commit(tx).await?;
    Ok(Json(json!({ "id": rid, "status": "cancelled" })))
}

// ---------------- metadata discovery ----------------

async fn ingest_event(cx: Cx, body: Bytes) -> Result<Json<Value>, ApiError> {
    let env: EventEnvelope = cx.body(&body)?;
    let policy = cx.require(Verb::Create, DISCOVERY_RESOURCE, "ingest").await?;
    let payload = match discovery::decode(&env, cx.p.tenant_id.as_uuid()) {
        Ok(p) => p,
        Err(e) => return Err(cx.err(e, DISCOVERY_RESOURCE, Some(env.event_id.to_string()), "ingest").await),
    };
    let mut tx = cx.tx().await?;
    let report = match disc_store::ingest(tx.conn(), env.event_id, &payload, cx.actor()).await {
        Ok(r) => r,
        Err(e) => return abort(tx, cx.err(e, DISCOVERY_RESOURCE, Some(env.event_id.to_string()), "ingest").await).await,
    };
    if !report.duplicate {
        tri!(tx, cx.audit(&mut tx, DISCOVERY_RESOURCE, env.event_id, "ingest", policy, Some(&json!(report))).await);
    }
    cx.commit(tx).await?;
    Ok(Json(json!(report)))
}
