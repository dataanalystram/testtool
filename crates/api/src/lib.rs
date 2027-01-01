//! Minimal Axum API: the first end-to-end security integration milestone (M0.1).
//!
//! Every request passes, in order:
//! 1. **correlation** - a request id (validated `x-request-id`, or a fresh UUIDv7) attached to the
//!    request, every log line, every audit event, every error body and the response header;
//! 2. **rate limit (pre-auth)** - token bucket per client address;
//! 3. **authentication** - `Authorization: Bearer` validated against Keycloak's JWKS (issuer,
//!    audience, algorithm allow-list, expiry, revocation); the tenant comes ONLY from the token;
//! 4. **rate limit (per principal)** - token bucket per tenant + subject;
//! 5. **central authorization** - handlers obtain a bound, single-use [`Permit`] from the shared
//!    [`Enforcer`] and redeem it for exactly the operation they execute, honouring field redaction
//!    and dry-run obligations;
//! 6. **tenant-bound transaction** - `TenantDb::begin_as` binds tenant AND principal to the
//!    database transaction (RLS enforces the tenant; database functions see the principal);
//! 7. **audit** - allowed operations append an audit event inside the business transaction;
//!    denials are appended in their own transaction, so they survive the business rollback.
//!
//! Client-supplied tenant ids (header `x-axiom-tenant`) must equal the token's tenant or the
//! request is refused; client-supplied roles are never read.
//!
//! API surface (M0.2): every route is served under the stable prefix `/api/v1` (see
//! `axiom_contracts::api`); the original `/v1/...` paths stay as aliases and answer with a
//! `Link: <...>; rel="successor-version"` header. `x-axiom-api-version` is optional; an
//! unsupported value is a 400 `unsupported_api_version`. **Every** error, including unmatched
//! routes, wrong methods and errors produced by extractors or layers, is an RFC 9457
//! `application/problem+json` body ([`axiom_contracts::ErrorResponse`]) with a stable `code` and
//! the request's `correlation_id`. No CORS headers are emitted: the browser app is served
//! same-origin behind a reverse proxy (security/API_VERSIONING_AND_CORS.md).

pub mod revocation;
pub use dataintel::{DataIntelRuntime, PATHS as DATAINTEL_PATHS};
pub use revocation::RevocationHub;

mod agents;
mod assurance;
mod automation;
mod catalog;
mod dataintel;
mod intelligence;
mod ontology;
mod outcomes;
mod principals;
mod reconcile;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use axiom_audit::{AuditEvent, Decision as AuditDecision, Outcome, append, append_standalone};
use axiom_authorization::{
    Action, Channel, Classification, Denied, Enforcer, POLICY_RESOURCE, RequestContext, Resource, Subject, SubjectKind, Verb,
    default_policy,
};
use axiom_contracts::api::{API_VERSION_HEADER, ApiVersion};
use axiom_contracts::error::{ErrorResponse, PROBLEM_JSON_CONTENT_TYPE, codes};
use axiom_identity::{Principal, PrincipalKind, TokenValidator};
use axiom_tenancy::{BoundPrincipal, TenancyError, TenantContext, TenantDb};
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Extension, Json, Router};
use chrono::Utc;
use serde_json::{Value, json};
use tracing::Instrument;
use uuid::Uuid;

/// Header carrying the request / correlation id.
pub const REQUEST_ID: &str = "x-request-id";
/// Optional client statement of the tenant; must match the token.
pub const TENANT_HEADER: &str = "x-axiom-tenant";

/// Stable error codes emitted by this API (extension member `code` of the problem body).
/// Codes shared across workstreams live in `axiom_contracts::error::codes`; the API-specific
/// ones are listed here so the registry in security/API_VERSIONING_AND_CORS.md stays complete.
pub mod error_codes {
    pub use axiom_contracts::error::codes::*;
    pub const INVALID_ID: &str = "invalid_id";
    pub const INVALID_BODY: &str = "invalid_body";
    pub const UNKNOWN_OBJECT_TYPE: &str = "unknown_object_type";
    pub const METHOD_NOT_ALLOWED: &str = "method_not_allowed";
    pub const BODY_TOO_LARGE: &str = "body_too_large";
    pub const UNSUPPORTED_MEDIA_TYPE: &str = "unsupported_media_type";
    pub const CLIENT_ERROR: &str = "client_error";
    pub const INVALID_LOGOUT_TOKEN: &str = "invalid_logout_token";
}

/// An API error, rendered as RFC 9457 `application/problem+json`
/// (`{"type","title","status","detail","code","correlation_id"}`). `message` becomes `detail`;
/// it must never carry SQL, rule ids, stack traces or another tenant's identifiers.
#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
    correlation_id: String,
}

impl ApiError {
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>, rid: &RequestId) -> Self {
        Self { status, code, message: message.into(), correlation_id: rid.0.clone() }
    }
    pub(crate) fn internal(rid: &RequestId, what: &str) -> Self {
        tracing::error!(correlation_id = %rid.0, error = %what, "internal error");
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", "internal error", rid)
    }
}

impl ApiError {
    /// The problem body this error renders as.
    pub fn problem(&self) -> ErrorResponse {
        let title = self.status.canonical_reason().unwrap_or("Error");
        ErrorResponse::new(self.status.as_u16(), self.code, title)
            .with_detail(self.message.clone())
            .with_correlation_id(self.correlation_id.clone())
    }
    pub fn status(&self) -> StatusCode {
        self.status
    }
    pub fn code(&self) -> &'static str {
        self.code
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = serde_json::to_vec(&self.problem()).unwrap_or_else(|_| b"{}".to_vec());
        let mut r = (self.status, [(header::CONTENT_TYPE, HeaderValue::from_static(PROBLEM_JSON_CONTENT_TYPE))], body).into_response();
        if self.status == StatusCode::UNAUTHORIZED {
            r.headers_mut().insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }
        r
    }
}

#[derive(Debug, Clone)]
pub struct RequestId(pub String);

#[derive(Debug, Clone)]
pub struct Authenticated(pub Principal);

/// Token-bucket limits.
#[derive(Debug, Clone, Copy)]
pub struct RateLimits {
    pub capacity: f64,
    pub refill_per_sec: f64,
}

impl Default for RateLimits {
    fn default() -> Self {
        Self { capacity: 120.0, refill_per_sec: 20.0 }
    }
}

#[derive(Debug)]
struct RateLimiter {
    limits: RateLimits,
    buckets: Mutex<HashMap<String, (f64, Instant)>>,
}

impl RateLimiter {
    fn allow(&self, key: &str) -> bool {
        let Ok(mut g) = self.buckets.lock() else { return false };
        let now = Instant::now();
        if g.len() > 100_000 {
            let cap = self.limits.capacity;
            let rate = self.limits.refill_per_sec;
            g.retain(|_, (tokens, at)| *tokens + now.duration_since(*at).as_secs_f64() * rate < cap);
        }
        let (tokens, at) = g.entry(key.to_string()).or_insert((self.limits.capacity, now));
        *tokens = (*tokens + now.duration_since(*at).as_secs_f64() * self.limits.refill_per_sec).min(self.limits.capacity);
        *at = now;
        if *tokens >= 1.0 {
            *tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

pub(crate) struct Inner {
    validator: TokenValidator,
    enforcer: Enforcer,
    tdb: TenantDb,
    limiter: RateLimiter,
}

#[derive(Clone)]
pub struct AppState {
    pub(crate) inner: Arc<Inner>,
    /// Keycloak back-channel logout receiver (absent: the logout route answers 404).
    revocation: Option<Arc<RevocationHub>>,
    /// Deployment profile. `None` (the default) counts as non-local: profile-gated routes such
    /// as the synthetic demo seed are not mounted.
    profile: Option<axiom_config::Profile>,
    /// Verified readiness report served read-only by `/api/v1/assurance/...` (absent: 503).
    assurance: Option<Arc<axiom_assurance::Report>>,
    /// Reverse proxies whose forwarding header names the client for the pre-authentication rate
    /// limit (default: none, the TCP peer is the client).
    proxies: Arc<axiom_config::TrustedProxies>,
    /// M10: read-only connectors and the secret store for data-intelligence operations (absent:
    /// those operations answer 503; reads and governance work without it).
    pub(crate) dataintel: Option<Arc<dyn DataIntelRuntime>>,
}

impl std::fmt::Debug for AppState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppState").field("tdb", &self.inner.tdb.mode_name()).finish()
    }
}

impl AppState {
    pub fn new(validator: TokenValidator, enforcer: Enforcer, tdb: TenantDb, limits: RateLimits) -> Self {
        Self {
            inner: Arc::new(Inner { validator, enforcer, tdb, limiter: RateLimiter { limits, buckets: Mutex::new(HashMap::new()) } }),
            revocation: None,
            profile: None,
            assurance: None,
            proxies: Arc::new(axiom_config::TrustedProxies::default()),
            dataintel: None,
        }
    }
    /// Believe the configured forwarding header from these trusted proxies when keying the
    /// pre-authentication rate limit (`axiom_config::AppConfig::trusted_proxies`). The right-most
    /// untrusted hop is the client; a header from any other peer is ignored.
    pub fn with_trusted_proxies(mut self, proxies: axiom_config::TrustedProxies) -> Self {
        self.proxies = Arc::new(proxies);
        self
    }
    /// Serve a readiness report on `/api/v1/assurance/...`. Load it with
    /// `axiom_assurance::Report::load_verified` (ledger hash chain, MAC when keyed, report-ledger
    /// binding) before handing it over. Readiness evidence, never a certification.
    pub fn with_assurance_report(mut self, report: axiom_assurance::Report) -> Self {
        self.assurance = Some(Arc::new(report));
        self
    }
    /// Accept Keycloak back-channel logout tokens. The hub's [`axiom_identity::RevocationSet`]
    /// must be the revocation list the [`TokenValidator`] was built with.
    pub fn with_revocation_hub(mut self, hub: Arc<RevocationHub>) -> Self {
        self.revocation = Some(hub);
        self
    }
    /// Declare the deployment profile (from `axiom_config::Config`). Only local profiles mount the
    /// synthetic demo routes; staging, production and BYOC never do.
    pub fn with_profile(mut self, profile: axiom_config::Profile) -> Self {
        self.profile = Some(profile);
        self
    }
    /// Whether local-only demo routes may be mounted.
    pub(crate) fn demo_routes_enabled(&self) -> bool {
        self.profile.is_some_and(axiom_config::Profile::is_local)
    }
    /// Give M10 its read-only connectors and the secret store (connection tests, discovery, sync,
    /// DQ, reconciliation, credential-reference rotation).
    pub fn with_dataintel_runtime(mut self, rt: Arc<dyn DataIntelRuntime>) -> Self {
        self.dataintel = Some(rt);
        self
    }
    pub fn enforcer(&self) -> &Enforcer {
        &self.inner.enforcer
    }
}

/// The application router with every security layer applied.
pub fn router(state: AppState) -> Router {
    let protected = Router::new()
        .route("/v1/me", get(me))
        .route("/v1/entities", post(create_entity))
        .route("/v1/entities/{id}", get(get_entity))
        .route("/v1/policy", put(install_policy))
        .merge(ontology::routes(state.demo_routes_enabled()))
        .merge(catalog::routes())
        .merge(intelligence::routes())
        .merge(outcomes::routes())
        .merge(agents::routes())
        .merge(assurance::routes())
        .merge(automation::routes())
        .merge(reconcile::routes())
        .merge(dataintel::routes())
        .merge(principals::routes())
        .layer(middleware::from_fn_with_state(state.clone(), authenticate));
    // Unauthenticated by design: the logout token itself is the credential (signed by the IdP).
    // Merged AFTER the authentication layer was applied, so that layer does not wrap it.
    let v1 = protected.route("/v1/auth/backchannel-logout", post(backchannel_logout));
    // Stable prefix `/api/v1/...` plus the original `/v1/...` aliases (same handlers and layers).
    Router::new()
        .route("/healthz", get(|| async { Json(json!({"status": "ok"})) }))
        .nest("/api", v1.clone())
        .merge(v1)
        .fallback(route_not_found)
        .layer(middleware::from_fn_with_state(state.clone(), rate_limit_by_address))
        .layer(middleware::from_fn(api_version))
        .layer(middleware::from_fn(problem_guard))
        .layer(middleware::from_fn(successor_link))
        .layer(middleware::from_fn(correlation))
        .with_state(state)
}

/// OIDC Back-Channel Logout 1.0 §2.8: 200 on success, 400 on an invalid token; `no-store`.
async fn backchannel_logout(State(st): State<AppState>, req: Request) -> Response {
    let rid = rid_of(&req);
    let Some(hub) = st.revocation.clone() else {
        return ApiError::new(StatusCode::NOT_FOUND, codes::NOT_FOUND, "no such resource", &rid).into_response();
    };
    let body = match axum::body::to_bytes(req.into_body(), 32 * 1024).await {
        Ok(b) => b,
        Err(_) => {
            return ApiError::new(StatusCode::PAYLOAD_TOO_LARGE, error_codes::BODY_TOO_LARGE, "logout request too large", &rid)
                .into_response();
        }
    };
    let invalid = |why: &str| {
        tracing::warn!(correlation_id = %rid.0, reason = %why, "back-channel logout rejected");
        let mut r = ApiError::new(StatusCode::BAD_REQUEST, error_codes::INVALID_LOGOUT_TOKEN, "invalid logout token", &rid).into_response();
        r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        r
    };
    let Some(token) = revocation::form_value(&body, "logout_token") else { return invalid("missing logout_token") };
    let ev = match st.inner.validator.validate_logout_token(&token, hub.audiences()).await {
        Ok(ev) => ev,
        Err(e) => return invalid(&e.to_string()),
    };
    if let Err(e) = hub.record(&ev).await {
        // Applied locally already. The cluster record failed: answer 5xx so the IdP retries
        // (revocation is idempotent, so a retried token is simply applied again).
        tracing::error!(correlation_id = %rid.0, error = %e, "failed to record session revocation");
        return ApiError::new(StatusCode::SERVICE_UNAVAILABLE, codes::DEPENDENCY_UNAVAILABLE, "revocation store unavailable", &rid)
            .into_response();
    }
    tracing::info!(correlation_id = %rid.0, has_sid = ev.session_id.is_some(), has_sub = ev.subject.is_some(), "session revoked by back-channel logout");
    let mut r = StatusCode::OK.into_response();
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

async fn route_not_found(req: Request) -> ApiError {
    ApiError::new(StatusCode::NOT_FOUND, codes::NOT_FOUND, "no such resource", &rid_of(&req))
}

/// `x-axiom-api-version`: absent = current; anything else unsupported = 400. Echoed on responses.
async fn api_version(req: Request, next: Next) -> Response {
    if let Some(v) = req.headers().get(API_VERSION_HEADER) {
        let supported = v.to_str().ok().and_then(ApiVersion::parse).is_some();
        if !supported {
            return ApiError::new(
                StatusCode::BAD_REQUEST,
                codes::UNSUPPORTED_API_VERSION,
                format!("supported {API_VERSION_HEADER} values: {}", ApiVersion::CURRENT.as_str()),
                &rid_of(&req),
            )
            .into_response();
        }
    }
    let mut resp = next.run(req).await;
    resp.headers_mut().insert(API_VERSION_HEADER, HeaderValue::from_static(ApiVersion::CURRENT.as_str()));
    resp
}

/// Status -> stable code for errors that did not come from an [`ApiError`] (axum's 405, extractor
/// rejections, body limits, a panic converted to 500 by a layer).
fn code_for_status(status: StatusCode) -> &'static str {
    match status {
        StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY => codes::VALIDATION_FAILED,
        StatusCode::UNAUTHORIZED => codes::UNAUTHENTICATED,
        StatusCode::FORBIDDEN => codes::FORBIDDEN,
        StatusCode::NOT_FOUND => codes::NOT_FOUND,
        StatusCode::METHOD_NOT_ALLOWED => error_codes::METHOD_NOT_ALLOWED,
        StatusCode::CONFLICT => codes::CONFLICT,
        StatusCode::PAYLOAD_TOO_LARGE => error_codes::BODY_TOO_LARGE,
        StatusCode::UNSUPPORTED_MEDIA_TYPE => error_codes::UNSUPPORTED_MEDIA_TYPE,
        StatusCode::TOO_MANY_REQUESTS => codes::RATE_LIMITED,
        StatusCode::SERVICE_UNAVAILABLE | StatusCode::BAD_GATEWAY | StatusCode::GATEWAY_TIMEOUT => codes::DEPENDENCY_UNAVAILABLE,
        s if s.is_server_error() => codes::INTERNAL,
        _ => error_codes::CLIENT_ERROR,
    }
}

fn is_problem(resp: &Response) -> bool {
    resp.headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim_start().to_ascii_lowercase().starts_with(PROBLEM_JSON_CONTENT_TYPE))
}

/// Every 4xx/5xx leaves as problem+json. A non-problem error body (from axum or a layer) is
/// DISCARDED, never forwarded: it may hold parser messages that echo client input.
async fn problem_guard(req: Request, next: Next) -> Response {
    let rid = rid_of(&req);
    let resp = next.run(req).await;
    let status = resp.status();
    if !(status.is_client_error() || status.is_server_error()) || is_problem(&resp) {
        return resp;
    }
    let message = match status {
        StatusCode::METHOD_NOT_ALLOWED => "method not allowed for this resource",
        StatusCode::NOT_FOUND => "no such resource",
        s if s.is_server_error() => "internal error",
        _ => "the request could not be processed",
    };
    let mut out = ApiError::new(status, code_for_status(status), message, &rid).into_response();
    if let Some(allow) = resp.headers().get(header::ALLOW) {
        out.headers_mut().insert(header::ALLOW, allow.clone());
    }
    out
}

/// `/v1/...` is an alias of `/api/v1/...`: point clients at the stable path.
async fn successor_link(req: Request, next: Next) -> Response {
    let successor = req.uri().path().strip_prefix("/v1/").map(|rest| format!("</api/v1/{rest}>; rel=\"successor-version\""));
    let mut resp = next.run(req).await;
    if let Some(v) = successor.and_then(|l| HeaderValue::from_str(&l).ok()) {
        resp.headers_mut().insert(header::LINK, v);
    }
    resp
}

/// Serve on `listener` (client addresses are needed for pre-auth rate limiting).
pub async fn serve(listener: tokio::net::TcpListener, state: AppState) -> std::io::Result<()> {
    axum::serve(listener, router(state).into_make_service_with_connect_info::<SocketAddr>()).await
}

fn valid_request_id(v: &str) -> bool {
    (8..=64).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

async fn correlation(mut req: Request, next: Next) -> Response {
    let rid = req
        .headers()
        .get(REQUEST_ID)
        .and_then(|v| v.to_str().ok())
        .filter(|v| valid_request_id(v))
        .map(str::to_string)
        .unwrap_or_else(|| Uuid::now_v7().to_string());
    req.extensions_mut().insert(RequestId(rid.clone()));
    let span = tracing::info_span!("request", correlation_id = %rid, method = %req.method(), path = %req.uri().path());
    let mut resp = next.run(req).instrument(span).await;
    if let Ok(v) = HeaderValue::from_str(&rid) {
        resp.headers_mut().insert(REQUEST_ID, v);
    }
    resp
}

fn rid_of(req: &Request) -> RequestId {
    req.extensions().get::<RequestId>().cloned().unwrap_or_else(|| RequestId(Uuid::now_v7().to_string()))
}

async fn rate_limit_by_address(State(st): State<AppState>, req: Request, next: Next) -> Response {
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip());
    let key = client_rate_key(&st.proxies, peer, req.headers());
    if !st.inner.limiter.allow(&key) {
        return ApiError::new(StatusCode::TOO_MANY_REQUESTS, "rate_limited", "too many requests", &rid_of(&req)).into_response();
    }
    next.run(req).await
}

/// Pre-authentication rate-limit key: the client address (through trusted proxies only, see
/// `axiom_config::proxy`). IPv6 clients are bucketed by /64, the smallest prefix a site is
/// normally assigned, so rotating addresses inside one allocation does not mint fresh buckets.
pub(crate) fn client_rate_key(proxies: &axiom_config::TrustedProxies, peer: Option<std::net::IpAddr>, headers: &HeaderMap) -> String {
    let Some(peer) = peer else { return "addr:unknown".to_string() };
    let values: Vec<&str> = headers.get_all(proxies.header().name()).iter().filter_map(|v| v.to_str().ok()).collect();
    match proxies.client_ip(peer, values) {
        std::net::IpAddr::V4(a) => format!("addr:{a}"),
        std::net::IpAddr::V6(a) => {
            let s = a.segments();
            format!("addr6:{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
    }
}

async fn authenticate(State(st): State<AppState>, mut req: Request, next: Next) -> Response {
    let rid = rid_of(&req);
    let token = req.headers().get("authorization").and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer ")).map(str::trim);
    let Some(token) = token.filter(|t| !t.is_empty()) else {
        tracing::warn!(correlation_id = %rid.0, "unauthenticated: missing bearer token");
        return ApiError::new(StatusCode::UNAUTHORIZED, "unauthenticated", "a valid bearer token is required", &rid).into_response();
    };
    let principal = match st.inner.validator.validate(token).await {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(correlation_id = %rid.0, reason = %e, "unauthenticated: token rejected");
            return ApiError::new(StatusCode::UNAUTHORIZED, "unauthenticated", "a valid bearer token is required", &rid).into_response();
        }
    };
    // M0.4: a principal disabled or offboarded in its tenant is refused (durable status, shared
    // by every instance through the revocation hub).
    if let Some(hub) = &st.revocation
        && hub.is_disabled(principal.tenant_id.as_uuid(), &principal.subject)
    {
        tracing::warn!(correlation_id = %rid.0, "unauthenticated: principal disabled");
        return ApiError::new(StatusCode::UNAUTHORIZED, "unauthenticated", "a valid bearer token is required", &rid).into_response();
    }
    if !st.inner.limiter.allow(&format!("sub:{}:{}", principal.tenant_id, principal.subject)) {
        return ApiError::new(StatusCode::TOO_MANY_REQUESTS, "rate_limited", "too many requests", &rid).into_response();
    }
    req.extensions_mut().insert(Authenticated(principal));
    next.run(req).await
}

/// Keycloak realm role -> Axiom policy role. Unknown roles grant nothing.
fn map_role(r: &str) -> Option<&'static str> {
    Some(match r {
        "axiom-admin" => "axiom_admin",
        "axiom-ontology-admin" => "ontology_admin",
        "axiom-analyst" => "analyst",
        "axiom-viewer" => "viewer",
        "axiom-editor" => "editor",
        "axiom-auditor" => "auditor",
        "axiom-access-admin" => "access_admin",
        "axiom-data-steward" => "data_steward",
        "axiom-finance-approver" => "finance_approver",
        _ => return None,
    })
}

/// Authorization subject derived ONLY from the validated principal.
pub fn subject_for(p: &Principal) -> Subject {
    let roles: BTreeSet<String> = p.roles.iter().filter_map(|r| map_role(r)).map(str::to_string).collect();
    let clearance = if roles.contains("axiom_admin") {
        Classification::Restricted
    } else if ["ontology_admin", "analyst", "auditor", "editor"].iter().any(|r| roles.contains(*r)) {
        Classification::Confidential
    } else {
        Classification::Internal
    };
    let kind = match p.kind {
        PrincipalKind::Human => SubjectKind::Human,
        PrincipalKind::Service => SubjectKind::Service,
        PrincipalKind::Agent => SubjectKind::Agent,
        PrincipalKind::Workload => SubjectKind::Workload,
    };
    Subject {
        tenant_id: p.tenant_id.as_uuid(),
        id: p.subject.clone(),
        kind,
        roles,
        attributes: BTreeMap::new(),
        clearance,
        mfa: p.mfa,
        agent_id: p.agent_id.clone(),
        on_behalf_of: None,
    }
    .with_markings(markings_from_principal(p))
}

/// Keycloak group path prefix that confers a marking (`/axiom-markings/<label>`). Only groups
/// in the validated token count; labels outside `[a-z0-9_-]{1,64}` are ignored (fail closed).
/// The realm exports emit the claim with a group-membership mapper (`full.path=true`, access
/// token) on the API and web clients (decision OD-10).
pub const MARKING_GROUP_PREFIX: &str = "/axiom-markings/";

/// The ONE source of a principal's markings for every API surface (ontology, catalog,
/// intelligence, agents, outcomes): the validated token's group paths `/axiom-markings/<m>`,
/// each label checked by [`axiom_authorization::valid_marking`] (decision OD-10).
///
/// Realm roles never confer a marking in a production build. The pre-OD-10 role form
/// `axiom-marking-<m>` is read only when the crate is built with the test-only feature
/// `legacy-role-markings` (enabled solely by this crate's dev-dependencies, never by a binary),
/// label-validated the same way and logged; it is removed after 2027-01-31 (a test fails the
/// build after that date while the feature still exists).
pub fn markings_from_principal(p: &Principal) -> BTreeSet<String> {
    let mut m = markings_from_groups(&p.groups);
    extend_legacy_role_markings(p, &mut m);
    m
}

#[cfg(feature = "legacy-role-markings")]
fn extend_legacy_role_markings(p: &Principal, m: &mut BTreeSet<String>) {
    let legacy: BTreeSet<String> = p
        .roles
        .iter()
        .filter_map(|r| r.strip_prefix(LEGACY_MARKING_ROLE_PREFIX))
        .filter(|l| axiom_authorization::valid_marking(l))
        .map(str::to_string)
        .collect();
    if !legacy.is_empty() {
        tracing::warn!(count = legacy.len(), "deprecated role-form markings read (test-only legacy-role-markings feature; OD-10)");
        m.extend(legacy);
    }
}

#[cfg(not(feature = "legacy-role-markings"))]
fn extend_legacy_role_markings(_: &Principal, _: &mut BTreeSet<String>) {}

/// Pre-OD-10 role prefix; read only under the test-only `legacy-role-markings` feature.
#[cfg(feature = "legacy-role-markings")]
pub const LEGACY_MARKING_ROLE_PREFIX: &str = "axiom-marking-";
/// Last day the test-only legacy role-form read may exist (OD-10 compatibility window).
#[cfg(feature = "legacy-role-markings")]
pub const LEGACY_MARKING_ROLES_SUNSET: &str = "2027-01-31";

fn markings_from_groups(groups: &BTreeSet<String>) -> BTreeSet<String> {
    groups
        .iter()
        .filter_map(|g| g.strip_prefix(MARKING_GROUP_PREFIX))
        .filter(|m| axiom_authorization::valid_marking(m))
        .map(str::to_string)
        .collect()
}

pub(crate) fn bound_principal(p: &Principal) -> BoundPrincipal {
    BoundPrincipal::new(p.subject.clone(), p.kind.actor_type(), p.mfa)
}

pub(crate) fn req_ctx() -> RequestContext {
    RequestContext { now: Utc::now(), channel: Channel::Rest, approval_ref: None }
}

/// A client-stated tenant must equal the token's tenant.
fn check_tenant_header(p: &Principal, headers: &HeaderMap, rid: &RequestId) -> Result<(), ApiError> {
    let stated = headers.get(TENANT_HEADER).map(|v| v.to_str().unwrap_or("<invalid>"));
    p.resolve_tenant(stated).map(|_| ()).map_err(|_| {
        ApiError::new(StatusCode::FORBIDDEN, "tenant_mismatch", "the request names a tenant other than the authenticated one", rid)
    })
}

/// Record a denial in its own transaction (survives the business rollback). Never masks the 403.
pub(crate) async fn audit_denial(
    st: &AppState,
    ctx: &TenantContext,
    resource_type: &str,
    resource_id: Option<String>,
    action: &str,
    policy: String,
) {
    let ev = AuditEvent::new(resource_type, resource_id, action, AuditDecision::Deny, Outcome::Denied).policy(policy);
    if let Err(e) = append_standalone(&st.inner.tdb, ctx, &ev).await {
        tracing::error!(correlation_id = %ctx.correlation_id(), error = %e, "failed to record denial audit event");
    }
}

fn tenancy_err(rid: &RequestId, e: TenancyError) -> ApiError {
    ApiError::internal(rid, &e.to_string())
}

async fn me(Extension(Authenticated(p)): Extension<Authenticated>) -> Json<Value> {
    // `markings` is the server-side OD-10 result (markings_from_principal), so clients never derive it.
    Json(json!({
        "subject": p.subject,
        "tenant_id": p.tenant_id.to_string(),
        "kind": p.kind,
        "roles": p.roles,
        "mfa": p.mfa,
        "markings": markings_from_principal(&p),
    }))
}

async fn get_entity(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let ctx = p.tenant_context(&rid.0);
    if let Err(e) = check_tenant_header(&p, &headers, &rid) {
        audit_denial(&st, &ctx, "entity", Some(id.clone()), "read", "tenant_mismatch".into()).await;
        return Err(e);
    }
    let id = Uuid::parse_str(&id).map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid_id", "entity id must be a UUID", &rid))?;
    let mut tx = st.inner.tdb.begin_as(&ctx, &bound_principal(&p)).await.map_err(|e| tenancy_err(&rid, e))?;
    let row: Option<(Option<String>, String, Value, String)> = sqlx::query_as(
        "SELECT e.owner_id, e.classification, e.properties, t.api_name
         FROM axiom.entities e JOIN axiom.object_types t ON t.tenant_id = e.tenant_id AND t.id = e.object_type_id
         WHERE e.id = $1",
    )
    .bind(id)
    .fetch_optional(tx.conn())
    .await
    .map_err(|e| ApiError::internal(&rid, &e.to_string()))?;
    // RLS: another tenant's entity is indistinguishable from a missing one (no existence oracle).
    let Some((owner, class, props, object_type)) = row else {
        let _ = tx.rollback().await;
        return Err(ApiError::new(StatusCode::NOT_FOUND, "not_found", "entity not found", &rid));
    };
    let props: BTreeMap<String, Value> =
        props.as_object().map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect()).unwrap_or_default();
    let resource = Resource {
        tenant_id: p.tenant_id.as_uuid(),
        resource_type: "entity".into(),
        id: Some(id.to_string()),
        owner,
        classification: Classification::parse(&class).unwrap_or(Classification::Restricted),
        attributes: BTreeMap::new(),
        fields: props.keys().cloned().collect(),
    };
    let subject = subject_for(&p);
    let action = Action::new(Verb::Read, "entity");
    let c = req_ctx();
    let permit = match st.inner.enforcer.check(&subject, &action, &resource, &c) {
        Ok(permit) => permit,
        Err(Denied(d)) => {
            let _ = tx.rollback().await;
            audit_denial(&st, &ctx, "entity", Some(id.to_string()), "read", d.policy_ref()).await;
            return Err(ApiError::new(StatusCode::FORBIDDEN, "forbidden", "not authorised for this operation", &rid));
        }
    };
    let policy_ref = permit.decision().policy_ref();
    let auth = st.inner.enforcer.redeem(permit, &subject, &action, &resource, &c).map_err(|e| ApiError::internal(&rid, &e.to_string()))?;
    let all_fields: BTreeSet<String> = props.keys().cloned().collect();
    let visible = auth.redact(props);
    let redacted: Vec<String> = all_fields.into_iter().filter(|f| !visible.contains_key(f)).collect();
    let ev = AuditEvent::new("entity", Some(id.to_string()), "read", AuditDecision::Allow, Outcome::Success).policy(policy_ref);
    append(&mut tx, &ev).await.map_err(|e| ApiError::internal(&rid, &e.to_string()))?;
    tx.commit().await.map_err(|e| tenancy_err(&rid, e))?;
    Ok(Json(json!({"id": id, "object_type": object_type, "classification": class, "properties": visible, "redacted_fields": redacted})))
}

async fn create_entity(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let ctx = p.tenant_context(&rid.0);
    if let Err(e) = check_tenant_header(&p, &headers, &rid) {
        audit_denial(&st, &ctx, "entity", None, "create", "tenant_mismatch".into()).await;
        return Err(e);
    }
    let v: Value =
        serde_json::from_slice(&body).map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid_body", "body must be JSON", &rid))?;
    let object_type =
        v["object_type"].as_str().ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "invalid_body", "object_type is required", &rid))?;
    let props = v.get("properties").cloned().unwrap_or_else(|| json!({}));
    let Some(map) = props.as_object() else {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "invalid_body", "properties must be an object", &rid));
    };
    let class_s = v["classification"].as_str().unwrap_or("internal");
    let class = Classification::parse(class_s)
        .ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "invalid_body", "unknown classification", &rid))?;
    let resource = Resource {
        tenant_id: p.tenant_id.as_uuid(),
        resource_type: "entity".into(),
        id: None,
        owner: Some(p.subject.clone()),
        classification: class,
        attributes: BTreeMap::new(),
        fields: map.keys().cloned().collect(),
    };
    let subject = subject_for(&p);
    let action = Action::new(Verb::Create, "entity");
    let c = req_ctx();
    let permit = match st.inner.enforcer.check(&subject, &action, &resource, &c) {
        Ok(permit) => permit,
        Err(Denied(d)) => {
            audit_denial(&st, &ctx, "entity", None, "create", d.policy_ref()).await;
            return Err(ApiError::new(StatusCode::FORBIDDEN, "forbidden", "not authorised for this operation", &rid));
        }
    };
    let policy_ref = permit.decision().policy_ref();
    // Mutations consume their permit in the durable ledger inside the business transaction
    // (single use across API instances; spent only if the write commits).
    let mut tx = st.inner.tdb.begin_as(&ctx, &bound_principal(&p)).await.map_err(|e| tenancy_err(&rid, e))?;
    let auth = match st.inner.enforcer.redeem_durable(permit, &subject, &action, &resource, &c, &mut tx).await {
        Ok(auth) => auth,
        Err(e) => {
            let _ = tx.rollback().await;
            return Err(ApiError::internal(&rid, &e.to_string()));
        }
    };
    if auth.ensure_may_commit().is_err() {
        let _ = tx.rollback().await;
        return Ok((
            StatusCode::OK,
            Json(json!({"dry_run": true, "would_create": {"object_type": object_type, "classification": class_s}})),
        ));
    }
    let type_id: Option<Uuid> = sqlx::query_scalar("SELECT id FROM axiom.object_types WHERE api_name = $1 ORDER BY version DESC LIMIT 1")
        .bind(object_type)
        .fetch_optional(tx.conn())
        .await
        .map_err(|e| ApiError::internal(&rid, &e.to_string()))?;
    let Some(type_id) = type_id else {
        let _ = tx.rollback().await;
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "unknown_object_type", "unknown object type", &rid));
    };
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO axiom.entities (object_type_id, owner_id, classification, properties) VALUES ($1, $2, $3, $4) RETURNING id",
    )
    .bind(type_id)
    .bind(&p.subject)
    .bind(class_s)
    .bind(&props)
    .fetch_one(tx.conn())
    .await
    .map_err(|e| ApiError::internal(&rid, &e.to_string()))?;
    let ev = AuditEvent::new("entity", Some(id.to_string()), "create", AuditDecision::Allow, Outcome::Success)
        .policy(policy_ref)
        .result_state(props.to_string().as_bytes());
    append(&mut tx, &ev).await.map_err(|e| ApiError::internal(&rid, &e.to_string()))?;
    tx.commit().await.map_err(|e| tenancy_err(&rid, e))?;
    Ok((StatusCode::CREATED, Json(json!({"id": id}))))
}

/// Policy installation (privilege-escalation target): Administer on the tenant's policy, MFA human.
async fn install_policy(
    State(st): State<AppState>,
    Extension(rid): Extension<RequestId>,
    Extension(Authenticated(p)): Extension<Authenticated>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let ctx = p.tenant_context(&rid.0);
    if let Err(e) = check_tenant_header(&p, &headers, &rid) {
        audit_denial(&st, &ctx, POLICY_RESOURCE, Some(POLICY_RESOURCE.into()), "administer", "tenant_mismatch".into()).await;
        return Err(e);
    }
    let subject = subject_for(&p);
    let resource = Enforcer::policy_resource(p.tenant_id.as_uuid());
    let c = req_ctx();
    let permit = match st.inner.enforcer.check(&subject, &Action::new(Verb::Administer, POLICY_RESOURCE), &resource, &c) {
        Ok(permit) => permit,
        Err(Denied(d)) => {
            audit_denial(&st, &ctx, POLICY_RESOURCE, Some(POLICY_RESOURCE.into()), "administer", d.policy_ref()).await;
            return Err(ApiError::new(StatusCode::FORBIDDEN, "forbidden", "not authorised for this operation", &rid));
        }
    };
    let version = st
        .inner
        .enforcer
        .install_policy(permit, &subject, default_policy(p.tenant_id.as_uuid()), &c)
        .map_err(|_| ApiError::new(StatusCode::FORBIDDEN, "forbidden", "not authorised for this operation", &rid))?;
    let mut tx = st.inner.tdb.begin_as(&ctx, &bound_principal(&p)).await.map_err(|e| tenancy_err(&rid, e))?;
    let ev = AuditEvent::new(POLICY_RESOURCE, Some(format!("v{version}")), "administer", AuditDecision::Allow, Outcome::Success);
    append(&mut tx, &ev).await.map_err(|e| ApiError::internal(&rid, &e.to_string()))?;
    tx.commit().await.map_err(|e| tenancy_err(&rid, e))?;
    Ok(Json(json!({"policy_version": version})))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_ids_are_validated() {
        assert!(valid_request_id("abcd-1234"));
        assert!(!valid_request_id("short"));
        assert!(!valid_request_id("has space in it"));
        assert!(!valid_request_id(&"x".repeat(65)));
        assert!(!valid_request_id("inject\r\nheader"));
    }

    #[test]
    fn rate_key_uses_trusted_proxy_header_only() {
        use axiom_config::{ForwardedHeader, TrustedProxies};
        let ip = |s: &str| Some(s.parse::<std::net::IpAddr>().unwrap());
        let mut h = HeaderMap::new();
        h.append("x-forwarded-for", HeaderValue::from_static("1.1.1.1, 198.51.100.7"));
        h.append("forwarded", HeaderValue::from_static("for=203.0.113.5"));
        let none = TrustedProxies::default();
        let web = TrustedProxies::parse("10.231.0.10/32", ForwardedHeader::XForwardedFor).unwrap();
        // Default: the peer (e.g. the web proxy) is the key; headers are ignored.
        assert_eq!(client_rate_key(&none, ip("10.231.0.10"), &h), "addr:10.231.0.10");
        // Trusted proxy: the right-most untrusted X-Forwarded-For hop; Forwarded is not read.
        assert_eq!(client_rate_key(&web, ip("10.231.0.10"), &h), "addr:198.51.100.7");
        // Spoofed header straight from an untrusted client: ignored, the peer is the key.
        assert_eq!(client_rate_key(&web, ip("198.51.100.66"), &h), "addr:198.51.100.66");
        // Two clients behind the same proxy get separate buckets.
        let mut h2 = HeaderMap::new();
        h2.insert("x-forwarded-for", HeaderValue::from_static("198.51.100.8"));
        assert_ne!(client_rate_key(&web, ip("10.231.0.10"), &h), client_rate_key(&web, ip("10.231.0.10"), &h2));
        // IPv6 clients share a bucket per /64.
        assert_eq!(client_rate_key(&none, ip("2001:db8:1:2:aaaa::1"), &h), client_rate_key(&none, ip("2001:db8:1:2:bbbb::9"), &h));
        assert_eq!(client_rate_key(&none, None, &h), "addr:unknown");
        let l = RateLimiter { limits: RateLimits { capacity: 2.0, refill_per_sec: 0.0 }, buckets: Mutex::new(HashMap::new()) };
        let a = client_rate_key(&web, ip("10.231.0.10"), &h);
        let b = client_rate_key(&web, ip("10.231.0.10"), &h2);
        assert!(l.allow(&a) && l.allow(&a) && !l.allow(&a), "client a exhausted");
        assert!(l.allow(&b), "client b behind the same proxy is unaffected");
    }

    #[test]
    fn rate_limiter_blocks_after_capacity() {
        let l = RateLimiter { limits: RateLimits { capacity: 3.0, refill_per_sec: 0.0 }, buckets: Mutex::new(HashMap::new()) };
        assert!((0..3).all(|_| l.allow("k")));
        assert!(!l.allow("k"));
        assert!(l.allow("other"));
    }

    #[test]
    fn markings_come_only_from_marking_groups() {
        let groups: BTreeSet<String> =
            ["/axiom-markings/finance", "/axiom-markings/Bad Label", "/other/hr", "/axiom-markings/", "axiom-markings/legal"]
                .into_iter()
                .map(str::to_string)
                .collect();
        assert_eq!(markings_from_groups(&groups), ["finance".to_string()].into_iter().collect());
    }

    fn principal(roles: &[&str], groups: &[&str]) -> Principal {
        Principal {
            subject: "u".into(),
            tenant_id: axiom_tenancy::TenantId::from_uuid(uuid::Uuid::nil()),
            kind: PrincipalKind::Human,
            roles: roles.iter().map(|r| r.to_string()).collect(),
            groups: groups.iter().map(|g| g.to_string()).collect(),
            mfa: false,
            client_id: None,
            agent_id: None,
            delegated_by: None,
            session_id: None,
            expires_at: 0,
        }
    }

    #[test]
    fn one_marking_source_for_every_surface() {
        // OD-10: groups confer markings (validated); the subject and every surface agree.
        let p = principal(&["axiom-analyst"], &["/axiom-markings/finance", "/axiom-markings/HR", "/tenant-alpha", "/axiom-markings/a,b"]);
        let want: BTreeSet<String> = ["finance".to_string()].into_iter().collect();
        assert_eq!(markings_from_principal(&p), want);
        assert_eq!(subject_for(&p).markings(), want);
        assert_eq!(crate::ontology::markings_for(&p), want);
    }

    #[cfg(not(feature = "legacy-role-markings"))]
    #[test]
    fn roles_never_confer_markings() {
        let p = principal(&["axiom-analyst", "axiom-marking-finance"], &[]);
        assert!(markings_from_principal(&p).is_empty());
        assert!(subject_for(&p).markings().is_empty());
    }

    #[cfg(feature = "legacy-role-markings")]
    #[test]
    fn legacy_role_markings_are_validated_and_time_boxed() {
        let p = principal(&["axiom-marking-finance", "axiom-marking-Bad Label", "axiom-marking-a,b"], &["/axiom-markings/hr"]);
        let want: BTreeSet<String> = ["finance".to_string(), "hr".to_string()].into_iter().collect();
        assert_eq!(markings_from_principal(&p), want);
        let sunset = chrono::NaiveDate::parse_from_str(LEGACY_MARKING_ROLES_SUNSET, "%Y-%m-%d").unwrap();
        assert!(
            chrono::Utc::now().date_naive() <= sunset,
            "OD-10 compatibility window ended {LEGACY_MARKING_ROLES_SUNSET}: remove the legacy-role-markings feature"
        );
    }

    #[test]
    fn steward_and_finance_roles_map() {
        assert_eq!(map_role("axiom-data-steward"), Some("data_steward"));
        assert_eq!(map_role("axiom-finance-approver"), Some("finance_approver"));
    }

    #[test]
    fn unknown_roles_grant_nothing() {
        assert_eq!(map_role("axiom-admin"), Some("axiom_admin"));
        assert_eq!(map_role("realm-admin"), None);
        assert_eq!(map_role("axiom_admin"), None, "policy role names are not accepted as Keycloak roles");
    }
}
