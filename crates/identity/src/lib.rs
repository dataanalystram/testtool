//! OIDC access-token validation.
//!
//! Validation order (all server-side, fail closed):
//! 1. header: `alg` must be in the configured asymmetric allow-list (never `none`/`HS*`), `kid` required;
//! 2. key: resolved from the issuer JWKS by `kid`; the JWK's own `alg`/`kty` must agree with the header;
//! 3. signature, `iss`, `aud`, `exp`, `nbf` (bounded leeway), required `sub`/`exp`/`iss`/`aud`;
//! 4. token type: Keycloak access tokens carry `typ: Bearer`; ID/refresh tokens are rejected;
//! 5. revocation: session (`sid`) / token (`jti`) deny-list hook;
//! 6. tenant: taken ONLY from the configured tenant claim and must be a UUID.
//!
//! The resulting [`Principal`] is the only source of tenant identity for the request.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use jsonwebtoken::jwk::{AlgorithmParameters, Jwk, JwkSet, KeyAlgorithm};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;
use uuid::Uuid;

use axiom_tenancy::{ActorType, TenantContext, TenantId};

#[cfg(feature = "test-support")]
pub mod testing;

pub mod logout;
pub use logout::{BACKCHANNEL_LOGOUT_EVENT, LogoutEvent, RevocationSet};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum AuthError {
    #[error("malformed token")]
    Malformed,
    #[error("algorithm not allowed")]
    AlgorithmNotAllowed,
    #[error("unknown signing key")]
    UnknownKey,
    #[error("key/algorithm mismatch")]
    KeyMismatch,
    #[error("invalid signature")]
    InvalidSignature,
    #[error("token expired")]
    Expired,
    #[error("token not yet valid")]
    NotYetValid,
    #[error("invalid issuer")]
    InvalidIssuer,
    #[error("invalid audience")]
    InvalidAudience,
    #[error("missing required claim: {0}")]
    MissingClaim(&'static str),
    #[error("wrong token type")]
    WrongTokenType,
    #[error("token or session revoked")]
    Revoked,
    #[error("tenant claim missing or invalid")]
    InvalidTenant,
    #[error("key source unavailable")]
    KeySourceUnavailable,
    #[error("request names a tenant other than the authenticated one")]
    TenantMismatch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PrincipalKind {
    Human,
    Service,
    Agent,
    Workload,
}

impl PrincipalKind {
    pub fn actor_type(self) -> ActorType {
        match self {
            PrincipalKind::Human => ActorType::Human,
            PrincipalKind::Service => ActorType::Service,
            PrincipalKind::Agent => ActorType::Agent,
            PrincipalKind::Workload => ActorType::Workload,
        }
    }
}

/// A verified caller.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Principal {
    pub subject: String,
    pub tenant_id: TenantId,
    pub kind: PrincipalKind,
    pub roles: BTreeSet<String>,
    pub groups: BTreeSet<String>,
    pub mfa: bool,
    pub client_id: Option<String>,
    /// For agents: the agent registry id.
    pub agent_id: Option<String>,
    /// For delegated agent sessions: the human subject the agent acts for.
    pub delegated_by: Option<String>,
    pub session_id: Option<String>,
    pub expires_at: i64,
}

impl Principal {
    /// The tenant for a request. The tenant ALWAYS comes from the validated token. A tenant id the
    /// client put in the body, path, query or a header is never used; if present it must equal the
    /// token's tenant, otherwise the request is rejected (it is either a bug or an attack).
    pub fn resolve_tenant(&self, client_supplied: Option<&str>) -> Result<TenantId, AuthError> {
        match client_supplied {
            None => Ok(self.tenant_id),
            Some(s) => match Uuid::parse_str(s.trim()) {
                Ok(u) if u == self.tenant_id.as_uuid() => Ok(self.tenant_id),
                _ => Err(AuthError::TenantMismatch),
            },
        }
    }

    pub fn tenant_context(&self, correlation_id: &str) -> TenantContext {
        TenantContext::new(self.tenant_id, self.subject.clone(), self.kind.actor_type(), correlation_id)
    }
}

#[derive(Debug, Clone)]
pub struct ValidatorConfig {
    pub issuer: String,
    pub audience: String,
    pub allowed_algorithms: Vec<Algorithm>,
    pub tenant_claim: String,
    pub leeway_secs: u64,
    /// Accepted `typ` claim values (Keycloak access tokens: "Bearer"). Empty = don't check.
    pub accepted_token_types: Vec<String>,
    /// `acr` values that count as multi-factor (in addition to `amr` entries).
    pub mfa_acr_values: Vec<String>,
}

impl ValidatorConfig {
    pub fn new(issuer: &str, audience: &str) -> Self {
        Self {
            issuer: issuer.to_string(),
            audience: audience.to_string(),
            allowed_algorithms: vec![Algorithm::RS256, Algorithm::PS256, Algorithm::ES256],
            tenant_claim: "axiom_tenant".into(),
            leeway_secs: 30,
            accepted_token_types: vec!["Bearer".into()],
            mfa_acr_values: vec!["mfa".into(), "gold".into()],
        }
    }

    pub fn parse_algorithms(names: &[String]) -> Result<Vec<Algorithm>, AuthError> {
        names
            .iter()
            .map(|n| match n.as_str() {
                "RS256" => Ok(Algorithm::RS256),
                "RS384" => Ok(Algorithm::RS384),
                "RS512" => Ok(Algorithm::RS512),
                "PS256" => Ok(Algorithm::PS256),
                "PS384" => Ok(Algorithm::PS384),
                "PS512" => Ok(Algorithm::PS512),
                "ES256" => Ok(Algorithm::ES256),
                "ES384" => Ok(Algorithm::ES384),
                "EdDSA" => Ok(Algorithm::EdDSA),
                _ => Err(AuthError::AlgorithmNotAllowed),
            })
            .collect()
    }
}

/// Where verification keys come from.
#[async_trait]
pub trait KeySource: Send + Sync {
    async fn key(&self, kid: &str) -> Result<Jwk, AuthError>;
}

/// Fixed JWKS (tests, air-gapped deployments with pinned keys).
#[derive(Debug, Clone)]
pub struct StaticJwks(pub JwkSet);

#[async_trait]
impl KeySource for StaticJwks {
    async fn key(&self, kid: &str) -> Result<Jwk, AuthError> {
        self.0.find(kid).cloned().ok_or(AuthError::UnknownKey)
    }
}

/// Remote JWKS with caching. An unknown `kid` triggers at most one refresh per
/// `min_refresh_interval` (key rotation support without letting attackers force refetch storms).
#[derive(Debug)]
pub struct RemoteJwks {
    url: String,
    http: reqwest::Client,
    min_refresh_interval: Duration,
    cache: RwLock<(Option<JwkSet>, Option<Instant>)>,
}

impl RemoteJwks {
    pub fn new(url: &str) -> Result<Self, AuthError> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| AuthError::KeySourceUnavailable)?;
        Ok(Self { url: url.to_string(), http, min_refresh_interval: Duration::from_secs(30), cache: RwLock::new((None, None)) })
    }

    async fn refresh(&self) -> Result<(), AuthError> {
        let mut guard = self.cache.write().await;
        if let Some(at) = guard.1
            && at.elapsed() < self.min_refresh_interval
            && guard.0.is_some()
        {
            return Ok(());
        }
        let resp = self.http.get(&self.url).send().await.map_err(|_| AuthError::KeySourceUnavailable)?;
        if !resp.status().is_success() {
            return Err(AuthError::KeySourceUnavailable);
        }
        let set: JwkSet = resp.json().await.map_err(|_| AuthError::KeySourceUnavailable)?;
        *guard = (Some(set), Some(Instant::now()));
        Ok(())
    }
}

#[async_trait]
impl KeySource for RemoteJwks {
    async fn key(&self, kid: &str) -> Result<Jwk, AuthError> {
        if let Some(set) = &self.cache.read().await.0
            && let Some(k) = set.find(kid)
        {
            return Ok(k.clone());
        }
        self.refresh().await?;
        self.cache.read().await.0.as_ref().and_then(|s| s.find(kid).cloned()).ok_or(AuthError::UnknownKey)
    }
}

/// Session / token revocation (Keycloak back-channel logout feeds this in production).
pub trait RevocationList: Send + Sync {
    fn is_revoked(&self, session_id: Option<&str>, token_id: Option<&str>) -> bool;
    /// Subject-wide revocation (a logout without `sid`): true when tokens of `subject` issued at
    /// `issued_at` (or with no `iat`) are no longer accepted.
    fn is_subject_revoked(&self, _subject: &str, _issued_at: Option<i64>) -> bool {
        false
    }
}

#[derive(Debug, Default)]
pub struct InMemoryRevocations {
    inner: std::sync::RwLock<HashSet<String>>,
}

impl InMemoryRevocations {
    pub fn revoke(&self, id: &str) {
        if let Ok(mut g) = self.inner.write() {
            g.insert(id.to_string());
        }
    }
}

impl RevocationList for InMemoryRevocations {
    fn is_revoked(&self, sid: Option<&str>, jti: Option<&str>) -> bool {
        // Fail closed if the lock is poisoned.
        let Ok(g) = self.inner.read() else { return true };
        sid.is_some_and(|s| g.contains(s)) || jti.is_some_and(|j| g.contains(j))
    }
}

#[derive(Debug, Deserialize)]
struct RawClaims {
    sub: Option<String>,
    exp: Option<i64>,
    iat: Option<i64>,
    typ: Option<String>,
    azp: Option<String>,
    sid: Option<String>,
    jti: Option<String>,
    acr: Option<String>,
    #[serde(default)]
    amr: Vec<String>,
    preferred_username: Option<String>,
    client_id: Option<String>,
    #[serde(default)]
    groups: Vec<String>,
    realm_access: Option<RoleSet>,
    #[serde(default)]
    resource_access: BTreeMap<String, RoleSet>,
    #[serde(flatten)]
    extra: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Deserialize, Default)]
struct RoleSet {
    #[serde(default)]
    roles: Vec<String>,
}

pub struct TokenValidator {
    cfg: ValidatorConfig,
    keys: Arc<dyn KeySource>,
    revocations: Arc<dyn RevocationList>,
}

impl std::fmt::Debug for TokenValidator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenValidator").field("cfg", &self.cfg).finish_non_exhaustive()
    }
}

fn jwk_algorithm(jwk: &Jwk) -> Option<Algorithm> {
    match jwk.common.key_algorithm? {
        KeyAlgorithm::RS256 => Some(Algorithm::RS256),
        KeyAlgorithm::RS384 => Some(Algorithm::RS384),
        KeyAlgorithm::RS512 => Some(Algorithm::RS512),
        KeyAlgorithm::PS256 => Some(Algorithm::PS256),
        KeyAlgorithm::PS384 => Some(Algorithm::PS384),
        KeyAlgorithm::PS512 => Some(Algorithm::PS512),
        KeyAlgorithm::ES256 => Some(Algorithm::ES256),
        KeyAlgorithm::ES384 => Some(Algorithm::ES384),
        KeyAlgorithm::EdDSA => Some(Algorithm::EdDSA),
        _ => None,
    }
}

fn kty_matches(jwk: &Jwk, alg: Algorithm) -> bool {
    matches!(
        (&jwk.algorithm, alg),
        (
            AlgorithmParameters::RSA(_),
            Algorithm::RS256 | Algorithm::RS384 | Algorithm::RS512 | Algorithm::PS256 | Algorithm::PS384 | Algorithm::PS512
        ) | (AlgorithmParameters::EllipticCurve(_), Algorithm::ES256 | Algorithm::ES384)
            | (AlgorithmParameters::OctetKeyPair(_), Algorithm::EdDSA)
    )
}

impl TokenValidator {
    pub fn new(cfg: ValidatorConfig, keys: Arc<dyn KeySource>, revocations: Arc<dyn RevocationList>) -> Self {
        Self { cfg, keys, revocations }
    }

    pub async fn validate(&self, token: &str) -> Result<Principal, AuthError> {
        if token.len() > 16 * 1024 {
            return Err(AuthError::Malformed);
        }
        let header = decode_header(token).map_err(|_| AuthError::Malformed)?;
        if !self.cfg.allowed_algorithms.contains(&header.alg) {
            return Err(AuthError::AlgorithmNotAllowed);
        }
        let kid = header.kid.as_deref().ok_or(AuthError::MissingClaim("kid"))?;
        let jwk = self.keys.key(kid).await?;
        if let Some(jwk_alg) = jwk_algorithm(&jwk)
            && jwk_alg != header.alg
        {
            return Err(AuthError::KeyMismatch);
        }
        if !kty_matches(&jwk, header.alg) {
            return Err(AuthError::KeyMismatch);
        }
        let key = DecodingKey::from_jwk(&jwk).map_err(|_| AuthError::KeyMismatch)?;

        let mut v = Validation::new(header.alg);
        v.algorithms = vec![header.alg];
        v.set_issuer(&[self.cfg.issuer.as_str()]);
        v.set_audience(&[self.cfg.audience.as_str()]);
        v.leeway = self.cfg.leeway_secs;
        v.validate_exp = true;
        v.validate_nbf = true;
        v.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);

        let data = decode::<RawClaims>(token, &key, &v).map_err(|e| {
            use jsonwebtoken::errors::ErrorKind as K;
            match e.kind() {
                K::ExpiredSignature => AuthError::Expired,
                K::ImmatureSignature => AuthError::NotYetValid,
                K::InvalidIssuer => AuthError::InvalidIssuer,
                K::InvalidAudience => AuthError::InvalidAudience,
                K::InvalidSignature => AuthError::InvalidSignature,
                K::MissingRequiredClaim(c) => match c.as_str() {
                    "exp" => AuthError::MissingClaim("exp"),
                    "iss" => AuthError::MissingClaim("iss"),
                    "aud" => AuthError::MissingClaim("aud"),
                    _ => AuthError::MissingClaim("sub"),
                },
                K::InvalidAlgorithm => AuthError::AlgorithmNotAllowed,
                _ => AuthError::Malformed,
            }
        })?;
        let c = data.claims;

        if !self.cfg.accepted_token_types.is_empty() && !c.typ.as_ref().is_some_and(|t| self.cfg.accepted_token_types.contains(t)) {
            return Err(AuthError::WrongTokenType);
        }
        if self.revocations.is_revoked(c.sid.as_deref(), c.jti.as_deref()) {
            return Err(AuthError::Revoked);
        }
        let subject = c.sub.ok_or(AuthError::MissingClaim("sub"))?;
        if self.revocations.is_subject_revoked(&subject, c.iat) {
            return Err(AuthError::Revoked);
        }
        let tenant = c
            .extra
            .get(&self.cfg.tenant_claim)
            .and_then(|v| v.as_str())
            .and_then(|s| Uuid::parse_str(s).ok())
            .ok_or(AuthError::InvalidTenant)?;

        let mut roles: BTreeSet<String> = c.realm_access.map(|r| r.roles.into_iter().collect()).unwrap_or_default();
        if let Some(r) = c.resource_access.get(&self.cfg.audience) {
            roles.extend(r.roles.iter().cloned());
        }
        let agent_id = c.extra.get("axiom_agent_id").and_then(|v| v.as_str()).map(str::to_string);
        let workload = c.extra.get("axiom_workload").and_then(|v| v.as_str()).is_some();
        let is_service = c.client_id.is_some() || c.preferred_username.as_deref().is_some_and(|u| u.starts_with("service-account-"));
        let kind = if agent_id.is_some() {
            PrincipalKind::Agent
        } else if workload {
            PrincipalKind::Workload
        } else if is_service {
            PrincipalKind::Service
        } else {
            PrincipalKind::Human
        };
        let mfa = c.amr.iter().any(|m| matches!(m.as_str(), "otp" | "mfa" | "hwk" | "webauthn" | "totp"))
            || c.acr.as_ref().is_some_and(|a| self.cfg.mfa_acr_values.contains(a));

        Ok(Principal {
            subject,
            tenant_id: TenantId::from_uuid(tenant),
            kind,
            roles,
            groups: c.groups.into_iter().collect(),
            mfa,
            client_id: c.client_id.or(c.azp),
            agent_id,
            delegated_by: c.extra.get("axiom_delegated_by").and_then(|v| v.as_str()).map(str::to_string),
            session_id: c.sid,
            expires_at: c.exp.unwrap_or_default(),
        })
    }
}
