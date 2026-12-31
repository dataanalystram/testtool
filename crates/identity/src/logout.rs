//! Session revocation fed by Keycloak (M0.2).
//!
//! * **OIDC Back-Channel Logout 1.0** (<https://openid.net/specs/openid-connect-backchannel-1_0.html>):
//!   Keycloak POSTs a signed `logout_token` to the client's back-channel logout URL when a session
//!   ends (user logout, admin "sign out", session expiry, user disabled). [`TokenValidator::validate_logout_token`]
//!   checks it exactly as §2.6 requires (signature with the realm keys, `iss`, `aud`, `iat`, `exp`,
//!   `jti`, the `events` member, `sid` and/or `sub`, no `nonce`) and rejects replays by `jti`.
//! * [`RevocationSet`] is the in-process deny list the validator consults on every request:
//!   revoked session ids (`sid`) and subject-wide revocations (`sub` + time: tokens issued at or
//!   before the logout are refused). Entries expire after the longest access-token lifetime.
//! * Cross-instance propagation (PostgreSQL table + poller) lives in the API crate.

use std::collections::HashMap;
use std::sync::RwLock;
use std::time::{SystemTime, UNIX_EPOCH};

use jsonwebtoken::{Validation, decode, decode_header};
use serde::Deserialize;

use crate::{AuthError, RevocationList, TokenValidator, jwk_algorithm, kty_matches};

/// `events` member that identifies a back-channel logout token.
pub const BACKCHANNEL_LOGOUT_EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or_default()
}

/// A verified logout: the session and/or subject to revoke.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogoutEvent {
    pub issuer: String,
    pub session_id: Option<String>,
    pub subject: Option<String>,
    pub token_id: String,
    pub issued_at: i64,
}

#[derive(Debug, Deserialize)]
struct LogoutClaims {
    iss: Option<String>,
    sub: Option<String>,
    sid: Option<String>,
    iat: Option<i64>,
    jti: Option<String>,
    events: Option<serde_json::Map<String, serde_json::Value>>,
    nonce: Option<serde_json::Value>,
}

/// In-process revocation state (sessions and subjects), consulted by [`TokenValidator`].
#[derive(Debug, Default)]
pub struct RevocationSet {
    // sid / jti -> expiry (unix seconds)
    ids: RwLock<HashMap<String, i64>>,
    // sub -> (revoked at, expiry)
    subjects: RwLock<HashMap<String, (i64, i64)>>,
    // logout-token jti -> expiry (replay protection)
    seen_logout_tokens: RwLock<HashMap<String, i64>>,
}

impl RevocationSet {
    pub fn new() -> Self {
        Self::default()
    }

    /// Revoke one session (or token id) until `until` (unix seconds).
    pub fn revoke_session(&self, sid: &str, until: i64) {
        if let Ok(mut g) = self.ids.write() {
            let n = now();
            g.retain(|_, exp| *exp > n);
            g.insert(sid.to_string(), until);
        }
    }

    /// Refuse every token of `sub` issued at or before `at`, until `until`.
    pub fn revoke_subject(&self, sub: &str, at: i64, until: i64) {
        if let Ok(mut g) = self.subjects.write() {
            let n = now();
            g.retain(|_, (_, exp)| *exp > n);
            let e = g.entry(sub.to_string()).or_insert((at, until));
            e.0 = e.0.max(at);
            e.1 = e.1.max(until);
        }
    }

    /// Apply a verified logout. `max_token_lifetime_secs` bounds how long the entry is kept.
    pub fn apply(&self, ev: &LogoutEvent, max_token_lifetime_secs: i64) {
        let until = now() + max_token_lifetime_secs.max(60);
        if let Some(sid) = &ev.session_id {
            self.revoke_session(sid, until);
        }
        if let Some(sub) = &ev.subject {
            // Only a sub-only logout (no sid) revokes every session of the subject; with a sid,
            // the spec scopes the logout to that session.
            if ev.session_id.is_none() {
                self.revoke_subject(sub, ev.issued_at, until);
            }
        }
    }

    /// Record a logout token id; false when it was seen before (replay).
    fn first_use(&self, jti: &str, until: i64) -> bool {
        let Ok(mut g) = self.seen_logout_tokens.write() else { return false };
        let n = now();
        g.retain(|_, exp| *exp > n);
        g.insert(jti.to_string(), until).is_none()
    }
}

impl RevocationList for RevocationSet {
    fn is_revoked(&self, sid: Option<&str>, jti: Option<&str>) -> bool {
        let Ok(g) = self.ids.read() else { return true };
        let n = now();
        let hit = |k: Option<&str>| k.and_then(|k| g.get(k)).is_some_and(|exp| *exp > n);
        hit(sid) || hit(jti)
    }

    fn is_subject_revoked(&self, sub: &str, issued_at: Option<i64>) -> bool {
        let Ok(g) = self.subjects.read() else { return true };
        match g.get(sub) {
            Some((at, exp)) if *exp > now() => issued_at.is_none_or(|iat| iat <= *at),
            _ => false,
        }
    }
}

impl TokenValidator {
    /// Validate a back-channel logout token (OIDC Back-Channel Logout 1.0 §2.6) addressed to one
    /// of `audiences` (the client ids whose sessions this API honours). Replays are refused using
    /// `seen` (the same [`RevocationSet`] the validator consults is the natural choice).
    pub async fn validate_logout_token(&self, token: &str, audiences: &[String], seen: &RevocationSet) -> Result<LogoutEvent, AuthError> {
        if token.len() > 16 * 1024 || audiences.is_empty() {
            return Err(AuthError::Malformed);
        }
        let header = decode_header(token).map_err(|_| AuthError::Malformed)?;
        if !self.cfg.allowed_algorithms.contains(&header.alg) {
            return Err(AuthError::AlgorithmNotAllowed);
        }
        let kid = header.kid.as_deref().ok_or(AuthError::MissingClaim("kid"))?;
        let jwk = self.keys.key(kid).await?;
        if jwk_algorithm(&jwk).is_some_and(|a| a != header.alg) || !kty_matches(&jwk, header.alg) {
            return Err(AuthError::KeyMismatch);
        }
        let key = jsonwebtoken::DecodingKey::from_jwk(&jwk).map_err(|_| AuthError::KeyMismatch)?;
        let mut v = Validation::new(header.alg);
        v.algorithms = vec![header.alg];
        v.set_issuer(&[self.cfg.issuer.as_str()]);
        v.set_audience(audiences);
        v.leeway = self.cfg.leeway_secs;
        v.validate_exp = true;
        v.validate_nbf = true;
        v.set_required_spec_claims(&["exp", "iss", "aud"]);
        let data = decode::<LogoutClaims>(token, &key, &v).map_err(|e| {
            use jsonwebtoken::errors::ErrorKind as K;
            match e.kind() {
                K::ExpiredSignature => AuthError::Expired,
                K::ImmatureSignature => AuthError::NotYetValid,
                K::InvalidIssuer => AuthError::InvalidIssuer,
                K::InvalidAudience => AuthError::InvalidAudience,
                K::InvalidSignature => AuthError::InvalidSignature,
                K::InvalidAlgorithm => AuthError::AlgorithmNotAllowed,
                K::MissingRequiredClaim(_) => AuthError::MissingClaim("exp/iss/aud"),
                _ => AuthError::Malformed,
            }
        })?;
        let c = data.claims;
        let iat = c.iat.ok_or(AuthError::MissingClaim("iat"))?;
        let jti = c.jti.filter(|j| !j.is_empty() && j.len() <= 256).ok_or(AuthError::MissingClaim("jti"))?;
        let events = c.events.ok_or(AuthError::MissingClaim("events"))?;
        if !events.get(BACKCHANNEL_LOGOUT_EVENT).is_some_and(serde_json::Value::is_object) {
            return Err(AuthError::MissingClaim("events"));
        }
        // §2.6 step 6: a logout token must not carry a nonce (it is not an ID token).
        if c.nonce.is_some() {
            return Err(AuthError::Malformed);
        }
        let sid = c.sid.filter(|s| !s.is_empty() && s.len() <= 256);
        let sub = c.sub.filter(|s| !s.is_empty() && s.len() <= 256);
        if sid.is_none() && sub.is_none() {
            return Err(AuthError::MissingClaim("sid or sub"));
        }
        if iat > now() + self.cfg.leeway_secs as i64 {
            return Err(AuthError::NotYetValid);
        }
        if !seen.first_use(&jti, now() + 3600) {
            return Err(AuthError::Revoked);
        }
        Ok(LogoutEvent { issuer: c.iss.unwrap_or_default(), session_id: sid, subject: sub, token_id: jti, issued_at: iat })
    }
}
