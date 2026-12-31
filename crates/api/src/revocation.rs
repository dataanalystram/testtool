//! Keycloak session revocation wiring (M0.2).
//!
//! `POST /api/v1/auth/backchannel-logout` (OIDC Back-Channel Logout 1.0) receives Keycloak's
//! signed logout token, validates it ([`axiom_identity::TokenValidator::validate_logout_token`]),
//! revokes the session in this instance's [`RevocationSet`] immediately and records it in
//! PostgreSQL (`axiom.record_session_revocation`, migration 20261231000009). Every instance runs
//! [`RevocationHub::spawn_poller`], which applies revocations recorded by other instances, so a
//! logged-out session is refused everywhere within one poll interval.
//!
//! M0.4: the hub also follows durable principal status (`axiom.principal_status_changes_since`,
//! migration 20261231000012). A principal disabled or offboarded in a tenant is refused by the
//! authentication layer of every instance (keyed by tenant AND subject, so one tenant's
//! administrator cannot lock out another tenant's principal), immediately on the instance that
//! recorded it and within one poll interval elsewhere. Re-activation lifts it the same way.

use std::collections::HashSet;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use axiom_authorization::principals::{self, PrincipalStatus};
use axiom_identity::{LogoutEvent, RevocationSet};
use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

/// Revocation state shared by the validator (in-process set) and the cluster (PostgreSQL).
#[derive(Debug)]
pub struct RevocationHub {
    set: Arc<RevocationSet>,
    store: Option<PgPool>,
    audiences: Vec<String>,
    max_token_lifetime_secs: i64,
    last_id: AtomicI64,
    /// (tenant, subject) pairs currently disabled or offboarded.
    disabled: RwLock<HashSet<(Uuid, String)>>,
    last_status_seq: AtomicI64,
}

impl RevocationHub {
    /// `audiences`: client ids whose back-channel logout tokens this API accepts (the Keycloak
    /// clients users sign in through, e.g. the web client). `max_token_lifetime_secs`: the longest
    /// access-token lifetime in the realm (revocations are kept at least that long).
    pub fn new(set: Arc<RevocationSet>, audiences: Vec<String>, max_token_lifetime_secs: i64) -> Self {
        Self {
            set,
            store: None,
            audiences,
            max_token_lifetime_secs: max_token_lifetime_secs.clamp(60, 172_800),
            last_id: AtomicI64::new(0),
            disabled: RwLock::new(HashSet::new()),
            last_status_seq: AtomicI64::new(0),
        }
    }

    /// Share revocations through PostgreSQL (runtime role; no tenant binding needed).
    pub fn with_store(mut self, pool: PgPool) -> Self {
        self.store = Some(pool);
        self
    }

    pub fn set(&self) -> &Arc<RevocationSet> {
        &self.set
    }

    pub fn audiences(&self) -> &[String] {
        &self.audiences
    }

    /// Apply locally, then record for the other instances.
    pub async fn record(&self, ev: &LogoutEvent) -> Result<(), sqlx::Error> {
        self.set.apply(ev, self.max_token_lifetime_secs);
        if let Some(pool) = &self.store {
            let issued_at = DateTime::<Utc>::from_timestamp(ev.issued_at, 0).unwrap_or_else(Utc::now);
            let ttl = i32::try_from(self.max_token_lifetime_secs).unwrap_or(3600);
            let _: Option<i64> = sqlx::query_scalar("SELECT axiom.record_session_revocation($1, $2, $3, $4, $5, $6)")
                .bind(&ev.issuer)
                .bind(&ev.session_id)
                .bind(&ev.subject)
                .bind(&ev.token_id)
                .bind(issued_at)
                .bind(ttl)
                .fetch_one(pool)
                .await?;
        }
        Ok(())
    }

    /// Apply one principal status change to this instance's refusal set.
    pub fn apply_status(&self, tenant: Uuid, subject: &str, status: PrincipalStatus) {
        if let Ok(mut g) = self.disabled.write() {
            if status.is_inactive() {
                g.insert((tenant, subject.to_string()));
            } else {
                g.remove(&(tenant, subject.to_string()));
            }
        }
    }

    /// Whether `subject` is disabled or offboarded in `tenant` (a poisoned lock answers true).
    pub fn is_disabled(&self, tenant: Uuid, subject: &str) -> bool {
        match self.disabled.read() {
            Ok(g) => g.contains(&(tenant, subject.to_string())),
            Err(_) => true,
        }
    }

    /// Apply principal status changes recorded since the last poll. Returns how many.
    pub async fn poll_status_once(&self) -> Result<usize, sqlx::Error> {
        let Some(pool) = &self.store else { return Ok(0) };
        let mut total = 0;
        // Pages of at most 10 000; bounded so one poll cannot spin forever.
        for _ in 0..100 {
            let after = self.last_status_seq.load(Ordering::Acquire);
            let rows = principals::status_changes_since(pool, after).await?;
            let mut max = after;
            for c in &rows {
                self.apply_status(c.tenant_id, &c.subject, c.status);
                max = max.max(c.seq);
            }
            self.last_status_seq.store(max, Ordering::Release);
            total += rows.len();
            if rows.len() < 10_000 {
                break;
            }
        }
        Ok(total)
    }

    /// Apply revocations recorded since the last poll (by any instance). Returns how many.
    pub async fn poll_once(&self) -> Result<usize, sqlx::Error> {
        let Some(pool) = &self.store else { return Ok(0) };
        self.poll_status_once().await?;
        let after = self.last_id.load(Ordering::Acquire);
        type Row = (i64, String, Option<String>, Option<String>, DateTime<Utc>, DateTime<Utc>);
        let rows: Vec<Row> =
            sqlx::query_as("SELECT id, issuer, session_id, subject, issued_at, expires_at FROM axiom.session_revocations_since($1)")
                .bind(after)
                .fetch_all(pool)
                .await?;
        let mut max = after;
        for (id, _issuer, sid, sub, issued_at, expires_at) in &rows {
            match (sid, sub) {
                (Some(sid), _) => self.set.revoke_session(sid, expires_at.timestamp()),
                (None, Some(sub)) => self.set.revoke_subject(sub, issued_at.timestamp(), expires_at.timestamp()),
                (None, None) => {}
            }
            max = max.max(*id);
        }
        self.last_id.store(max, Ordering::Release);
        Ok(rows.len())
    }

    /// Poll every `every` until the runtime shuts down. Errors are logged and retried (the
    /// in-process set keeps working; the gap is at most one interval after the store recovers).
    pub fn spawn_poller(self: Arc<Self>, every: Duration) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(every);
            loop {
                tick.tick().await;
                if let Err(e) = self.poll_once().await {
                    tracing::warn!(error = %e, "session revocation poll failed");
                }
            }
        })
    }
}

/// `application/x-www-form-urlencoded` value of `key` (percent-decoding, `+` as space).
pub(crate) fn form_value(body: &[u8], key: &str) -> Option<String> {
    let s = std::str::from_utf8(body).ok()?;
    s.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k == key).then(|| percent_decode(v)).flatten()
    })
}

fn percent_decode(v: &str) -> Option<String> {
    let b = v.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' => {
                let hex = v.get(i + 1..i + 3)?;
                out.push(u8::from_str_radix(hex, 16).ok()?);
                i += 2;
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn form_values_are_decoded() {
        assert_eq!(form_value(b"a=1&logout_token=x.y.z", "logout_token").as_deref(), Some("x.y.z"));
        assert_eq!(form_value(b"logout_token=a%2Eb+c", "logout_token").as_deref(), Some("a.b c"));
        assert_eq!(form_value(b"logout_token=%zz", "logout_token"), None);
        assert_eq!(form_value(b"other=1", "logout_token"), None);
    }
}
