//! Webhook receiver verification: HMAC-SHA256 signatures (constant-time comparison),
//! timestamp tolerance and replay protection.
//!
//! Vendor scheme implemented: HubSpot `X-HubSpot-Signature-v3`
//! (<https://developers.hubspot.com/docs/api/webhooks/validating-requests>): base64 of
//! HMAC-SHA256(app secret, method + decoded URI + body + timestamp); reject timestamps older
//! than five minutes. A generic `timestamp.body` layout covers providers configured by the
//! tenant; its tolerance is capped at [`MAX_TIMESTAMP_TOLERANCE`] (five minutes).
//!
//! Replay protection is durable: [`crate::pg_replay::PgReplayGuard`] records every accepted
//! delivery key in `axiom.connector_webhook_deliveries` (tenant-scoped, RLS forced) inside a
//! tenant-bound transaction, so a replay is refused across restarts and replicas. The retention
//! window is always longer than twice the tolerance, so a delivery cannot be replayed once its
//! record expires (its timestamp is then outside the tolerance). The outbox idempotency key
//! derived from the delivery de-duplicates once more downstream.

use std::time::Duration;

use async_trait::async_trait;
use base64::Engine;
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use crate::ConnectorError;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureEncoding {
    Hex,
    Base64,
}

/// Verify `signature` = HMAC-SHA256(secret, message) in constant time.
pub fn verify_hmac_sha256(secret: &[u8], message: &[u8], signature: &str, encoding: SignatureEncoding) -> Result<(), ConnectorError> {
    let provided = match encoding {
        SignatureEncoding::Hex => hex::decode(signature.trim()).map_err(|_| ConnectorError::Webhook("signature is not hex".into()))?,
        SignatureEncoding::Base64 => base64::engine::general_purpose::STANDARD
            .decode(signature.trim())
            .map_err(|_| ConnectorError::Webhook("signature is not base64".into()))?,
    };
    let mut mac = HmacSha256::new_from_slice(secret).map_err(|_| ConnectorError::Webhook("invalid secret".into()))?;
    mac.update(message);
    mac.verify_slice(&provided).map_err(|_| ConnectorError::Webhook("signature mismatch".into()))
}

/// Upper bound on any webhook timestamp tolerance.
pub const MAX_TIMESTAMP_TOLERANCE: Duration = Duration::from_secs(300);

/// Minimum replay-record retention: longer than the whole acceptance window (twice the maximum
/// tolerance, since timestamps may be early or late).
pub const MIN_REPLAY_RETENTION: Duration = Duration::from_secs(600);

/// Check a timestamp is within `tolerance` of `now` in either direction. A tolerance above
/// [`MAX_TIMESTAMP_TOLERANCE`] is a configuration error.
pub fn check_timestamp(ts: DateTime<Utc>, now: DateTime<Utc>, tolerance: Duration) -> Result<(), ConnectorError> {
    if tolerance > MAX_TIMESTAMP_TOLERANCE {
        return Err(ConnectorError::Config(format!(
            "webhook timestamp tolerance {}s exceeds the {}s maximum",
            tolerance.as_secs(),
            MAX_TIMESTAMP_TOLERANCE.as_secs()
        )));
    }
    let skew = (now - ts).abs();
    let tol = chrono::Duration::from_std(tolerance).map_err(|_| ConnectorError::Config("tolerance too large".into()))?;
    if skew > tol { Err(ConnectorError::Webhook("timestamp outside tolerance".into())) } else { Ok(()) }
}

/// Decode the characters HubSpot lists for v3 URI normalisation (`?` starting the query is
/// left alone because it is not encoded in the first place).
pub fn hubspot_decode_uri(uri: &str) -> String {
    const TABLE: [(&str, &str); 12] = [
        ("%3A", ":"),
        ("%2F", "/"),
        ("%3F", "?"),
        ("%40", "@"),
        ("%21", "!"),
        ("%24", "$"),
        ("%27", "'"),
        ("%28", "("),
        ("%29", ")"),
        ("%2A", "*"),
        ("%2C", ","),
        ("%3B", ";"),
    ];
    let mut out = String::with_capacity(uri.len());
    let b = uri.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && let Some(seq) = uri.get(i..i + 3)
        {
            let seq = seq.to_ascii_uppercase();
            if let Some((_, dec)) = TABLE.iter().find(|(enc, _)| *enc == seq) {
                out.push_str(dec);
                i += 3;
                continue;
            }
        }
        let ch = uri[i..].chars().next().unwrap_or('\u{FFFD}');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// HubSpot v3 verification. `timestamp_ms` is the `X-HubSpot-Request-Timestamp` header.
pub fn verify_hubspot_v3(
    client_secret: &[u8],
    method: &str,
    uri: &str,
    body: &[u8],
    timestamp_ms: &str,
    signature_b64: &str,
    now: DateTime<Utc>,
) -> Result<(), ConnectorError> {
    let ms: i64 = timestamp_ms.trim().parse().map_err(|_| ConnectorError::Webhook("timestamp header is not an integer".into()))?;
    let ts = DateTime::<Utc>::from_timestamp_millis(ms).ok_or_else(|| ConnectorError::Webhook("timestamp out of range".into()))?;
    check_timestamp(ts, now, Duration::from_secs(300))?;
    let mut msg = Vec::with_capacity(method.len() + uri.len() + body.len() + timestamp_ms.len());
    msg.extend_from_slice(method.as_bytes());
    msg.extend_from_slice(hubspot_decode_uri(uri).as_bytes());
    msg.extend_from_slice(body);
    msg.extend_from_slice(timestamp_ms.trim().as_bytes());
    verify_hmac_sha256(client_secret, &msg, signature_b64, SignatureEncoding::Base64)
}

/// Generic layout: HMAC over `"{timestamp}.{body}"`, timestamp in unix seconds.
pub fn verify_timestamped(
    secret: &[u8],
    body: &[u8],
    timestamp_s: &str,
    signature: &str,
    encoding: SignatureEncoding,
    tolerance: Duration,
    now: DateTime<Utc>,
) -> Result<(), ConnectorError> {
    let secs: i64 = timestamp_s.trim().parse().map_err(|_| ConnectorError::Webhook("timestamp is not an integer".into()))?;
    let ts = DateTime::<Utc>::from_timestamp(secs, 0).ok_or_else(|| ConnectorError::Webhook("timestamp out of range".into()))?;
    check_timestamp(ts, now, tolerance)?;
    let mut msg = timestamp_s.trim().as_bytes().to_vec();
    msg.push(b'.');
    msg.extend_from_slice(body);
    verify_hmac_sha256(secret, &msg, signature, encoding)
}

/// Delivery identity used for replay protection and as the outbox idempotency key.
pub fn delivery_key(connector: &str, signature: &str, timestamp: &str) -> String {
    let mut h = Sha256::new();
    for p in [connector, signature.trim(), timestamp.trim()] {
        h.update((p.len() as u64).to_be_bytes());
        h.update(p.as_bytes());
    }
    format!("whk:{}", hex::encode(h.finalize()))
}

/// Remembers recently accepted deliveries.
#[async_trait]
pub trait ReplayGuard: Send + Sync {
    /// `Err` if `key` was already accepted within its retention window.
    async fn check_and_record(&self, key: &str, now: DateTime<Utc>) -> Result<(), ConnectorError>;
}

#[cfg(any(test, feature = "test-impls"))]
pub use memory::MemoryReplayGuard;

#[cfg(any(test, feature = "test-impls"))]
mod memory {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use super::*;

    #[derive(Debug)]
    pub struct MemoryReplayGuard {
        retention: chrono::Duration,
        seen: Mutex<HashMap<String, DateTime<Utc>>>,
    }

    impl MemoryReplayGuard {
        pub fn new(retention: Duration) -> Self {
            Self {
                retention: chrono::Duration::from_std(retention).unwrap_or(chrono::Duration::minutes(10)),
                seen: Mutex::new(HashMap::new()),
            }
        }
    }

    #[async_trait]
    impl ReplayGuard for MemoryReplayGuard {
        async fn check_and_record(&self, key: &str, now: DateTime<Utc>) -> Result<(), ConnectorError> {
            let mut seen = self.seen.lock().unwrap_or_else(|p| p.into_inner());
            seen.retain(|_, at| now - *at <= self.retention);
            if seen.contains_key(key) {
                return Err(ConnectorError::Webhook("replayed delivery".into()));
            }
            seen.insert(key.to_owned(), now);
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Test vector published in the HubSpot doc (v3 Java example), reproduced verbatim.
    const HS_SECRET: &str = "cfc68c0b-4b4e-4ef8-b764-95350e4ea479";
    const HS_URI: &str = "https://webhook.site/335453f5-94b3-49d9-b684-a55354d4b8df";
    const HS_BODY: &str = r#"[{"eventId":531833541,"subscriptionId":3923621,"portalId":48807704,"appId":16111050,"occurredAt":1752613920733,"subscriptionType":"contact.creation","attemptNumber":0,"objectId":138017612137,"changeFlag":"CREATED","changeSource":"CRM_UI","sourceId":"userId:76023669"}]"#;
    const HS_TS: &str = "1752613922216";
    const HS_SIG: &str = "gbj1XPRvUt0noT7i7fXfTzOD4sLzQmf0VT28ZYq0EYg=";

    fn hs_now() -> DateTime<Utc> {
        DateTime::<Utc>::from_timestamp_millis(1_752_613_922_216 + 60_000).unwrap()
    }

    #[test]
    fn hubspot_v3_documented_vector_verifies() {
        verify_hubspot_v3(HS_SECRET.as_bytes(), "POST", HS_URI, HS_BODY.as_bytes(), HS_TS, HS_SIG, hs_now()).unwrap();
    }

    #[test]
    fn hubspot_v3_rejects_tampering_and_stale_timestamps() {
        let tampered = HS_BODY.replace("531833541", "531833542");
        assert!(verify_hubspot_v3(HS_SECRET.as_bytes(), "POST", HS_URI, tampered.as_bytes(), HS_TS, HS_SIG, hs_now()).is_err());
        assert!(verify_hubspot_v3(b"wrong-secret", "POST", HS_URI, HS_BODY.as_bytes(), HS_TS, HS_SIG, hs_now()).is_err());
        assert!(verify_hubspot_v3(HS_SECRET.as_bytes(), "GET", HS_URI, HS_BODY.as_bytes(), HS_TS, HS_SIG, hs_now()).is_err());
        let late = DateTime::<Utc>::from_timestamp_millis(1_752_613_922_216 + 301_000).unwrap();
        let err = verify_hubspot_v3(HS_SECRET.as_bytes(), "POST", HS_URI, HS_BODY.as_bytes(), HS_TS, HS_SIG, late).unwrap_err();
        assert!(err.to_string().contains("tolerance"));
        assert!(verify_hubspot_v3(HS_SECRET.as_bytes(), "POST", HS_URI, HS_BODY.as_bytes(), HS_TS, "not base64!!", hs_now()).is_err());
    }

    #[test]
    fn hubspot_uri_decoding_table() {
        assert_eq!(hubspot_decode_uri("https%3A%2F%2Fx.test%2Fa%3Fb%40c%21%24%27%28%29%2a%2C%3B"), "https://x.test/a?b@c!$'()*,;");
        assert_eq!(hubspot_decode_uri("https://x.test/a%20b"), "https://x.test/a%20b");
        assert_eq!(hubspot_decode_uri("tail%3"), "tail%3");
    }

    #[test]
    fn hubspot_v1_documented_sha256_vector() {
        // v1 is plain SHA-256(secret + body); kept as a regression vector for the doc page.
        let src = r#"yyyyyyyy-yyyy-yyyy-yyyy-yyyyyyyyyyyy[{"eventId":1,"subscriptionId":12345,"portalId":62515,"occurredAt":1564113600000,"subscriptionType":"contact.creation","attemptNumber":0,"objectId":123,"changeSource":"CRM","changeFlag":"NEW","appId":54321}]"#;
        assert_eq!(hex::encode(Sha256::digest(src.as_bytes())), "232db2615f3d666fe21a8ec971ac7b5402d33b9a925784df3ca654d05f4817de");
    }

    #[test]
    fn timestamped_layout_roundtrip_and_future_skew() {
        let secret = b"whsec-test-only";
        let body = br#"{"id":"evt_1"}"#;
        let now = DateTime::<Utc>::from_timestamp(1_800_000_000, 0).unwrap();
        let ts = "1800000000";
        let mut mac = HmacSha256::new_from_slice(secret).unwrap();
        mac.update(b"1800000000.");
        mac.update(body);
        let sig = hex::encode(mac.finalize().into_bytes());
        verify_timestamped(secret, body, ts, &sig, SignatureEncoding::Hex, Duration::from_secs(300), now).unwrap();
        let too_lax = verify_timestamped(secret, body, ts, &sig, SignatureEncoding::Hex, Duration::from_secs(3600), now).unwrap_err();
        assert!(matches!(too_lax, ConnectorError::Config(_)), "tolerance above the cap is refused: {too_lax:?}");
        let future = DateTime::<Utc>::from_timestamp(1_800_000_000 - 3600, 0).unwrap();
        assert!(verify_timestamped(secret, body, ts, &sig, SignatureEncoding::Hex, Duration::from_secs(300), future).is_err());
    }

    #[tokio::test]
    async fn replay_guard_rejects_second_delivery_until_retention_passes() {
        let g = MemoryReplayGuard::new(Duration::from_secs(600));
        let k = delivery_key("hubspot", HS_SIG, HS_TS);
        let t0 = hs_now();
        g.check_and_record(&k, t0).await.unwrap();
        assert!(g.check_and_record(&k, t0 + chrono::Duration::seconds(5)).await.is_err());
        g.check_and_record(&k, t0 + chrono::Duration::seconds(601)).await.unwrap();
    }
}
