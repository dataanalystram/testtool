//! Shared provider contract suite. The SAME checks run against every adapter
//! (local, AWS via Floci, GCP via floci-gcp, Azure via floci-az, and real clouds in Stage C/D).
//!
//! Each check returns a [`CheckResult`] and writes an evidence record tagged with the provider
//! and whether it ran locally, against an emulator, or against a real cloud.

use std::time::Duration;

use bytes::Bytes;
use uuid::Uuid;

use axiom_evidence::{Evidence, Target};

use crate::{
    CloudError, CloudResult, EncryptionKeyProvider, MessageQueueProvider, ObjectStorageProvider, PutOptions, SecretProvider, SecretValue,
};

#[derive(Debug, Clone)]
pub struct CheckResult {
    pub id: &'static str,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct ContractEnv {
    pub provider: String,
    pub target: Target,
    pub version: String,
    pub limitations: Option<String>,
}

fn emit(env: &ContractEnv, suite: &str, controls: &[&str], r: &CheckResult, expected: &str) {
    let mut e = Evidence::new(suite, &format!("{}-{}", r.id, env.provider))
        .controls(controls)
        .provider(&env.provider, env.target)
        .version(&env.version)
        .expected(expected);
    if let Some(l) = &env.limitations {
        e = e.limitations(l.clone());
    }
    e.outcome(r.passed, r.detail.clone());
}

fn check(id: &'static str, passed: bool, detail: impl Into<String>) -> CheckResult {
    CheckResult { id, passed, detail: detail.into() }
}

/// Record that a provider's contract suite could not run (e.g. no emulator in this environment).
pub fn record_skipped(suite: &str, provider: &str, target: Target, reason: &str) {
    Evidence::new(suite, &format!("{suite}-{provider}")).provider(provider, target).skipped(reason);
}

const STORAGE_CONTROLS: &[&str] = &["DIRECTIVE-9", "ADR-003", "SOC2-CC6.1"];

pub async fn object_storage(p: &dyn ObjectStorageProvider, bucket: &str, env: &ContractEnv) -> Vec<CheckResult> {
    let run = Uuid::now_v7().simple().to_string();
    let a = format!("tenants/{run}-a/docs/report.bin");
    let b_prefix = format!("tenants/{run}-b/");
    let payload: Vec<u8> = (0..=255u8).cycle().take(70_000).collect();
    let mut out = Vec::new();

    let put = p
        .put_object(
            bucket,
            &a,
            Bytes::from(payload.clone()),
            PutOptions { content_type: Some("application/octet-stream".into()), ..Default::default() },
        )
        .await;
    let got = p.get_object(bucket, &a).await;
    out.push(check(
        "OS-01-binary-roundtrip",
        put.is_ok() && got.as_ref().map(|g| g.as_ref() == payload.as_slice()).unwrap_or(false),
        format!("put_ok={} get_len={:?}", put.is_ok(), got.as_ref().map(|g| g.len()).map_err(|e| e.to_string())),
    ));

    let head = p.head_object(bucket, &a).await;
    out.push(check("OS-02-head-size", head.as_ref().map(|h| h.size == payload.len() as u64).unwrap_or(false), format!("{head:?}")));

    let _ = p.put_object(bucket, &format!("{b_prefix}x.txt"), Bytes::from_static(b"b"), PutOptions::default()).await;
    let list_a = p.list_objects(bucket, &format!("tenants/{run}-a/")).await;
    let ok = list_a.as_ref().map(|l| l.len() == 1 && l[0].key == a).unwrap_or(false);
    out.push(check("OS-03-prefix-list-isolation", ok, format!("{:?}", list_a.map(|l| l.into_iter().map(|m| m.key).collect::<Vec<_>>()))));

    let missing = p.get_object(bucket, &format!("tenants/{run}-a/missing")).await;
    out.push(check("OS-04-missing-is-not-found", matches!(missing, Err(CloudError::NotFound(_))), format!("{:?}", missing.err())));

    let cond = p.put_object(bucket, &a, Bytes::from_static(b"overwrite"), PutOptions { if_none_match: true, ..Default::default() }).await;
    out.push(check("OS-05-create-only-write", matches!(cond, Err(CloudError::AlreadyExists(_))), format!("{:?}", cond.err())));

    let traversal = p.put_object(bucket, "../escape", Bytes::from_static(b"x"), PutOptions::default()).await;
    out.push(check(
        "OS-06-rejects-traversal-key",
        matches!(traversal, Err(CloudError::InvalidArgument(_))),
        format!("{:?}", traversal.err()),
    ));

    let d1 = p.delete_object(bucket, &a).await;
    let d2 = p.delete_object(bucket, &a).await;
    let after = p.get_object(bucket, &a).await;
    out.push(check(
        "OS-07-delete-idempotent",
        d1.is_ok() && d2.is_ok() && matches!(after, Err(CloudError::NotFound(_))),
        format!("d1={:?} d2={:?}", d1.err(), d2.err()),
    ));
    let _ = p.delete_object(bucket, &format!("{b_prefix}x.txt")).await;

    for r in &out {
        emit(env, "cloud-contract-object-storage", STORAGE_CONTROLS, r, "object storage contract holds");
    }
    out
}

const SECRET_CONTROLS: &[&str] = &["DIRECTIVE-6.5", "SOC2-CC6.1", "ISO27001-A.8.24"];

pub async fn secrets(p: &dyn SecretProvider, env: &ContractEnv) -> Vec<CheckResult> {
    let name = format!("axiom-contract-{}", Uuid::now_v7().simple());
    let mut out = Vec::new();
    let v1 = p.put_secret(&name, &SecretValue::new(b"synthetic-value-1".to_vec())).await;
    let g1 = p.get_secret(&name).await;
    out.push(check(
        "SE-01-roundtrip",
        v1.is_ok() && g1.as_ref().map(|s| s.expose() == b"synthetic-value-1").unwrap_or(false),
        format!("put={:?} get_ok={}", v1.as_ref().err(), g1.is_ok()),
    ));
    let v2 = p.put_secret(&name, &SecretValue::new(b"synthetic-value-2".to_vec())).await;
    let g2 = p.get_secret(&name).await;
    out.push(check(
        "SE-02-rotation-latest-version",
        v2.is_ok() && g2.as_ref().map(|s| s.expose() == b"synthetic-value-2").unwrap_or(false) && v1.ok() != v2.as_ref().ok().cloned(),
        format!("v2={:?}", v2.as_ref().map(|_| "ok").map_err(|e| e.to_string())),
    ));
    out.push(check(
        "SE-03-debug-redacted",
        g2.as_ref().map(|s| !format!("{s:?}").contains("synthetic")).unwrap_or(false),
        "Debug output checked",
    ));
    let missing = p.get_secret(&format!("{name}-missing")).await;
    out.push(check("SE-04-missing-is-not-found", matches!(missing, Err(CloudError::NotFound(_))), format!("{:?}", missing.err())));
    let del = p.delete_secret(&name).await;
    let after = p.get_secret(&name).await;
    out.push(check("SE-05-delete", del.is_ok() && after.is_err(), format!("del={:?}", del.err())));
    for r in &out {
        emit(env, "cloud-contract-secrets", SECRET_CONTROLS, r, "secret provider contract holds");
    }
    out
}

const KMS_CONTROLS: &[&str] = &["DIRECTIVE-6.5", "SOC2-CC6.7", "ISO27001-A.8.24"];

pub async fn encryption(p: &dyn EncryptionKeyProvider, key_id: &str, env: &ContractEnv) -> Vec<CheckResult> {
    let mut out = Vec::new();
    let aad = b"tenant:contract";
    let ct = p.encrypt(key_id, b"synthetic plaintext", aad).await;
    let pt = match &ct {
        Ok(c) => p.decrypt(key_id, c, aad).await,
        Err(e) => Err(CloudError::Provider(e.to_string())),
    };
    out.push(check(
        "KM-01-roundtrip",
        pt.as_ref().map(|p| p == b"synthetic plaintext").unwrap_or(false)
            && ct.as_ref().map(|c| c.as_slice() != b"synthetic plaintext").unwrap_or(false),
        format!(
            "encrypt={:?} decrypt={:?}",
            ct.as_ref().map(|c| c.len()).map_err(|e| e.to_string()),
            pt.as_ref().map(|p| p.len()).map_err(|e| e.to_string())
        ),
    ));
    if let Ok(c) = &ct {
        let wrong_aad = p.decrypt(key_id, c, b"tenant:other").await;
        out.push(check("KM-02-aad-binding", wrong_aad.is_err(), format!("decrypt with other tenant AAD ok={}", wrong_aad.is_ok())));
        let mut tampered = c.clone();
        if let Some(last) = tampered.last_mut() {
            *last ^= 0x01;
        }
        let t = p.decrypt(key_id, &tampered, aad).await;
        out.push(check("KM-03-tamper-detected", t.is_err(), format!("tampered decrypt ok={}", t.is_ok())));
    }
    let dk = p.generate_data_key(key_id, aad).await;
    let unwrapped = match &dk {
        Ok(d) => p.decrypt(key_id, &d.wrapped, aad).await,
        Err(e) => Err(CloudError::Provider(e.to_string())),
    };
    out.push(check(
        "KM-04-envelope-data-key",
        match (&dk, &unwrapped) {
            (Ok(d), Ok(u)) => d.plaintext.expose() == u.as_slice() && d.plaintext.expose().len() == 32,
            _ => false,
        },
        format!("data_key={:?} unwrap_ok={}", dk.as_ref().map(|_| "ok").map_err(|e| e.to_string()), unwrapped.is_ok()),
    ));
    for r in &out {
        emit(env, "cloud-contract-encryption", KMS_CONTROLS, r, "encryption key provider contract holds");
    }
    out
}

const QUEUE_CONTROLS: &[&str] = &["DIRECTIVE-22", "ADR-003"];

/// Visibility timeout the queue contract asks for on the first receive.
pub const MQ_VISIBILITY: Duration = Duration::from_secs(2);
/// Extra time after [`MQ_VISIBILITY`] within which an unacknowledged message must reappear.
/// Generous on purpose: emulators requeue expired leases from periodic sweepers, so the check
/// polls instead of sleeping a fixed amount and is independent of sweep timing.
pub const MQ_REDELIVERY_GRACE_SECS: u64 = 15;
/// Poll interval while waiting for redelivery.
pub const MQ_POLL_INTERVAL: Duration = Duration::from_millis(250);

/// Poll `receive` every [`MQ_POLL_INTERVAL`] until a message arrives or `deadline` elapses.
/// Each poll uses `visibility` for whatever it returns. Returns the messages and the time waited.
pub async fn poll_receive(
    p: &dyn MessageQueueProvider,
    queue: &str,
    visibility: Duration,
    deadline: Duration,
) -> CloudResult<(Vec<crate::ReceivedMessage>, Duration)> {
    let start = std::time::Instant::now();
    loop {
        let got = p.receive(queue, 10, visibility).await?;
        if !got.is_empty() || start.elapsed() >= deadline {
            return Ok((got, start.elapsed()));
        }
        tokio::time::sleep(MQ_POLL_INTERVAL).await;
    }
}

pub async fn message_queue(p: &dyn MessageQueueProvider, env: &ContractEnv) -> Vec<CheckResult> {
    let queue = format!("axiom-contract-{}", &Uuid::now_v7().simple().to_string()[20..]);
    let mut out = Vec::new();
    let ensured = p.ensure_queue(&queue).await;
    let sent = p.send(&queue, b"{\"n\":1}", Some("dedup-1")).await;
    let got = p.receive(&queue, 10, MQ_VISIBILITY).await;
    let first = got.as_ref().ok().and_then(|v| v.first().cloned());
    out.push(check(
        "MQ-01-send-receive",
        ensured.is_ok() && sent.is_ok() && first.as_ref().map(|m| m.body == b"{\"n\":1}").unwrap_or(false),
        format!("ensure={:?} send={:?} received={:?}", ensured.err(), sent.err(), got.as_ref().map(|v| v.len()).map_err(|e| e.to_string())),
    ));
    // Unacknowledged message is redelivered after the visibility timeout (at-least-once).
    // Timing-independent: poll until it reappears, bounded by visibility + grace. The redelivered
    // copy is held for 30 s so it cannot reappear again before it is acknowledged below.
    let bound = MQ_VISIBILITY + Duration::from_secs(MQ_REDELIVERY_GRACE_SECS);
    let again = poll_receive(p, &queue, Duration::from_secs(30), bound).await;
    let redelivered = again.as_ref().ok().and_then(|(v, _)| v.first().cloned());
    out.push(check(
        "MQ-02-redelivery-after-visibility-timeout",
        redelivered.as_ref().map(|m| m.body == b"{\"n\":1}").unwrap_or(false),
        format!(
            "redelivered={} waited_ms={:?} bound_ms={}",
            redelivered.is_some(),
            again.as_ref().map(|(_, d)| d.as_millis()).map_err(|e| e.to_string()),
            bound.as_millis()
        ),
    ));
    let acked = match &redelivered {
        Some(m) => p.ack(&queue, &m.receipt).await,
        None => Err(CloudError::NotFound("nothing to ack".into())),
    };
    tokio::time::sleep(Duration::from_millis(200)).await;
    let empty = p.receive(&queue, 10, Duration::from_secs(1)).await;
    out.push(check(
        "MQ-03-ack-removes-message",
        acked.is_ok() && empty.as_ref().map(|v| v.is_empty()).unwrap_or(false),
        format!("ack={:?} remaining={:?}", acked.err(), empty.map(|v| v.len()).map_err(|e| e.to_string())),
    ));
    for r in &out {
        emit(env, "cloud-contract-queue", QUEUE_CONTROLS, r, "message queue contract holds");
    }
    out
}

/// Assert helper for test crates.
pub fn assert_all(results: &[CheckResult]) {
    let failed: Vec<_> = results.iter().filter(|r| !r.passed).collect();
    assert!(failed.is_empty(), "contract failures: {failed:#?}");
}
