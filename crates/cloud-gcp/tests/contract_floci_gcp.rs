//! The shared provider contract suite against floci-gcp (CI Stage B, `cloud-emulators.yml`).
//!
//! Needs `AXIOM_TEST_GCP_ENDPOINT` (loopback, e.g. `http://127.0.0.1:4588`). Without it the
//! suite records a SKIPPED evidence item and returns, unless `AXIOM_REQUIRE_EMULATORS=1`
//! (set in Stage B), in which case a missing endpoint FAILS so the job cannot pass silently.
//! floci-gcp runs with auth OFF: these results prove functional behaviour only, never IAM,
//! VPC-SC, CMEK custody or tenant isolation (docs/EMULATOR_LIMITATIONS.md).

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axiom_cloud::contract::{self, ContractEnv, record_skipped};
use axiom_cloud::{CloudError, EncryptionKeyProvider, ObjectStorageProvider, PutOptions, SecretProvider, SecretValue};
use axiom_cloud_gcp::GcpEmulator;
use axiom_evidence::Target;
use bytes::Bytes;
use common::{Gap, report, single};

const LIMITS: &str = "floci-gcp 0.16.0 emulator, auth off (no IAM, no VPC-SC, software keys); functional evidence only";
const PROJECT_A: &str = "axiom-ci-tenant-a";
const PROJECT_B: &str = "axiom-ci-tenant-b";
const NO_GAPS: &[Gap] = &[];

/// Build the emulator handle and register its project (floci-gcp runs with
/// `FLOCI_GCP_PROJECTS_STRICT=true` in Stage B, so unregistered projects answer 403).
async fn emulator(suite: &str, project: &str) -> Option<GcpEmulator> {
    match std::env::var("AXIOM_TEST_GCP_ENDPOINT") {
        Ok(url) => {
            let em = GcpEmulator::loopback(&url, project).expect("loopback emulator endpoint");
            em.ensure_project().await.expect("register project on floci-gcp");
            Some(em)
        }
        Err(_) => {
            assert!(
                std::env::var("AXIOM_REQUIRE_EMULATORS").as_deref() != Ok("1"),
                "AXIOM_REQUIRE_EMULATORS=1 but AXIOM_TEST_GCP_ENDPOINT is not set"
            );
            record_skipped(suite, "gcp-floci", Target::Emulator, "AXIOM_TEST_GCP_ENDPOINT not set (Stage A has no emulator)");
            None
        }
    }
}

fn env(provider: &str) -> ContractEnv {
    ContractEnv {
        provider: provider.into(),
        target: Target::Emulator,
        version: "floci-gcp-0.16.0".into(),
        limitations: Some(LIMITS.into()),
    }
}

fn short_id() -> String {
    uuid::Uuid::now_v7().simple().to_string()[20..].to_string()
}

#[tokio::test]
async fn gcs_contract_on_floci_gcp() {
    let Some(em) = emulator("cloud-contract-object-storage", PROJECT_A).await else { return };
    let bucket = format!("axiom-contract-{}", short_id());
    em.create_bucket(&bucket).await.expect("create bucket on emulator");
    let store = em.storage().await.expect("storage client");
    let r = contract::object_storage(&store, &bucket, &env("gcp-gcs")).await;
    report("gcp", "cloud-contract-object-storage", "gcp-gcs", &r, NO_GAPS);
}

#[tokio::test]
async fn secret_manager_contract_on_floci_gcp() {
    let Some(em) = emulator("cloud-contract-secrets", PROJECT_A).await else { return };
    let store = em.secret_manager().await.expect("secret manager client");
    let r = contract::secrets(&store, &env("gcp-secretmanager")).await;
    report("gcp", "cloud-contract-secrets", "gcp-secretmanager", &r, NO_GAPS);
}

#[tokio::test]
async fn kms_contract_on_floci_gcp() {
    let Some(em) = emulator("cloud-contract-encryption", PROJECT_A).await else { return };
    let kms = em.kms().await.expect("kms client");
    let key = kms.ensure_symmetric_key(PROJECT_A, "europe-west1", &format!("ring-{}", short_id()), "contract").await.expect("create key");
    let r = contract::encryption(&kms, &key, &env("gcp-kms")).await;
    report("gcp", "cloud-contract-encryption", "gcp-kms", &r, NO_GAPS);
}

#[tokio::test]
async fn pubsub_contract_on_floci_gcp() {
    let Some(em) = emulator("cloud-contract-queue", PROJECT_A).await else { return };
    let q = em.pubsub().expect("pubsub client");
    let r = contract::message_queue(&q, &env("gcp-pubsub")).await;
    report("gcp", "cloud-contract-queue", "gcp-pubsub", &r, NO_GAPS);
}

/// Explicit nack (`modifyAckDeadline` 0) under a long lease: the message comes back promptly with
/// the same message id. Timing-independent: polls every 250 ms up to 5 s instead of sleeping.
#[tokio::test]
async fn pubsub_nack_redelivers_immediately() {
    use axiom_cloud::MessageQueueProvider;
    use axiom_cloud::contract::poll_receive;
    use std::time::Duration;
    let Some(em) = emulator("cloud-gcp-pubsub-nack", PROJECT_A).await else { return };
    let q = em.pubsub().expect("pubsub client");
    let name = format!("axiom-nack-{}", short_id());
    q.ensure_queue(&name).await.unwrap();
    q.send(&name, b"{\"n\":2}", None).await.unwrap();
    let first = q.receive(&name, 10, Duration::from_secs(600)).await.unwrap();
    let nacked = match first.first() {
        Some(m) => q.nack(&name, &m.receipt).await,
        None => Err(CloudError::NotFound("nothing received".into())),
    };
    let (again, waited) = poll_receive(&q, &name, Duration::from_secs(600), Duration::from_secs(5)).await.unwrap();
    let ok = first.len() == 1 && nacked.is_ok() && again.len() == 1 && again[0].message_id == first[0].message_id;
    single(
        "gcp",
        "cloud-gcp-pubsub-nack",
        "gcp-pubsub",
        "MQ-02b-nack-redelivers-same-message",
        ok,
        format!("first={} nack={:?} redelivered={} waited_ms={}", first.len(), nacked.err(), again.len(), waited.as_millis()),
    );
    if let Some(m) = again.first() {
        let _ = q.ack(&name, &m.receipt).await;
    }
}

/// Ack wins: a nack sent after the ack must not resurrect the message.
#[tokio::test]
async fn pubsub_nack_after_ack_does_not_redeliver() {
    use axiom_cloud::MessageQueueProvider;
    use axiom_cloud::contract::poll_receive;
    use std::time::Duration;
    let Some(em) = emulator("cloud-gcp-pubsub-nack", PROJECT_A).await else { return };
    let q = em.pubsub().expect("pubsub client");
    let name = format!("axiom-acknack-{}", short_id());
    q.ensure_queue(&name).await.unwrap();
    q.send(&name, b"{\"n\":3}", None).await.unwrap();
    let first = q.receive(&name, 10, Duration::from_secs(600)).await.unwrap();
    let receipt = first.first().map(|m| m.receipt.clone()).unwrap_or_default();
    let acked = q.ack(&name, &receipt).await;
    // A nack on an already-acknowledged id may be accepted (no-op) or rejected; either is fine.
    let late_nack = q.nack(&name, &receipt).await;
    let (after, _) = poll_receive(&q, &name, Duration::from_secs(600), Duration::from_secs(3)).await.unwrap();
    single(
        "gcp",
        "cloud-gcp-pubsub-nack",
        "gcp-pubsub",
        "MQ-03b-nack-after-ack-does-not-redeliver",
        first.len() == 1 && acked.is_ok() && after.is_empty(),
        format!("first={} ack={:?} late_nack_ok={} remaining={}", first.len(), acked.err(), late_nack.is_ok(), after.len()),
    );
}

/// Real lease expiry (no nack): with a 10 s deadline the message must stay hidden for ~the
/// deadline and reappear within deadline + generous sweep grace. Polls every 1 s up to 32 s.
#[tokio::test]
async fn pubsub_redelivery_after_real_deadline() {
    use axiom_cloud::MessageQueueProvider;
    use std::time::{Duration, Instant};
    let Some(em) = emulator("cloud-gcp-pubsub-deadline", PROJECT_A).await else { return };
    let q = em.pubsub().expect("pubsub client");
    let name = format!("axiom-deadline-{}", short_id());
    q.ensure_queue(&name).await.unwrap();
    q.send(&name, b"{\"n\":4}", None).await.unwrap();
    let first = q.receive(&name, 10, Duration::from_secs(10)).await.unwrap();
    let start = Instant::now();
    let mut again = Vec::new();
    while start.elapsed() < Duration::from_secs(32) {
        tokio::time::sleep(Duration::from_secs(1)).await;
        again = q.receive(&name, 10, Duration::from_secs(600)).await.unwrap();
        if !again.is_empty() {
            break;
        }
    }
    let waited = start.elapsed();
    let ok = first.len() == 1
        && again.len() == 1
        && again[0].message_id == first[0].message_id
        && waited >= Duration::from_secs(9)
        && waited <= Duration::from_secs(33);
    single(
        "gcp",
        "cloud-gcp-pubsub-deadline",
        "gcp-pubsub",
        "MQ-02c-redelivery-after-real-ack-deadline",
        ok,
        format!("first={} redelivered={} waited_ms={} window=9000..=33000", first.len(), again.len(), waited.as_millis()),
    );
    if let Some(m) = again.first() {
        let _ = q.ack(&name, &m.receipt).await;
    }
}

/// BYOC scenario: each customer gets its own project. Verifies the adapters keep resources in
/// the project they were built for (namespace separation). This is NOT evidence of IAM
/// isolation: floci-gcp enforces no IAM, so a caller can still name another project.
#[tokio::test]
async fn byoc_project_namespace_separation_on_floci_gcp() {
    let Some(a) = emulator("cloud-byoc-gcp", PROJECT_A).await else { return };
    let b = emulator("cloud-byoc-gcp", PROJECT_B).await.expect("same endpoint");

    let name = format!("byoc-{}", short_id());
    let sa = a.secret_manager().await.unwrap();
    let sb = b.secret_manager().await.unwrap();
    sa.put_secret(&name, &SecretValue::new(b"tenant-a-only".to_vec())).await.unwrap();
    let cross = sb.get_secret(&name).await;
    single(
        "gcp",
        "cloud-byoc-gcp",
        "gcp-secretmanager",
        "BYOC-01-secret-not-visible-in-other-project",
        matches!(cross, Err(CloudError::NotFound(_))),
        format!("{:?}", cross.err()),
    );
    let _ = sa.delete_secret(&name).await;

    let kms_a = a.kms().await.unwrap();
    let ring = format!("ring-{}", short_id());
    let key_a = kms_a.ensure_symmetric_key(PROJECT_A, "europe-west1", &ring, "k").await.unwrap();
    let key_b = kms_a.ensure_symmetric_key(PROJECT_B, "europe-west1", &ring, "k").await.unwrap();
    let ct = kms_a.encrypt(&key_a, b"tenant-a data", b"tenant:a").await.unwrap();
    let cross = kms_a.decrypt(&key_b, &ct, b"tenant:a").await;
    single(
        "gcp",
        "cloud-byoc-gcp",
        "gcp-kms",
        "BYOC-02-ciphertext-bound-to-tenant-key",
        cross.is_err(),
        format!("decrypt under other tenant's key ok={}", cross.is_ok()),
    );

    let bucket_a = format!("byoc-a-{}", short_id());
    a.create_bucket(&bucket_a).await.unwrap();
    let st = a.storage().await.unwrap();
    st.put_object(&bucket_a, "doc.txt", Bytes::from_static(b"a"), PutOptions::default()).await.unwrap();
    let missing = st.get_object(&format!("byoc-b-{}", short_id()), "doc.txt").await;
    single("gcp", "cloud-byoc-gcp", "gcp-gcs", "BYOC-03-tenant-bucket-not-shared", missing.is_err(), format!("{:?}", missing.err()));
}

/// With `FLOCI_GCP_PROJECTS_STRICT=true` (Stage B sets it and `AXIOM_TEST_GCP_PROJECTS_STRICT=1`),
/// a project that was never registered must be refused, so a mistyped or spoofed project id in a
/// BYOC profile fails closed instead of silently creating state in a phantom project. Emulator
/// logic, not IAM.
#[tokio::test]
async fn unknown_project_is_refused_in_strict_mode() {
    use axiom_cloud::MessageQueueProvider;
    let Ok(url) = std::env::var("AXIOM_TEST_GCP_ENDPOINT") else {
        record_skipped("cloud-gcp-projects-strict", "gcp-floci", Target::Emulator, "AXIOM_TEST_GCP_ENDPOINT not set");
        return;
    };
    if std::env::var("AXIOM_TEST_GCP_PROJECTS_STRICT").as_deref() != Ok("1") {
        assert!(
            std::env::var("AXIOM_REQUIRE_EMULATORS").as_deref() != Ok("1"),
            "Stage B must run floci-gcp with FLOCI_GCP_PROJECTS_STRICT=true and set AXIOM_TEST_GCP_PROJECTS_STRICT=1"
        );
        record_skipped("cloud-gcp-projects-strict", "gcp-floci", Target::Emulator, "projects strict mode not enabled");
        return;
    }
    let ghost = GcpEmulator::loopback(&url, &format!("axiom-ghost-{}", &short_id()[..6])).unwrap();
    let q = ghost.pubsub().unwrap();
    let r = q.ensure_queue("axiom-ghost-queue").await;
    single(
        "gcp",
        "cloud-gcp-projects-strict",
        "gcp-pubsub",
        "GCP-STRICT-01-unregistered-project-refused",
        matches!(r, Err(CloudError::PermissionDenied(_))),
        format!("{:?}", r.err()),
    );
}
