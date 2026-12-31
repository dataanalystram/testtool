//! BYOC cross-cloud portability + control-plane / data-plane separation, on all three emulators.
//!
//! The SAME scenario runs against Floci AWS, floci-gcp and floci-az through the provider-neutral
//! traits only (ADR-004):
//! * PORT-01 a tenant record is encrypted with the tenant's KMS key (AAD bound to the tenant),
//!   stored in object storage, read back and decrypted.
//! * PORT-02 a secret is stored and read back in the tenant's secret store.
//! * PORT-03 an event referencing the record goes through the tenant's queue and is acknowledged.
//! * BYOC-CP-01 the data plane builds a control-plane report (allowlisted metadata only); the
//!   serialized report contains no plaintext, ciphertext, secret value or object key.
//! * BYOC-CP-02 trying to export the record itself to the control plane is refused.
//! * PORT-PARITY the per-provider check ids and outcomes are identical across every provider
//!   that ran (evidence comparison). With `AXIOM_REQUIRE_EMULATORS=1` all three must run.
//!
//! Emulators enforce no IAM: this is functional evidence of portability and of the boundary
//! code, not of cloud-side isolation (docs/EMULATOR_LIMITATIONS.md).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

use axiom_cloud::byoc::ControlPlaneReport;
use axiom_cloud::contract::poll_receive;
use axiom_cloud::{EncryptionKeyProvider, MessageQueueProvider, ObjectStorageProvider, PutOptions, SecretProvider, SecretValue};
use axiom_evidence::{Evidence, Target};
use base64::Engine as _;
use bytes::Bytes;
use serde_json::json;
use uuid::Uuid;

const SUITE: &str = "cloud-byoc-portability";
const CONTROLS: &[&str] = &["DIRECTIVE-6", "ADR-004", "SOC2-CC6.1", "ISO27001-A.5.23"];

struct Providers {
    name: &'static str,
    store: Box<dyn ObjectStorageProvider>,
    bucket: String,
    kms: Box<dyn EncryptionKeyProvider>,
    key_id: String,
    secrets: Box<dyn SecretProvider>,
    queue: Box<dyn MessageQueueProvider>,
}

fn short() -> String {
    Uuid::now_v7().simple().to_string()[20..].to_string()
}

fn var(name: &str) -> Option<String> {
    match std::env::var(name) {
        Ok(v) => Some(v),
        Err(_) => {
            assert!(std::env::var("AXIOM_REQUIRE_EMULATORS").as_deref() != Ok("1"), "AXIOM_REQUIRE_EMULATORS=1 but {name} is not set");
            Evidence::new(SUITE, &format!("portability-{name}")).provider("all", Target::Emulator).skipped(format!("{name} not set"));
            None
        }
    }
}

async fn aws(url: &str) -> Providers {
    let ep = axiom_cloud_aws::EmulatorEndpoint::loopback(url, "us-east-1").unwrap();
    let bucket = format!("axiom-byoc-{}", short());
    let s3 = ep.s3();
    s3.create_bucket().bucket(&bucket).send().await.expect("create bucket");
    let kms = ep.kms();
    let key = kms.create_key().description("axiom byoc portability key (synthetic)").send().await.expect("create key");
    let key_id = key.key_metadata().map(|m| m.key_id().to_string()).expect("key id");
    Providers {
        name: "aws",
        store: Box::new(axiom_cloud_aws::S3ObjectStore::from_client(s3)),
        bucket,
        kms: Box::new(axiom_cloud_aws::KmsKeyProvider::from_client(kms)),
        key_id,
        secrets: Box::new(axiom_cloud_aws::SecretsManagerStore::from_client(ep.secrets_manager())),
        queue: Box::new(axiom_cloud_aws::SqsQueue::from_client(ep.sqs())),
    }
}

async fn gcp(url: &str) -> Providers {
    let project = "axiom-ci-tenant-a";
    let em = axiom_cloud_gcp::GcpEmulator::loopback(url, project).unwrap();
    em.ensure_project().await.expect("register project");
    let bucket = format!("axiom-byoc-{}", short());
    em.create_bucket(&bucket).await.expect("create bucket");
    let kms = em.kms().await.unwrap();
    let key_id = kms.ensure_symmetric_key(project, "europe-west1", &format!("byoc-{}", short()), "tenant").await.expect("create key");
    Providers {
        name: "gcp",
        store: Box::new(em.storage().await.unwrap()),
        bucket,
        kms: Box::new(kms),
        key_id,
        secrets: Box::new(em.secret_manager().await.unwrap()),
        queue: Box::new(em.pubsub().unwrap()),
    }
}

async fn azure(url: &str) -> Providers {
    use axiom_cloud_azure::{Auth, BlobStore, KeyVaultEnvelope, KeyVaultSecrets, StorageQueue};
    let account = "devstoreaccount1";
    let store = BlobStore::new(&format!("{url}/{account}"), Auth::EmulatorNone).unwrap();
    let bucket = format!("axiom-byoc-{}", short());
    store.create_container(&bucket).await.expect("create container");
    let kms = KeyVaultEnvelope::new(&format!("{url}/{account}-keyvault"), Auth::EmulatorNone).unwrap();
    let key_id = format!("axiom-byoc-{}", short());
    kms.create_rsa_key(&key_id).await.expect("create key");
    Providers {
        name: "azure",
        store: Box::new(store),
        bucket,
        kms: Box::new(kms),
        key_id,
        secrets: Box::new(KeyVaultSecrets::new(&format!("{url}/{account}-keyvault"), Auth::EmulatorNone).unwrap()),
        queue: Box::new(StorageQueue::new(&format!("{url}/{account}-queue"), Auth::EmulatorNone).unwrap()),
    }
}

fn record(provider: &str, id: &'static str, ok: bool, detail: String, out: &mut Vec<(&'static str, bool)>) {
    Evidence::new(SUITE, &format!("{id}-{provider}"))
        .controls(CONTROLS)
        .provider(provider, Target::Emulator)
        .expected(id)
        .limitations("emulator: no IAM / network isolation; functional evidence only")
        .outcome(ok, detail.clone());
    println!("{id}-{provider}: {} {detail}", if ok { "PASS" } else { "FAIL" });
    out.push((id, ok));
}

async fn scenario(p: &Providers) -> Vec<(&'static str, bool)> {
    let mut out = Vec::new();
    let tenant = format!("tenant-{}", short());
    let aad = format!("tenant:{tenant}");
    let marker = format!("SYNTHETIC-CUSTOMER-RECORD-{}", short());
    let plaintext = json!({ "customer": "Example Ltd (synthetic)", "invoice_total": 1234, "marker": marker }).to_string();

    // PORT-01 encrypt -> store -> read -> decrypt, all in the data plane.
    let ct = p.kms.encrypt(&p.key_id, plaintext.as_bytes(), aad.as_bytes()).await;
    let object_key = format!("tenants/{tenant}/records/1.bin");
    let put = match &ct {
        Ok(c) => p.store.put_object(&p.bucket, &object_key, Bytes::from(c.clone()), PutOptions::default()).await.map(|_| ()),
        Err(e) => Err(axiom_cloud::CloudError::Provider(e.to_string())),
    };
    let back = p.store.get_object(&p.bucket, &object_key).await;
    let pt = match &back {
        Ok(b) => p.kms.decrypt(&p.key_id, b, aad.as_bytes()).await,
        Err(e) => Err(axiom_cloud::CloudError::Provider(e.to_string())),
    };
    let ok1 = put.is_ok() && pt.as_ref().map(|v| v.as_slice() == plaintext.as_bytes()).unwrap_or(false);
    record(p.name, "PORT-01-encrypted-record-roundtrip", ok1, format!("put={:?} decrypt_ok={}", put.err(), pt.is_ok()), &mut out);

    // PORT-02 secret in the tenant's secret store.
    let sname = format!("axiom-byoc-{}", short());
    let svalue = format!("synthetic-secret-{}", short());
    let sput = p.secrets.put_secret(&sname, &SecretValue::new(svalue.clone().into_bytes())).await;
    let sget = p.secrets.get_secret(&sname).await;
    let ok2 = sput.is_ok() && sget.as_ref().map(|s| s.expose() == svalue.as_bytes()).unwrap_or(false);
    record(p.name, "PORT-02-secret-roundtrip", ok2, format!("put_ok={} get_ok={}", sput.is_ok(), sget.is_ok()), &mut out);
    let _ = p.secrets.delete_secret(&sname).await;

    // PORT-03 event through the tenant queue, acknowledged.
    let q = format!("axiom-byoc-{}", short());
    let ens = p.queue.ensure_queue(&q).await;
    let sent = p.queue.send(&q, json!({ "event": "record.stored", "ref": 1 }).to_string().as_bytes(), Some("byoc-1")).await;
    let got = poll_receive(p.queue.as_ref(), &q, Duration::from_secs(30), Duration::from_secs(10)).await;
    let acked = match got.as_ref().ok().and_then(|(v, _)| v.first()) {
        Some(m) => p.queue.ack(&q, &m.receipt).await.is_ok(),
        None => false,
    };
    record(
        p.name,
        "PORT-03-queue-event-acknowledged",
        ens.is_ok() && sent.is_ok() && acked,
        format!("ensure={:?} send_ok={} acked={acked}", ens.err(), sent.is_ok()),
        &mut out,
    );

    // BYOC-CP-01 only allowlisted metadata leaves the data plane.
    let listed = p.store.list_objects(&p.bucket, &format!("tenants/{tenant}/")).await.map(|l| l.len()).unwrap_or(0);
    let report = ControlPlaneReport::new(json!({
        "deployment_id": format!("byoc-{}-ci", p.name),
        "tenant_id": &tenant,
        "provider": p.name,
        "component": "data-plane",
        "status": if ok1 && ok2 { "healthy" } else { "degraded" },
        "object_count": listed,
        "queue_depth": 0,
    }));
    let wire = report.as_ref().map(ControlPlaneReport::to_json).unwrap_or_default();
    let ct_b64 = ct.as_ref().map(|c| base64::engine::general_purpose::STANDARD.encode(c)).unwrap_or_default();
    let leaks: Vec<&str> = [
        ("plaintext-marker", wire.contains(&marker)),
        ("customer-name", wire.contains("Example Ltd")),
        ("ciphertext", !ct_b64.is_empty() && wire.contains(&ct_b64[..ct_b64.len().min(24)])),
        ("secret-value", wire.contains(&svalue)),
        ("object-key", wire.contains(&object_key)),
        ("key-id", wire.contains(&p.key_id)),
    ]
    .into_iter()
    .filter_map(|(n, leaked)| leaked.then_some(n))
    .collect();
    record(
        p.name,
        "BYOC-CP-01-report-carries-metadata-only",
        report.is_ok() && listed == 1 && leaks.is_empty(),
        format!("report_ok={} object_count={listed} leaks={leaks:?} bytes={}", report.is_ok(), wire.len()),
        &mut out,
    );

    // BYOC-CP-02 the record itself cannot be exported.
    let smuggle = ControlPlaneReport::new(json!({ "tenant_id": &tenant, "record": plaintext }));
    let smuggle_b64 = ControlPlaneReport::new(json!({ "tenant_id": &tenant, "version": ct_b64 }));
    record(
        p.name,
        "BYOC-CP-02-record-export-refused",
        smuggle.is_err() && smuggle_b64.is_err(),
        format!("plaintext_refused={} ciphertext_refused={}", smuggle.is_err(), smuggle_b64.is_err()),
        &mut out,
    );
    let _ = p.store.delete_object(&p.bucket, &object_key).await;
    out
}

#[tokio::test]
async fn byoc_portability_across_three_emulators() {
    let mut runs: Vec<(&'static str, Vec<(&'static str, bool)>)> = Vec::new();
    if let Some(u) = var("AXIOM_TEST_AWS_ENDPOINT") {
        let p = aws(&u).await;
        runs.push((p.name, scenario(&p).await));
    }
    if let Some(u) = var("AXIOM_TEST_GCP_ENDPOINT") {
        let p = gcp(&u).await;
        runs.push((p.name, scenario(&p).await));
    }
    if let Some(u) = var("AXIOM_TEST_AZURE_ENDPOINT") {
        let p = azure(&u).await;
        runs.push((p.name, scenario(&p).await));
    }
    if runs.is_empty() {
        return;
    }
    let reference = &runs[0].1;
    let parity = runs.iter().all(|(_, r)| r == reference) && reference.iter().all(|(_, ok)| *ok);
    let detail =
        runs.iter().map(|(n, r)| format!("{n}={}/{}", r.iter().filter(|(_, ok)| *ok).count(), r.len())).collect::<Vec<_>>().join(" ");
    let mut sink = Vec::new();
    record("all", "PORT-PARITY-identical-outcomes-across-clouds", parity, format!("providers={} {detail}", runs.len()), &mut sink);
    let failed: Vec<_> = runs.iter().flat_map(|(n, r)| r.iter().filter(|(_, ok)| !ok).map(move |(id, _)| format!("{id}-{n}"))).collect();
    assert!(failed.is_empty() && parity, "BYOC portability failures: {failed:?} parity={parity}");
}
