//! The shared provider contract suite against Azure emulators (CI Stage B, `cloud-emulators.yml`).
//!
//! * floci-az 0.20.0 (`AXIOM_TEST_AZURE_ENDPOINT`, e.g. `http://127.0.0.1:4577`): Blob, Key Vault
//!   secrets + keys, Storage Queues. floci-az serves these without verifying credentials.
//! * Azurite 3.38.0 (`AXIOM_TEST_AZURITE_BLOB`, `AXIOM_TEST_AZURITE_QUEUE`,
//!   `AXIOM_TEST_AZURITE_KEY`, `AXIOM_TEST_AZURITE_KEY_B`): Blob (incl. the versioning probe) and
//!   Queues, authenticated with an account SAS signed by a per-run random key. Azurite does verify
//!   SAS signatures; that is emulator logic, not Entra ID / RBAC.
//!
//! Missing endpoints record SKIPPED evidence, unless `AXIOM_REQUIRE_EMULATORS=1` (Stage B), in
//! which case they FAIL. Functional evidence only (docs/EMULATOR_LIMITATIONS.md).

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::time::Duration;

use axiom_cloud::contract::{self, ContractEnv, record_skipped};
use axiom_cloud::{CloudError, ObjectStorageProvider, PutOptions};
use axiom_cloud_azure::{Auth, BlobStore, KeyVaultEnvelope, KeyVaultSecrets, StorageQueue, account_sas};
use axiom_evidence::Target;
use bytes::Bytes;
use common::{Gap, report, single};

const FLOCI_LIMITS: &str =
    "floci-az 0.20.0 emulator: credentials not verified, RBAC/access policies stored not enforced, software keys; functional evidence only";
const AZURITE_LIMITS: &str =
    "Azurite 3.38.0 emulator: SAS signature checked by emulator only, no Entra/RBAC/network rules; functional evidence only";
const NO_GAPS: &[Gap] = &[];
const FLOCI_ACCOUNT: &str = "devstoreaccount1";
const AZURITE_ACCOUNT_A: &str = "axiomci";
const AZURITE_ACCOUNT_B: &str = "axiomtenantb";

fn var(name: &str, suite: &str, provider: &str) -> Option<String> {
    match std::env::var(name) {
        Ok(v) => Some(v),
        Err(_) => {
            assert!(std::env::var("AXIOM_REQUIRE_EMULATORS").as_deref() != Ok("1"), "AXIOM_REQUIRE_EMULATORS=1 but {name} is not set");
            record_skipped(suite, provider, Target::Emulator, &format!("{name} not set (Stage A has no emulator)"));
            None
        }
    }
}

fn env(provider: &str, version: &str, limits: &str) -> ContractEnv {
    ContractEnv { provider: provider.into(), target: Target::Emulator, version: version.into(), limitations: Some(limits.into()) }
}

fn short_id() -> String {
    uuid::Uuid::now_v7().simple().to_string()[20..].to_string()
}

fn azurite_sas(key_var: &str, account: &str) -> Auth {
    let key = std::env::var(key_var).expect("azurite account key");
    Auth::AccountSas(account_sas(account, &key, "bq", Duration::from_secs(3600)).expect("sas"))
}

// ------------------------------------------------------------ floci-az

#[tokio::test]
async fn blob_contract_on_floci_az() {
    let Some(ep) = var("AXIOM_TEST_AZURE_ENDPOINT", "cloud-contract-object-storage", "azure-floci") else { return };
    let store = BlobStore::new(&format!("{ep}/{FLOCI_ACCOUNT}"), Auth::EmulatorNone).unwrap();
    let container = format!("axiom-contract-{}", short_id());
    store.create_container(&container).await.expect("create container");
    let r = contract::object_storage(&store, &container, &env("azure-blob-floci", "floci-az-0.20.0", FLOCI_LIMITS)).await;
    report("azure", "cloud-contract-object-storage", "azure-blob-floci", &r, NO_GAPS);
}

#[tokio::test]
async fn keyvault_secrets_contract_on_floci_az() {
    let Some(ep) = var("AXIOM_TEST_AZURE_ENDPOINT", "cloud-contract-secrets", "azure-floci") else { return };
    let kv = KeyVaultSecrets::new(&format!("{ep}/{FLOCI_ACCOUNT}-keyvault"), Auth::EmulatorNone).unwrap();
    let r = contract::secrets(&kv, &env("azure-keyvault-secrets", "floci-az-0.20.0", FLOCI_LIMITS)).await;
    report("azure", "cloud-contract-secrets", "azure-keyvault-secrets", &r, NO_GAPS);
}

#[tokio::test]
async fn keyvault_keys_envelope_contract_on_floci_az() {
    let Some(ep) = var("AXIOM_TEST_AZURE_ENDPOINT", "cloud-contract-encryption", "azure-floci") else { return };
    let kv = KeyVaultEnvelope::new(&format!("{ep}/{FLOCI_ACCOUNT}-keyvault"), Auth::EmulatorNone).unwrap();
    let key = format!("axiom-kek-{}", short_id());
    kv.create_rsa_key(&key).await.expect("create RSA key");
    let r = contract::encryption(&kv, &key, &env("azure-keyvault-keys", "floci-az-0.20.0", FLOCI_LIMITS)).await;
    report("azure", "cloud-contract-encryption", "azure-keyvault-keys", &r, NO_GAPS);
}

#[tokio::test]
async fn storage_queue_contract_on_floci_az() {
    let Some(ep) = var("AXIOM_TEST_AZURE_ENDPOINT", "cloud-contract-queue", "azure-floci") else { return };
    let q = StorageQueue::new(&format!("{ep}/{FLOCI_ACCOUNT}-queue"), Auth::EmulatorNone).unwrap();
    let r = contract::message_queue(&q, &env("azure-queue-floci", "floci-az-0.20.0", FLOCI_LIMITS)).await;
    report("azure", "cloud-contract-queue", "azure-queue-floci", &r, NO_GAPS);
}

// ------------------------------------------------------------ Azurite

#[tokio::test]
async fn blob_contract_on_azurite() {
    let Some(base) = var("AXIOM_TEST_AZURITE_BLOB", "cloud-contract-object-storage", "azure-azurite") else { return };
    let store = BlobStore::new(&format!("{base}/{AZURITE_ACCOUNT_A}"), azurite_sas("AXIOM_TEST_AZURITE_KEY", AZURITE_ACCOUNT_A)).unwrap();
    let container = format!("axiom-contract-{}", short_id());
    store.create_container(&container).await.expect("create container");
    let r = contract::object_storage(&store, &container, &env("azure-blob-azurite", "azurite-3.38.0", AZURITE_LIMITS)).await;
    report("azure", "cloud-contract-object-storage", "azure-blob-azurite", &r, NO_GAPS);
}

/// Blob versioning on Azurite >= 3.38.0 (Azure/Azurite#2735). Stage B starts Azurite with
/// `--accountConfigAsJson 'axiomci:{"isBlobVersioningEnabled":true},axiomtenantb:{"isBlobVersioningEnabled":false}'`,
/// so these are REQUIRED checks (no known gap): versioning is on for tenant A's account and off
/// for tenant B's, which gives a negative control. Known Azurite limits (not exercised here):
/// no version-scoped SAS, no version-level immutability, no soft-delete integration, Put Page /
/// Append Block create no versions (docs/EMULATOR_LIMITATIONS.md).
#[tokio::test]
async fn blob_versioning_on_azurite() {
    let Some(base) = var("AXIOM_TEST_AZURITE_BLOB", "cloud-azure-blob-versioning", "azure-azurite") else { return };
    let store = BlobStore::new(&format!("{base}/{AZURITE_ACCOUNT_A}"), azurite_sas("AXIOM_TEST_AZURITE_KEY", AZURITE_ACCOUNT_A)).unwrap();
    let container = format!("axiom-ver-{}", short_id());
    store.create_container(&container).await.expect("create container");
    let v1 = store.put_returning_version(&container, "versioned.txt", Bytes::from_static(b"v1")).await;
    let v2 = store.put_returning_version(&container, "versioned.txt", Bytes::from_static(b"v2")).await;
    let (id1, id2) = match (&v1, &v2) {
        (Ok(Some(a)), Ok(Some(b))) => (Some(a.clone()), Some(b.clone())),
        _ => (None, None),
    };
    single(
        "azure",
        "cloud-azure-blob-versioning",
        "azure-blob-azurite",
        "AZ-VER-01-blob-version-ids",
        matches!((&id1, &id2), (Some(a), Some(b)) if a != b),
        format!("v1={v1:?} v2={v2:?}"),
    );

    let (old, cur) = match &id1 {
        Some(id) => (store.get_version(&container, "versioned.txt", id).await, store.get_object(&container, "versioned.txt").await),
        None => (Err(CloudError::NotFound("no version id".into())), Err(CloudError::NotFound("skipped".into()))),
    };
    single(
        "azure",
        "cloud-azure-blob-versioning",
        "azure-blob-azurite",
        "AZ-VER-02-previous-version-readable",
        old.as_ref().map(|b| b.as_ref() == b"v1").unwrap_or(false) && cur.as_ref().map(|b| b.as_ref() == b"v2").unwrap_or(false),
        format!(
            "old={:?} current={:?}",
            old.as_ref().map(|b| b.len()).map_err(|e| e.to_string()),
            cur.as_ref().map(|b| b.len()).map_err(|e| e.to_string())
        ),
    );

    // Negative control: tenant B's account has versioning explicitly OFF, so no version id.
    let b = BlobStore::new(&format!("{base}/{AZURITE_ACCOUNT_B}"), azurite_sas("AXIOM_TEST_AZURITE_KEY_B", AZURITE_ACCOUNT_B)).unwrap();
    let cb = format!("axiom-nover-{}", short_id());
    b.create_container(&cb).await.expect("create container B");
    let nv = b.put_returning_version(&cb, "plain.txt", Bytes::from_static(b"x")).await;
    single(
        "azure",
        "cloud-azure-blob-versioning",
        "azure-blob-azurite",
        "AZ-VER-03-negative-control-versioning-off",
        matches!(nv, Ok(None)),
        format!("put on versioning-off account -> {nv:?}"),
    );
}

#[tokio::test]
async fn storage_queue_contract_on_azurite() {
    let Some(base) = var("AXIOM_TEST_AZURITE_QUEUE", "cloud-contract-queue", "azure-azurite") else { return };
    let q = StorageQueue::new(&format!("{base}/{AZURITE_ACCOUNT_A}"), azurite_sas("AXIOM_TEST_AZURITE_KEY", AZURITE_ACCOUNT_A)).unwrap();
    let r = contract::message_queue(&q, &env("azure-queue-azurite", "azurite-3.38.0", AZURITE_LIMITS)).await;
    report("azure", "cloud-contract-queue", "azure-queue-azurite", &r, NO_GAPS);
}

/// BYOC scenario: one storage account per customer. Checks namespace separation and that a SAS
/// signed with tenant A's key is refused by tenant B's account (Azurite verifies signatures).
/// Not evidence of Entra ID / RBAC / network isolation.
#[tokio::test]
async fn byoc_account_separation_on_azurite() {
    let Some(base) = var("AXIOM_TEST_AZURITE_BLOB", "cloud-byoc-azure", "azure-azurite") else { return };
    let a = BlobStore::new(&format!("{base}/{AZURITE_ACCOUNT_A}"), azurite_sas("AXIOM_TEST_AZURITE_KEY", AZURITE_ACCOUNT_A)).unwrap();
    let b = BlobStore::new(&format!("{base}/{AZURITE_ACCOUNT_B}"), azurite_sas("AXIOM_TEST_AZURITE_KEY_B", AZURITE_ACCOUNT_B)).unwrap();
    let container = format!("byoc-{}", short_id());
    a.create_container(&container).await.unwrap();
    a.put_object(&container, "doc.txt", Bytes::from_static(b"tenant-a"), PutOptions::default()).await.unwrap();
    let cross = b.get_object(&container, "doc.txt").await;
    single(
        "azure",
        "cloud-byoc-azure",
        "azure-blob-azurite",
        "BYOC-AZ-01-blob-not-visible-in-other-account",
        cross.is_err(),
        format!("{:?}", cross.err()),
    );

    // Tenant A's key used against tenant B's account must be rejected.
    let forged = BlobStore::new(&format!("{base}/{AZURITE_ACCOUNT_B}"), azurite_sas("AXIOM_TEST_AZURITE_KEY", AZURITE_ACCOUNT_B)).unwrap();
    let denied = forged.create_container(&format!("forged-{}", short_id())).await;
    single(
        "azure",
        "cloud-byoc-azure",
        "azure-blob-azurite",
        "BYOC-AZ-02-other-tenant-key-refused",
        matches!(denied, Err(CloudError::PermissionDenied(_))),
        format!("{:?}", denied.err()),
    );
}
