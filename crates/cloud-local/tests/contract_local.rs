//! The shared provider contract suite against the local adapters (CI Stage A).
//! The same functions run against Floci/Azurite (Stage B) and real clouds (Stage C).

// Integration-test helpers outside #[test] fns: panicking on setup failure is the intent.
#![allow(clippy::unwrap_used)]

use axiom_cloud::contract::{self, ContractEnv, assert_all};
use axiom_cloud_local::{FsObjectStore, LocalKeyProvider, MemoryObjectStore, MemoryQueue, MemorySecretStore};
use axiom_evidence::Target;

fn env(provider: &str) -> ContractEnv {
    ContractEnv {
        provider: provider.into(),
        target: Target::Local,
        version: env!("CARGO_PKG_VERSION").into(),
        limitations: Some("local adapter, not a cloud".into()),
    }
}

#[tokio::test]
async fn memory_object_store_contract() {
    assert_all(&contract::object_storage(&MemoryObjectStore::default(), "contract", &env("local-memory")).await);
}

#[tokio::test]
async fn fs_object_store_contract() {
    let dir = std::env::temp_dir().join(format!("axiom-fs-contract-{}", uuid::Uuid::now_v7().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let results = contract::object_storage(&FsObjectStore::new(&dir), "contract", &env("local-fs")).await;
    let _ = std::fs::remove_dir_all(&dir);
    assert_all(&results);
}

#[tokio::test]
async fn memory_secret_store_contract() {
    assert_all(&contract::secrets(&MemorySecretStore::default(), &env("local-memory")).await);
}

#[tokio::test]
async fn local_key_provider_contract() {
    assert_all(&contract::encryption(&LocalKeyProvider::default(), "tenant-contract-key", &env("local-aes-gcm")).await);
}

#[tokio::test]
async fn memory_queue_contract() {
    assert_all(&contract::message_queue(&MemoryQueue::default(), &env("local-memory")).await);
}
