//! The shared provider contract suite against Floci AWS (CI Stage B, `cloud-emulators.yml`).
//!
//! Needs `AXIOM_TEST_AWS_ENDPOINT` (loopback, e.g. `http://127.0.0.1:4566`). Without it the
//! suite records a SKIPPED evidence item and returns, unless `AXIOM_REQUIRE_EMULATORS=1`
//! (set in Stage B), in which case a missing endpoint FAILS so the job cannot pass silently.
//! Emulator results are evidence of functional behaviour only, never of authorisation.

// Integration-test helpers outside #[test] fns: panicking on setup failure is the intent.
#![allow(clippy::unwrap_used)]

use axiom_cloud::contract::{self, ContractEnv, assert_all, record_skipped};
use axiom_cloud_aws::{EmulatorEndpoint, KmsKeyProvider, S3ObjectStore, SecretsManagerStore, SqsQueue};
use axiom_evidence::Target;

const LIMITS: &str = "Floci AWS 2.7.0 emulator: SigV4 and IAM not enforced; functional evidence only";

fn endpoint(suite: &str) -> Option<EmulatorEndpoint> {
    match std::env::var("AXIOM_TEST_AWS_ENDPOINT") {
        Ok(url) => Some(EmulatorEndpoint::loopback(url, "us-east-1").expect("loopback emulator endpoint")),
        Err(_) => {
            assert!(
                std::env::var("AXIOM_REQUIRE_EMULATORS").as_deref() != Ok("1"),
                "AXIOM_REQUIRE_EMULATORS=1 but AXIOM_TEST_AWS_ENDPOINT is not set"
            );
            record_skipped(suite, "aws-floci", Target::Emulator, "AXIOM_TEST_AWS_ENDPOINT not set (Stage A has no emulator)");
            None
        }
    }
}

fn env(provider: &str) -> ContractEnv {
    ContractEnv { provider: provider.into(), target: Target::Emulator, version: "floci-2.7.0".into(), limitations: Some(LIMITS.into()) }
}

#[tokio::test]
async fn s3_contract_on_floci() {
    let Some(ep) = endpoint("cloud-contract-object-storage") else { return };
    let client = ep.s3();
    let bucket = format!("axiom-contract-{}", &uuid::Uuid::now_v7().simple().to_string()[20..]);
    client.create_bucket().bucket(&bucket).send().await.expect("create bucket on emulator");
    assert_all(&contract::object_storage(&S3ObjectStore::from_client(client), &bucket, &env("aws-s3")).await);
}

#[tokio::test]
async fn secrets_manager_contract_on_floci() {
    let Some(ep) = endpoint("cloud-contract-secrets") else { return };
    assert_all(&contract::secrets(&SecretsManagerStore::from_client(ep.secrets_manager()), &env("aws-secretsmanager")).await);
}

#[tokio::test]
async fn kms_contract_on_floci() {
    let Some(ep) = endpoint("cloud-contract-encryption") else { return };
    let client = ep.kms();
    let key = client.create_key().description("axiom contract test key (synthetic)").send().await.expect("create KMS key on emulator");
    let key_id = key.key_metadata().map(|m| m.key_id().to_string()).expect("key id");
    assert_all(&contract::encryption(&KmsKeyProvider::from_client(client), &key_id, &env("aws-kms")).await);
}

#[tokio::test]
async fn sqs_contract_on_floci() {
    let Some(ep) = endpoint("cloud-contract-queue") else { return };
    assert_all(&contract::message_queue(&SqsQueue::from_client(ep.sqs()), &env("aws-sqs")).await);
}
