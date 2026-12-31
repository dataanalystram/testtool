//! Provider-neutral cloud capabilities.
//!
//! Core business logic depends only on these traits (ADR-003). Adapters:
//! `axiom-cloud-local` (in-memory / filesystem), `axiom-cloud-aws` (official aws-sdk-rust),
//! `axiom-cloud-gcp` and `axiom-cloud-azure` (documented REST APIs, see ADR-003).
//! Every adapter must pass the same [`contract`] suite.

use std::fmt;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub mod byoc;
pub mod contract;

#[derive(Debug, thiserror::Error)]
pub enum CloudError {
    #[error("not found: {0}")]
    NotFound(String),
    #[error("already exists: {0}")]
    AlreadyExists(String),
    #[error("permission denied: {0}")]
    PermissionDenied(String),
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    #[error("integrity check failed")]
    Integrity,
    #[error("operation not supported by this provider: {0}")]
    Unsupported(&'static str),
    #[error("transient provider error: {0}")]
    Transient(String),
    #[error("provider error: {0}")]
    Provider(String),
}

pub type CloudResult<T> = Result<T, CloudError>;

/// Validate an object/secret/queue name so no adapter ever receives path traversal or
/// control characters from a caller.
pub fn validate_name(kind: &str, name: &str, allow_slash: bool) -> CloudResult<()> {
    let ok = !name.is_empty()
        && name.len() <= 1024
        && !name.starts_with('/')
        && !name.split('/').any(|seg| seg == ".." || seg == ".")
        && name.chars().all(|c| !c.is_control() && (allow_slash || c != '/'));
    if ok { Ok(()) } else { Err(CloudError::InvalidArgument(format!("invalid {kind} name"))) }
}

// ---------------------------------------------------------------- object storage

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectMeta {
    pub key: String,
    pub size: u64,
    pub etag: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct PutOptions {
    pub content_type: Option<String>,
    /// Fail with `AlreadyExists` if the object exists (create-only write).
    pub if_none_match: bool,
}

#[async_trait]
pub trait ObjectStorageProvider: Send + Sync {
    fn provider_name(&self) -> &'static str;
    async fn put_object(&self, bucket: &str, key: &str, body: Bytes, opts: PutOptions) -> CloudResult<ObjectMeta>;
    async fn get_object(&self, bucket: &str, key: &str) -> CloudResult<Bytes>;
    async fn head_object(&self, bucket: &str, key: &str) -> CloudResult<ObjectMeta>;
    /// Idempotent: deleting a missing object succeeds.
    async fn delete_object(&self, bucket: &str, key: &str) -> CloudResult<()>;
    async fn list_objects(&self, bucket: &str, prefix: &str) -> CloudResult<Vec<ObjectMeta>>;
}

// ---------------------------------------------------------------- secrets

/// Secret material. Never printed.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretValue(Vec<u8>);

impl SecretValue {
    pub fn new(v: impl Into<Vec<u8>>) -> Self {
        Self(v.into())
    }
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretValue(<{} bytes redacted>)", self.0.len())
    }
}

#[async_trait]
pub trait SecretProvider: Send + Sync {
    fn provider_name(&self) -> &'static str;
    /// Create or add a new version (rotation). Returns the version identifier.
    async fn put_secret(&self, name: &str, value: &SecretValue) -> CloudResult<String>;
    /// Latest version.
    async fn get_secret(&self, name: &str) -> CloudResult<SecretValue>;
    async fn delete_secret(&self, name: &str) -> CloudResult<()>;
}

// ---------------------------------------------------------------- encryption keys

#[derive(Clone)]
pub struct DataKey {
    pub plaintext: SecretValue,
    /// The data key wrapped by the key-encryption key; safe to store next to the data.
    pub wrapped: Vec<u8>,
}

impl fmt::Debug for DataKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DataKey").field("plaintext", &self.plaintext).field("wrapped_len", &self.wrapped.len()).finish()
    }
}

/// Key management (KMS / Cloud KMS / Key Vault). Supports envelope encryption: wrap small
/// data keys with a customer-managed key; bulk data is encrypted locally with the data key.
#[async_trait]
pub trait EncryptionKeyProvider: Send + Sync {
    fn provider_name(&self) -> &'static str;
    async fn encrypt(&self, key_id: &str, plaintext: &[u8], aad: &[u8]) -> CloudResult<Vec<u8>>;
    async fn decrypt(&self, key_id: &str, ciphertext: &[u8], aad: &[u8]) -> CloudResult<Vec<u8>>;
    async fn generate_data_key(&self, key_id: &str, aad: &[u8]) -> CloudResult<DataKey>;
}

// ---------------------------------------------------------------- messaging

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivedMessage {
    pub message_id: String,
    pub body: Vec<u8>,
    /// Opaque handle used to acknowledge (delete) the message.
    pub receipt: String,
    pub delivery_count: u32,
}

/// Point-to-point queue with visibility timeouts (SQS, Pub/Sub subscription, Service Bus queue).
/// Delivery is at-least-once on every provider.
#[async_trait]
pub trait MessageQueueProvider: Send + Sync {
    fn provider_name(&self) -> &'static str;
    async fn ensure_queue(&self, queue: &str) -> CloudResult<()>;
    async fn send(&self, queue: &str, body: &[u8], dedup_id: Option<&str>) -> CloudResult<String>;
    async fn receive(&self, queue: &str, max: u32, visibility: Duration) -> CloudResult<Vec<ReceivedMessage>>;
    async fn ack(&self, queue: &str, receipt: &str) -> CloudResult<()>;
}

/// Fan-out publish (SNS, EventBridge, Pub/Sub topic, Event Grid).
#[async_trait]
pub trait EventProvider: Send + Sync {
    fn provider_name(&self) -> &'static str;
    async fn publish(&self, topic: &str, body: &[u8], attributes: &[(String, String)]) -> CloudResult<String>;
}

// ---------------------------------------------------------------- identity, audit, compute, deployment

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkloadIdentity {
    pub provider: String,
    /// e.g. IAM role ARN, GCP service account email, Azure managed identity client id.
    pub principal: String,
    pub expires_at: Option<DateTime<Utc>>,
}

/// The identity this workload runs as. Implementations must use short-lived, platform-issued
/// credentials (IRSA / EKS Pod Identity, GKE Workload Identity, Azure Managed Identity).
#[async_trait]
pub trait WorkloadIdentityProvider: Send + Sync {
    fn provider_name(&self) -> &'static str;
    async fn current_identity(&self) -> CloudResult<WorkloadIdentity>;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditSinkRecord {
    pub tenant_id: String,
    pub seq: i64,
    pub event_id: String,
    /// Hex SHA-256 chain hash from the database record.
    pub hash: String,
    /// The canonical (payload-free) record text.
    pub canonical: String,
}

/// External, append-only audit export (CloudTrail Lake / Cloud Logging buckets with retention
/// lock / Azure immutable blob). Local adapter: hash-chained append-only file.
#[async_trait]
pub trait AuditSink: Send + Sync {
    fn provider_name(&self) -> &'static str;
    async fn write(&self, record: &AuditSinkRecord) -> CloudResult<()>;
    /// Verify the sink's own integrity; returns number of records checked.
    async fn verify(&self) -> CloudResult<u64>;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobSpec {
    pub name: String,
    pub handler: String,
    pub args: serde_json::Value,
    pub timeout: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum JobStatus {
    Pending,
    Running,
    Succeeded,
    Failed,
    TimedOut,
}

/// Run a bounded unit of work (Cloud Run jobs / ECS tasks / Container Apps jobs; local tasks).
#[async_trait]
pub trait ComputeProvider: Send + Sync {
    fn provider_name(&self) -> &'static str;
    async fn submit(&self, spec: JobSpec) -> CloudResult<String>;
    async fn status(&self, job_id: &str) -> CloudResult<JobStatus>;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeploymentDescriptor {
    pub provider: String,
    pub profile: String,
    pub region: Option<String>,
    /// Where customer data lives; BYOC deployments report the customer's boundary.
    pub data_plane_boundary: String,
    pub version: String,
}

/// Introspection of the running deployment. Provisioning itself is done by OpenTofu
/// (infrastructure/), never by the application at runtime.
#[async_trait]
pub trait DeploymentProvider: Send + Sync {
    fn provider_name(&self) -> &'static str;
    async fn describe(&self) -> CloudResult<DeploymentDescriptor>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_reject_traversal_and_control_chars() {
        assert!(validate_name("key", "tenants/a/doc.txt", true).is_ok());
        assert!(validate_name("key", "../etc/passwd", true).is_err());
        assert!(validate_name("key", "a/../../b", true).is_err());
        assert!(validate_name("key", "/abs", true).is_err());
        assert!(validate_name("key", "a\u{0}b", true).is_err());
        assert!(validate_name("secret", "a/b", false).is_err());
        assert!(validate_name("secret", "", false).is_err());
    }

    #[test]
    fn secret_debug_is_redacted() {
        let s = SecretValue::new(b"hunter2".to_vec());
        assert!(!format!("{s:?}").contains("hunter2"));
    }
}
