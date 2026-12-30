//! Cloud provider contracts, re-exported from `axiom-cloud` (owner: workstream B). Core logic
//! depends only on these traits (ADR-003); every adapter passes `axiom_cloud::contract`.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub use axiom_cloud::{
    AuditSink, AuditSinkRecord, CloudError, CloudResult, ComputeProvider, DataKey, DeploymentDescriptor, DeploymentProvider,
    EncryptionKeyProvider, EventProvider, JobSpec, JobStatus, MessageQueueProvider, ObjectMeta, ObjectStorageProvider, PutOptions,
    ReceivedMessage, SecretProvider, SecretValue, WorkloadIdentity, WorkloadIdentityProvider, validate_name,
};

/// Which adapter family a deployment uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum CloudProviderKind {
    Local,
    Aws,
    Gcp,
    Azure,
}

impl CloudProviderKind {
    pub fn as_str(self) -> &'static str {
        match self {
            CloudProviderKind::Local => "local",
            CloudProviderKind::Aws => "aws",
            CloudProviderKind::Gcp => "gcp",
            CloudProviderKind::Azure => "azure",
        }
    }
}
