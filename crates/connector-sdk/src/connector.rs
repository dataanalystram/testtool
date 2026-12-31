//! The connector contract every source implements.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::ConnectorError;
use crate::incremental::Watermark;
use crate::pagination::{Page, PageToken};
use crate::schema::{ObjectKind, ObjectSchema};
use axiom_contracts::ConnectorManifest;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectRef {
    /// Vendor API name, verbatim (`Account`, `Renewal__c`, `2-3465404`, `Company`, `public.orders`).
    pub name: String,
    pub label: Option<String>,
    pub kind: ObjectKind,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ReadRequest {
    pub object: String,
    /// Read records changed at/after this watermark; `None` = full read.
    pub watermark: Option<Watermark>,
    /// Continue a paginated read.
    pub page: Option<PageToken>,
    pub page_size: u32,
}

/// One source record. `fields` is the vendor payload with vendor field names, unmodified.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Record {
    pub object: String,
    pub id: String,
    pub fields: serde_json::Value,
    pub modified_at: Option<DateTime<Utc>>,
    /// Watermark value this record advances the sync to (timestamp or keyset value).
    pub watermark: Option<Watermark>,
    /// Tombstone (vendor reported deletion).
    #[serde(default)]
    pub deleted: bool,
}

#[async_trait]
pub trait Connector: Send + Sync + std::fmt::Debug {
    fn manifest(&self) -> &ConnectorManifest;

    /// Manifest `connector` id (`^[a-z][a-z0-9_]*$`, enforced by `ConnectorManifest::validate`).
    fn connector_id(&self) -> &str {
        &self.manifest().connector
    }

    /// Objects visible to this connection, standard and custom.
    async fn discover_objects(&self) -> Result<Vec<ObjectRef>, ConnectorError>;

    /// Properties and relationships of one object, discovered from the vendor at run time.
    async fn describe_object(&self, object: &str) -> Result<ObjectSchema, ConnectorError>;

    /// One page of records.
    async fn read_page(&self, req: &ReadRequest) -> Result<Page<Record>, ConnectorError>;

    /// Independent record count for reconciliation, when the vendor offers one cheaply.
    async fn count(&self, _object: &str) -> Result<Option<u64>, ConnectorError> {
        Ok(None)
    }
}
