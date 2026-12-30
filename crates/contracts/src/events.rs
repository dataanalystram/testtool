//! Event envelope. Wire-compatible with `axiom_events::EventEnvelope` (transactional outbox,
//! at-least-once delivery; consumers de-duplicate on `event_id`).

use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::ids::TenantId;
use crate::registry::SchemaId;

/// What travels on the queue. `tenant_id` is set by the relay from the outbox row, never by the
/// producer's payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct EventEnvelope {
    pub event_id: Uuid,
    pub tenant_id: TenantId,
    /// Dotted, past tense: `ontology.object_type_published`, `connector.sync_completed`.
    pub event_type: String,
    pub aggregate_type: String,
    pub aggregate_id: Uuid,
    /// Producer-side de-duplication key, unique per tenant.
    pub idempotency_key: String,
    pub correlation_id: Option<String>,
    pub occurred_at: DateTime<Utc>,
    /// Delivery attempt (1-based).
    pub attempt: i32,
    /// References and ids only; never secrets or raw customer records beyond what the
    /// consumer is authorised to see.
    pub payload: serde_json::Value,
    /// Registered schema of `payload` (contract 0.1 addition; absent from older producers).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_schema: Option<SchemaId>,
}
