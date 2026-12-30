//! JSON Schema export of every wire type. The committed snapshot
//! (`crates/contracts/schema/contracts.schema.json`) is compared with [`schema_bundle_pretty`]
//! by the `schema_snapshot` test; CI (`integration-guards`) fails a snapshot change that does
//! not bump [`crate::CONTRACTS_VERSION`].

use serde_json::{Map, Value, json};

use crate::agents::{AgentTool, ToolCapability};
use crate::api::{ApiVersion, Page};
use crate::audit::{AuditDecision, AuditOutcome, AuditRecord};
use crate::authz::{
    AuthzAction, AuthzDecision, AuthzReason, AuthzRequest, Channel, Classification, Obligations, PermitBinding, ResourceRef, Verb,
};
use crate::cloud::CloudProviderKind;
use crate::connectors::ConnectorManifest;
use crate::error::{ErrorResponse, FieldError};
use crate::events::EventEnvelope;
use crate::evidence::{EvidenceRecord, EvidenceStatus, EvidenceTarget};
use crate::ids::{EntityId, EntityRef, Principal, PrincipalId, PrincipalKind, SourceSystemRef, TenantId};
use crate::ontology::{
    ActionTypeDef, Cardinality, DataType, FunctionContract, InterfaceDef, LinkTypeDef, ObjectTypeDef, OntologyVersion, OntologyVersionId,
    OntologyVersionState, ParameterDef, PropertyDef, SharedProperty,
};
use crate::outcomes::{Metric, MetricDirection, MetricId, Objective, ObjectiveId, Outcome, OutcomeId};
use crate::registry::{SchemaCompatibility, SchemaFormat, SchemaId, SchemaRef};
use crate::workflow::{StepStatus, WorkflowExecution, WorkflowExecutionId, WorkflowStatus, WorkflowStep};

/// Path of the committed snapshot.
pub const SNAPSHOT_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/schema/contracts.schema.json");

macro_rules! schemas {
    ($map:ident; $($name:literal => $t:ty),* $(,)?) => {
        $( $map.insert($name.to_string(), serde_json::to_value(schemars::schema_for!($t)).unwrap_or(Value::Null)); )*
    };
}

/// `{ "contracts_version": ..., "schemas": { "<TypeName>": <JSON Schema>, ... } }`.
pub fn schema_bundle() -> Value {
    let mut m = Map::new();
    schemas!(m;
        "TenantId" => TenantId,
        "PrincipalId" => PrincipalId,
        "PrincipalKind" => PrincipalKind,
        "Principal" => Principal,
        "EntityId" => EntityId,
        "SourceSystemRef" => SourceSystemRef,
        "EntityRef" => EntityRef,
        "Classification" => Classification,
        "Verb" => Verb,
        "Channel" => Channel,
        "AuthzReason" => AuthzReason,
        "AuthzAction" => AuthzAction,
        "ResourceRef" => ResourceRef,
        "AuthzRequest" => AuthzRequest,
        "Obligations" => Obligations,
        "AuthzDecision" => AuthzDecision,
        "PermitBinding" => PermitBinding,
        "OntologyVersionId" => OntologyVersionId,
        "OntologyVersionState" => OntologyVersionState,
        "DataType" => DataType,
        "SharedProperty" => SharedProperty,
        "PropertyDef" => PropertyDef,
        "InterfaceDef" => InterfaceDef,
        "ObjectTypeDef" => ObjectTypeDef,
        "Cardinality" => Cardinality,
        "LinkTypeDef" => LinkTypeDef,
        "ParameterDef" => ParameterDef,
        "ActionTypeDef" => ActionTypeDef,
        "FunctionContract" => FunctionContract,
        "OntologyVersion" => OntologyVersion,
        "SchemaId" => SchemaId,
        "SchemaFormat" => SchemaFormat,
        "SchemaCompatibility" => SchemaCompatibility,
        "SchemaRef" => SchemaRef,
        "EventEnvelope" => EventEnvelope,
        "AuditDecision" => AuditDecision,
        "AuditOutcome" => AuditOutcome,
        "AuditRecord" => AuditRecord,
        "EvidenceStatus" => EvidenceStatus,
        "EvidenceTarget" => EvidenceTarget,
        "EvidenceRecord" => EvidenceRecord,
        "ConnectorManifest" => ConnectorManifest,
        "ToolCapability" => ToolCapability,
        "AgentTool" => AgentTool,
        "WorkflowExecutionId" => WorkflowExecutionId,
        "WorkflowStatus" => WorkflowStatus,
        "StepStatus" => StepStatus,
        "WorkflowStep" => WorkflowStep,
        "WorkflowExecution" => WorkflowExecution,
        "ObjectiveId" => ObjectiveId,
        "MetricId" => MetricId,
        "OutcomeId" => OutcomeId,
        "MetricDirection" => MetricDirection,
        "Metric" => Metric,
        "Objective" => Objective,
        "Outcome" => Outcome,
        "CloudProviderKind" => CloudProviderKind,
        "FieldError" => FieldError,
        "ErrorResponse" => ErrorResponse,
        "ApiVersion" => ApiVersion,
        "Page" => Page<Value>,
    );
    json!({ "contracts_version": crate::CONTRACTS_VERSION, "schemas": m })
}

/// Pretty-printed bundle with a trailing newline (the exact snapshot file content).
pub fn schema_bundle_pretty() -> String {
    let mut s = serde_json::to_string_pretty(&schema_bundle()).unwrap_or_default();
    s.push('\n');
    s
}
