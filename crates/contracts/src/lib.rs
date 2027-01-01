//! Axiom shared interface contracts (directive §4; owner: workstream INT, `axiom-int`).
//!
//! Every type that crosses a workstream boundary is defined here exactly once. Other crates
//! must not redefine these types; they depend on `axiom-contracts` (or, until it merges, on a
//! local `contract_shim` module that mirrors `docs/integration/CONTRACTS.md`).
//!
//! Rules:
//! * Pure types and traits only: no I/O, no database, no network.
//! * Security semantics stay with their owners. Authorization decisions are made only by
//!   `axiom-authorization` (King); this crate carries the decision on the wire and re-exports
//!   the enforcement API ([`authz::Enforcer`], [`authz::Permit`]). Cloud traits are re-exported
//!   from `axiom-cloud` ([`cloud`]).
//! * Versioned with semver in [`CONTRACTS_VERSION`]. The JSON Schema of every wire type is
//!   exported by [`export::schema_bundle`] and snapshotted in `schema/contracts.schema.json`; any
//!   change to that snapshot requires a version bump (checked in CI by `integration-guards`).
//! * Wire formats are snake_case JSON. Identifiers are UUIDs (UUIDv7 for new entities).

pub mod agent_runs;
pub mod agents;
pub mod api;
pub mod audit;
pub mod authz;
pub mod bindings;
pub mod cloud;
pub mod commercial;
pub mod connectors;
pub mod data_intel;
pub mod decimal;
pub mod error;
pub mod events;
pub mod evidence;
pub mod export;
pub mod feed;
pub mod ids;
pub mod migration;
pub mod models;
pub mod ontology;
pub mod outcomes;
pub mod registry;
pub mod workflow;

pub use agent_runs::{AgentRun, AgentRunId, AgentRunStatus, RefusalReasonCode};
pub use agents::{AgentTool, ToolCapability};
pub use api::{ApiVersion, Page};
pub use audit::{AuditDecision, AuditOutcome, AuditRecord};
pub use authz::{
    AuthzAction, AuthzDecision, AuthzReason, AuthzRequest, Channel, Classification, Obligations, PermitBinding, ResourceRef, Verb,
};
pub use bindings::{VerificationMethod, WorkflowOutcomeBinding};
pub use cloud::CloudProviderKind;
pub use commercial::{
    BillingInterval, Entitlement, FeeKind, InvoiceDraft, InvoiceLine, InvoiceState, MeterKind, OutcomeContract, OutcomeContractState,
    OutcomeTerm, Plan, UsageMeter, ValueBasis,
};
pub use connectors::ConnectorManifest;
pub use data_intel::{
    ConnectorRecord, DqDimension, DqMetric, DqStatus, DriftSeverity, FieldMapping, IdentityLink, IdentityLinkMethod, IdentityLinkState,
    MappingApprovalState, MappingId, MatchEvidence, OntologyMapping, RelationshipMapping, SchemaDriftEvent, SchemaDriftKind,
    SourceProvenance,
};
pub use decimal::{Decimal, DecimalError};
pub use error::{ErrorResponse, FieldError};
pub use events::EventEnvelope;
pub use evidence::{EvidenceRecord, EvidenceStatus, EvidenceTarget};
pub use feed::{FeedItemRef, FeedNote, FeedTag, NoteVisibility};
pub use ids::{EntityId, EntityRef, Principal, PrincipalId, PrincipalKind, SourceSystemRef, TenantId};
pub use migration::{MigrationPlan, MigrationPlanId, MigrationPlanState, MigrationStep, MigrationStepKind};
pub use models::{ModelApiKind, ModelCall, ModelCallStatus, ModelHosting, ModelProvider};
pub use ontology::{
    ActionTypeDef, Cardinality, DataType, FunctionContract, InterfaceDef, LinkTypeDef, ObjectTypeDef, OntologyVersion, OntologyVersionId,
    OntologyVersionState, ParameterDef, PropertyDef, SharedProperty,
};
pub use outcomes::{Metric, MetricDirection, MetricId, Objective, ObjectiveId, Outcome, OutcomeId};
pub use registry::{SchemaCompatibility, SchemaFormat, SchemaId, SchemaRef};
pub use workflow::{StepStatus, WorkflowExecution, WorkflowExecutionId, WorkflowStatus, WorkflowStep};

/// Semver of the contract set. Bump MINOR for additive changes and MAJOR for breaking changes
/// (while 0.x, a breaking change bumps MINOR). Must equal the crate version.
pub const CONTRACTS_VERSION: &str = "0.3.0";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contracts_version_equals_crate_version() {
        assert_eq!(CONTRACTS_VERSION, env!("CARGO_PKG_VERSION"));
    }
}
