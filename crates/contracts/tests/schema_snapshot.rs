//! Contract schema snapshot. Regenerate with `AXIOM_UPDATE_CONTRACT_SNAPSHOT=1 cargo test -p
//! axiom-contracts --test schema_snapshot` AND bump CONTRACTS_VERSION + the crate version.

use axiom_contracts::export::{SNAPSHOT_PATH, schema_bundle, schema_bundle_pretty};

#[test]
fn schema_snapshot_matches_committed_file() {
    let generated = schema_bundle_pretty();
    if std::env::var("AXIOM_UPDATE_CONTRACT_SNAPSHOT").as_deref() == Ok("1") {
        if let Some(dir) = std::path::Path::new(SNAPSHOT_PATH).parent() {
            std::fs::create_dir_all(dir).expect("create schema dir");
        }
        std::fs::write(SNAPSHOT_PATH, &generated).expect("write contract schema snapshot");
        return;
    }
    let committed = std::fs::read_to_string(SNAPSHOT_PATH)
        .expect("crates/contracts/schema/contracts.schema.json missing: regenerate with AXIOM_UPDATE_CONTRACT_SNAPSHOT=1");
    assert!(
        committed == generated,
        "contract JSON Schema changed: regenerate the snapshot with AXIOM_UPDATE_CONTRACT_SNAPSHOT=1 and bump CONTRACTS_VERSION (semver)"
    );
}

#[test]
fn bundle_carries_version_and_every_contract() {
    let b = schema_bundle();
    assert_eq!(b["contracts_version"], axiom_contracts::CONTRACTS_VERSION);
    let schemas = b["schemas"].as_object().expect("schemas object");
    for name in [
        "TenantId",
        "PrincipalId",
        "EntityId",
        "AuthzRequest",
        "AuthzDecision",
        "PermitBinding",
        "ObjectTypeDef",
        "PropertyDef",
        "SharedProperty",
        "InterfaceDef",
        "LinkTypeDef",
        "ActionTypeDef",
        "FunctionContract",
        "OntologyVersion",
        "SchemaId",
        "EventEnvelope",
        "AuditRecord",
        "EvidenceRecord",
        "ConnectorManifest",
        "AgentTool",
        "WorkflowExecution",
        "Objective",
        "Metric",
        "Outcome",
        "CloudProviderKind",
        "ErrorResponse",
        "ApiVersion",
    ] {
        assert!(schemas.contains_key(name), "{name} missing from schema bundle");
        assert!(!schemas[name].is_null(), "{name} schema failed to serialize");
    }
}
