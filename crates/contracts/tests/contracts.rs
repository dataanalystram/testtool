//! Serde round-trip and wire-compatibility tests for every contract.

use std::collections::BTreeSet;
use std::fmt::Debug;

use axiom_contracts::agents::ToolCapability;
use axiom_contracts::api::ApiVersion;
use axiom_contracts::connectors::ConnectorManifest;
use axiom_contracts::error::{ErrorResponse, PROBLEM_JSON_CONTENT_TYPE, codes};
use axiom_contracts::ontology::is_valid_api_name;
use axiom_contracts::*;
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::json;
use uuid::Uuid;

fn roundtrip<T: Serialize + DeserializeOwned + PartialEq + Debug>(v: &T) {
    let s = serde_json::to_string(v).expect("serialize");
    let back: T = serde_json::from_str(&s).expect("deserialize");
    assert_eq!(&back, v, "round trip changed the value: {s}");
}

fn ts() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-12-30T22:00:00.123Z").expect("timestamp").with_timezone(&Utc)
}

fn tenant() -> TenantId {
    TenantId::from_uuid(Uuid::from_bytes([1; 16]))
}

fn principal() -> Principal {
    Principal {
        tenant_id: tenant(),
        id: PrincipalId::new("user-1"),
        kind: PrincipalKind::Agent,
        acting_for: Some(PrincipalId::new("human-1")),
    }
}

fn decision() -> AuthzDecision {
    AuthzDecision {
        allowed: false,
        reason: AuthzReason::ClearanceExceeded,
        matched: vec!["role:analyst-read".into()],
        obligations: Obligations { visible_fields: Some(["name".to_string()].into_iter().collect()), dry_run_only: true },
        policy_version: Some(3),
    }
}

fn object_type() -> ObjectTypeDef {
    ObjectTypeDef {
        api_name: "customer".into(),
        display_name: "Customer".into(),
        primary_key: "customer_id".into(),
        title_property: Some("name".into()),
        properties: vec![
            PropertyDef {
                api_name: "customer_id".into(),
                display_name: "Customer id".into(),
                data_type: DataType::String,
                required: true,
                classification: Classification::Internal,
                shared_property: None,
                description: None,
            },
            PropertyDef {
                api_name: "tier".into(),
                display_name: "Tier".into(),
                data_type: DataType::Enum { values: vec!["gold".into(), "silver".into()] },
                required: false,
                classification: Classification::Confidential,
                shared_property: Some("tier".into()),
                description: Some("Commercial tier".into()),
            },
            PropertyDef {
                api_name: "contacts".into(),
                display_name: "Contacts".into(),
                data_type: DataType::Array { items: Box::new(DataType::EntityRef { object_type: "contact".into() }) },
                required: false,
                classification: Classification::Internal,
                shared_property: None,
                description: None,
            },
        ],
        implements: vec!["account_like".into()],
        classification: Classification::Confidential,
        description: None,
    }
}

#[test]
fn ids_round_trip_and_are_plain_strings() {
    roundtrip(&tenant());
    roundtrip(&principal());
    assert_eq!(serde_json::to_value(tenant()).expect("ser"), json!("01010101-0101-0101-0101-010101010101"));
    assert_eq!(serde_json::to_value(PrincipalId::new("p")).expect("ser"), json!("p"));
    let e = EntityId::new_v7();
    assert!(e.is_v7());
    roundtrip(&e);
    assert_eq!(e.to_string().parse::<EntityId>().expect("parse"), e);
    let r = EntityRef {
        tenant_id: tenant(),
        entity_id: e,
        object_type: "customer".into(),
        source_ids: vec![SourceSystemRef {
            system: "salesforce".into(),
            object_type: "Account".into(),
            external_id: "001-synthetic".into(),
            api_version: Some("v62.0".into()),
        }],
    };
    roundtrip(&r);
}

#[test]
fn principal_kind_matches_authorization_subject_kind() {
    use axiom_authorization::SubjectKind;
    for (k, s) in [
        (SubjectKind::Human, "human"),
        (SubjectKind::Service, "service"),
        (SubjectKind::Agent, "agent"),
        (SubjectKind::Workload, "workload"),
    ] {
        assert_eq!(PrincipalKind::from(k).as_str(), s);
        assert_eq!(serde_json::to_value(k).expect("ser"), json!(s), "wire strings must agree");
    }
}

#[test]
fn verbs_classifications_channels_convert_both_ways_with_identical_wire_strings() {
    for v in axiom_authorization::Verb::ALL {
        let c = Verb::from(v);
        assert_eq!(axiom_authorization::Verb::from(c), v);
        assert_eq!(serde_json::to_value(c).expect("ser"), serde_json::to_value(v).expect("ser"));
        assert_eq!(c.is_mutating(), v.is_mutating());
    }
    use axiom_authorization::Classification as K;
    for k in [K::Public, K::Internal, K::Confidential, K::Restricted] {
        let c = Classification::from(k);
        assert_eq!(K::from(c), k);
        assert_eq!(serde_json::to_value(c).expect("ser"), serde_json::to_value(k).expect("ser"));
    }
    assert!(Classification::Public < Classification::Restricted);
    use axiom_authorization::Channel as Ch;
    for k in [Ch::Rest, Ch::Mcp, Ch::Graph, Ch::Search, Ch::Export, Ch::Job, Ch::Cache] {
        let c = Channel::from(k);
        assert_eq!(Ch::from(c), k);
        assert_eq!(serde_json::to_value(c).expect("ser"), serde_json::to_value(k).expect("ser"));
    }
}

#[test]
fn decision_wraps_the_authorization_crate_decision() {
    let d = axiom_authorization::Decision {
        allowed: true,
        reason: axiom_authorization::Reason::Allowed,
        matched: vec!["role:viewer-read".into()],
        obligations: axiom_authorization::Obligations { visible_fields: None, dry_run_only: false },
    };
    let c = AuthzDecision::from(&d).with_policy_version(7);
    assert!(c.allowed);
    assert_eq!(c.reason, AuthzReason::Allowed);
    assert_eq!(c.matched, vec!["role:viewer-read".to_string()]);
    assert_eq!(c.policy_version, Some(7));
    roundtrip(&c);
    roundtrip(&decision());
    let unknown: AuthzReason = serde_json::from_value(json!("some_future_reason")).expect("unknown reason tolerated");
    assert_eq!(unknown, AuthzReason::Unknown);
}

#[test]
fn authz_request_round_trips() {
    let req = AuthzRequest {
        principal: principal(),
        action: AuthzAction { verb: Verb::Update, resource_type: "entity".into() },
        resource: ResourceRef {
            tenant_id: tenant(),
            resource_type: "entity".into(),
            id: Some("e1".into()),
            classification: Classification::Confidential,
            fields: ["tier".to_string()].into_iter().collect(),
        },
        channel: Channel::Mcp,
        approval_ref: Some("apr_1".into()),
    };
    roundtrip(&req);
}

#[test]
fn permit_binding_accepts_the_m0_1_wire_shape() {
    let v = json!({
        "permit_id": "0194a0f0-0000-7000-8000-000000000001",
        "principal": "alice",
        "principal_kind": "human",
        "principal_tenant": "01010101-0101-0101-0101-010101010101",
        "acting_for": null,
        "resource_tenant": "01010101-0101-0101-0101-010101010101",
        "resource_type": "entity",
        "resource_id": "e1",
        "requested_fields": ["name"],
        "verb": "read",
        "action_resource_type": "entity",
        "policy_version": 2,
        "constraints_digest": "ab12",
        "approval_ref": null,
        "channel": "rest",
        "issued_at": "2026-12-30T22:00:00Z",
        "expires_at": "2026-12-30T22:01:00Z"
    });
    let b: PermitBinding = serde_json::from_value(v).expect("m0.1 binding parses");
    assert_eq!(b.verb, Verb::Read);
    assert_eq!(b.requested_fields, BTreeSet::from(["name".to_string()]));
    roundtrip(&b);
}

#[test]
fn ontology_definitions_round_trip() {
    let o = object_type();
    assert_eq!(o.property("tier").map(|p| p.required), Some(false));
    let link = LinkTypeDef {
        api_name: "customer_contacts".into(),
        display_name: "Contacts".into(),
        source_object_type: "customer".into(),
        target_object_type: "contact".into(),
        cardinality: Cardinality::OneToMany,
        inverse_api_name: Some("contact_customer".into()),
        description: None,
    };
    let shared = SharedProperty {
        api_name: "tier".into(),
        display_name: "Tier".into(),
        data_type: DataType::Enum { values: vec!["gold".into()] },
        classification: Classification::Internal,
        description: None,
    };
    let iface = InterfaceDef {
        api_name: "account_like".into(),
        display_name: "Account-like".into(),
        properties: vec!["tier".into()],
        extends: vec![],
        description: None,
    };
    let func = FunctionContract {
        api_name: "renewal_risk".into(),
        version: "1.0.0".into(),
        inputs: vec![ParameterDef {
            name: "customer".into(),
            data_type: DataType::EntityRef { object_type: "customer".into() },
            required: true,
            description: None,
        }],
        output: DataType::Decimal,
        side_effects: false,
        deterministic: true,
        description: None,
    };
    let action = ActionTypeDef {
        api_name: "escalate_customer".into(),
        display_name: "Escalate".into(),
        object_type: "customer".into(),
        verb: Verb::Update,
        parameters: vec![],
        requires_approval: true,
        function: None,
        description: None,
    };
    let v = OntologyVersion {
        id: OntologyVersionId(Uuid::from_bytes([2; 16])),
        tenant_id: tenant(),
        number: 1,
        state: OntologyVersionState::Published,
        created_at: ts(),
        published_at: Some(ts()),
        published_by: Some(PrincipalId::new("ontology-admin")),
        shared_properties: vec![shared],
        interfaces: vec![iface],
        object_types: vec![o],
        link_types: vec![link],
        action_types: vec![action],
        functions: vec![func],
    };
    assert!(v.is_published());
    assert!(v.object_type("customer").is_some());
    roundtrip(&v);
    assert_eq!(serde_json::to_value(DataType::String).expect("ser"), json!({"kind": "string"}));
    assert_eq!(serde_json::to_value(Cardinality::ManyToMany).expect("ser"), json!("many_to_many"));
}

#[test]
fn api_names_are_validated() {
    assert!(is_valid_api_name("customer_2"));
    assert!(!is_valid_api_name("Customer"));
    assert!(!is_valid_api_name("2customer"));
    assert!(!is_valid_api_name(""));
    assert!(!is_valid_api_name("a-b"));
    assert!(!is_valid_api_name(&"a".repeat(64)));
}

#[test]
fn schema_ids_parse_and_display() {
    let id = SchemaId::parse("events/entity_upserted@3").expect("parse");
    assert_eq!(id, SchemaId::new("events", "entity_upserted", 3));
    assert_eq!(id.to_string(), "events/entity_upserted@3");
    assert!(SchemaId::parse("no_version").is_none());
    assert!(SchemaId::parse("a/b/c@1").is_none());
    roundtrip(&SchemaRef { id, format: SchemaFormat::JsonSchema, compatibility: SchemaCompatibility::Backward, sha256: "00".into() });
}

#[test]
fn event_envelope_accepts_the_events_crate_wire_shape() {
    let v = json!({
        "event_id": "0194a0f0-0000-7000-8000-000000000002",
        "tenant_id": "01010101-0101-0101-0101-010101010101",
        "event_type": "ontology.object_type_published",
        "aggregate_type": "object_type",
        "aggregate_id": "0194a0f0-0000-7000-8000-000000000003",
        "idempotency_key": "k1",
        "correlation_id": null,
        "occurred_at": "2026-12-30T22:00:00Z",
        "attempt": 1,
        "payload": {"api_name": "customer"}
    });
    let e: EventEnvelope = serde_json::from_value(v.clone()).expect("events crate envelope parses");
    assert!(e.payload_schema.is_none());
    assert_eq!(serde_json::to_value(&e).expect("ser"), v, "absent payload_schema is not emitted");
    roundtrip(&EventEnvelope { payload_schema: Some(SchemaId::new("events", "object_type_published", 1)), ..e });
}

#[test]
fn audit_and_evidence_round_trip() {
    let a = AuditRecord {
        tenant_id: tenant(),
        seq: 1,
        event_id: Uuid::from_bytes([3; 16]),
        occurred_at: ts(),
        actor_id: "alice".into(),
        actor_type: PrincipalKind::Human,
        resource_type: "entity".into(),
        resource_id: Some("e1".into()),
        action: "update".into(),
        decision: AuditDecision::Allow,
        decision_policy: Some("role:owner-edit".into()),
        correlation_id: "req-1".into(),
        prev_state_hash: None,
        result_state_hash: Some("ab".into()),
        approval_ref: None,
        outcome: AuditOutcome::Success,
        evidence_ref: None,
        hash: Some("cd".into()),
    };
    roundtrip(&a);
    assert_eq!(serde_json::to_value(AuditDecision::NotApplicable).expect("ser"), json!("not_applicable"));
    let ev = json!({
        "test_id": "EVD-001", "suite": "selftest", "controls": ["SOC2-CC7.2"], "environment": "ci-github-actions",
        "provider": "local", "target": "local", "component_version": "0.1.0", "git_commit": "abc",
        "timestamp": "2026-12-30T22:00:00.000Z", "expected": "x", "actual": "x", "status": "skipped",
        "artifact": null, "limitations": "no emulator"
    });
    let r: EvidenceRecord = serde_json::from_value(ev.clone()).expect("evidence crate record parses");
    assert_eq!(r.status, EvidenceStatus::Skipped);
    assert_eq!(serde_json::to_value(&r).expect("ser"), ev);
}

fn manifest_json() -> serde_json::Value {
    json!({
        "manifest_version": "0.1.0",
        "connector": "synthetic_crm",
        "vendor": "Synthetic CRM (test fixture, not a real vendor)",
        "api_versions": [{"version": "v1", "status": "current", "verification": "unverified"}],
        "auth": [{"method": "oauth2_client_credentials", "scopes": ["read"], "verification": "unverified"}],
        "default_mode": "read_only",
        "objects": [{
            "api_name": "account", "display_name": "Account", "kind": "standard", "canonical_mapping": ["customer"],
            "read": {"supported": true, "verification": "unverified"},
            "create": {"supported": true, "requires_write_grant": true, "verification": "unverified"},
            "verification": "unverified"
        }],
        "pagination": [{"style": "cursor", "max_page_size": 100, "verification": "unverified"}],
        "rate_limits": [{"scope": "per-org", "limit": 100, "window": "10_seconds", "algorithm": "fixed_window", "verification": "unverified"}],
        "webhooks": {"supported": false, "verification": "unverified"},
        "incremental_sync": {"strategy": "modified_since_filter", "cursor_field": "updated_at", "verification": "unverified"},
        "deletion_handling": {"strategy": "reconcile_full_scan", "verification": "unverified"},
        "retry_policy": {"retry_on": ["429", "503"], "max_attempts": 5, "backoff": "exponential_jitter"},
        "idempotency": {"native": false, "strategy": "upsert by external key", "verification": "unverified"},
        "known_limitations": ["synthetic fixture"],
        "sources": [{"url": "https://example.invalid/docs", "reviewed": "2026-12-30"}],
        "reviewed": "2026-12-30"
    })
}

#[test]
fn connector_manifest_matches_the_manifest_schema_shape() {
    let m: ConnectorManifest = serde_json::from_value(manifest_json()).expect("manifest parses");
    assert_eq!(m.validate(), Ok(()));
    roundtrip(&m);
    assert_eq!(serde_json::to_value(&m).expect("ser"), manifest_json(), "round trip is lossless for a schema-shaped manifest");

    let mut extra = manifest_json();
    extra["unexpected"] = json!(true);
    assert!(serde_json::from_value::<ConnectorManifest>(extra).is_err(), "unknown fields are rejected");

    let mut write_without_grant = manifest_json();
    write_without_grant["objects"][0]["create"]["requires_write_grant"] = json!(false);
    let m: ConnectorManifest = serde_json::from_value(write_without_grant).expect("parses");
    assert!(m.validate().is_err(), "a supported write op may not skip the tenant write grant");

    let mut bad_mode = manifest_json();
    bad_mode["default_mode"] = json!("read_write");
    assert!(serde_json::from_value::<ConnectorManifest>(bad_mode).is_err(), "default_mode is always read_only");
}

#[test]
fn agent_tools_map_to_tool_resource_types() {
    let t = AgentTool {
        name: "propose_action".into(),
        version: "1.0.0".into(),
        description: "Propose an ontology action for human approval".into(),
        capability: ToolCapability::Propose,
        verb: Verb::Execute,
        max_classification: Classification::Confidential,
        requires_approval: true,
        input_schema: json!({"type": "object"}),
        output_schema: json!({"type": "object"}),
    };
    assert_eq!(t.authz_resource_type(), "tool:propose_action");
    assert_eq!(t.authz_action(), AuthzAction { verb: Verb::Execute, resource_type: "tool:propose_action".into() });
    assert!(t.capability.is_mutating());
    assert!(!ToolCapability::Read.is_mutating());
    roundtrip(&t);
}

#[test]
fn workflow_and_outcomes_round_trip() {
    let w = WorkflowExecution {
        id: WorkflowExecutionId(Uuid::from_bytes([4; 16])),
        tenant_id: tenant(),
        workflow: "renewal_escalation".into(),
        workflow_version: "1.0.0".into(),
        status: WorkflowStatus::WaitingForApproval,
        started_by: principal(),
        started_at: ts(),
        finished_at: None,
        correlation_id: "req-2".into(),
        idempotency_key: Some("wf-1".into()),
        steps: vec![WorkflowStep {
            name: "notify_owner".into(),
            status: StepStatus::Failed,
            started_at: Some(ts()),
            finished_at: Some(ts()),
            approval_ref: None,
            error: Some(ErrorResponse::new(503, codes::DEPENDENCY_UNAVAILABLE, "Dependency unavailable")),
        }],
    };
    assert!(!w.status.is_terminal());
    assert!(WorkflowStatus::Compensated.is_terminal());
    roundtrip(&w);

    let o = Outcome {
        id: OutcomeId(Uuid::from_bytes([5; 16])),
        tenant_id: tenant(),
        objective_id: ObjectiveId(Uuid::from_bytes([6; 16])),
        metric_id: MetricId(Uuid::from_bytes([7; 16])),
        baseline: 10.0,
        target: 20.0,
        observed: Some(15.0),
        measured_at: Some(ts()),
        evidence_refs: vec!["evd:1".into()],
    };
    assert_eq!(o.progress(), Some(0.5));
    assert_eq!(Outcome { target: 10.0, ..o.clone() }.progress(), None);
    assert_eq!(Outcome { observed: None, ..o.clone() }.progress(), None);
    roundtrip(&o);
    roundtrip(&Metric {
        id: MetricId(Uuid::from_bytes([7; 16])),
        tenant_id: tenant(),
        name: "net revenue retention".into(),
        unit: "percent".into(),
        direction: MetricDirection::Increase,
        definition: "synthetic".into(),
    });
    roundtrip(&Objective {
        id: ObjectiveId(Uuid::from_bytes([6; 16])),
        tenant_id: tenant(),
        title: "Reduce churn".into(),
        description: None,
        owner: PrincipalId::new("owner"),
        metrics: vec![MetricId(Uuid::from_bytes([7; 16]))],
        due: None,
    });
}

#[test]
fn error_responses_follow_rfc_9457_and_do_not_leak_policy() {
    assert_eq!(PROBLEM_JSON_CONTENT_TYPE, "application/problem+json");
    let e = ErrorResponse::new(404, codes::NOT_FOUND, "Not found").with_correlation_id("req-3").with_instance("/api/v1/entities/x");
    let v = serde_json::to_value(&e).expect("ser");
    assert_eq!(v["type"], "about:blank");
    assert_eq!(v["status"], 404);
    assert!(v.get("detail").is_none());
    roundtrip(&e);
    let parsed: ErrorResponse =
        serde_json::from_value(json!({"title": "Bad", "status": 400, "code": "validation_failed"})).expect("type defaults");
    assert_eq!(parsed.problem_type, "about:blank");

    let forbidden = ErrorResponse::forbidden(&decision());
    assert_eq!(forbidden.status, 403);
    assert_eq!(forbidden.code, codes::FORBIDDEN);
    let body = serde_json::to_string(&forbidden).expect("ser");
    assert!(!body.contains("analyst-read") && !body.contains("clearance"), "403 body must not reveal policy: {body}");
    let approval = ErrorResponse::forbidden(&AuthzDecision { reason: AuthzReason::ApprovalRequired, ..decision() });
    assert_eq!(approval.code, codes::APPROVAL_REQUIRED);
}

#[test]
fn api_versions_and_cloud_kinds() {
    assert_eq!(ApiVersion::parse(" 1 "), Some(ApiVersion::V1));
    assert_eq!(ApiVersion::parse("2"), None);
    assert_eq!(ApiVersion::CURRENT.as_str(), "1");
    assert_eq!(serde_json::to_value(ApiVersion::V1).expect("ser"), json!("1"));
    assert_eq!(axiom_contracts::api::API_VERSION_HEADER, "x-axiom-api-version");
    for k in [CloudProviderKind::Local, CloudProviderKind::Aws, CloudProviderKind::Gcp, CloudProviderKind::Azure] {
        assert_eq!(serde_json::to_value(k).expect("ser"), json!(k.as_str()));
        roundtrip(&k);
    }
    roundtrip(&Page { items: vec![1, 2, 3], next_cursor: Some("c".into()) });
}
