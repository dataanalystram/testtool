//! Contracts 0.3.0 (Phase 2): serde round trips, wire forms, JSON Schema presence, stable refusal
//! codes and v0.1/v0.2 backward compatibility.

use std::collections::BTreeSet;
use std::fmt::Debug;

use axiom_contracts::export::schema_bundle;
use axiom_contracts::feed::{FEED_NOTE_MAX_CHARS, is_valid_tag};
use axiom_contracts::workflow::StepStatus;
use axiom_contracts::*;
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::json;
use uuid::Uuid;

fn roundtrip<T: Serialize + DeserializeOwned + PartialEq + Debug>(v: &T) -> serde_json::Value {
    let s = serde_json::to_string(v).expect("serialize");
    let back: T = serde_json::from_str(&s).expect("deserialize");
    assert_eq!(&back, v, "round trip changed the value: {s}");
    serde_json::from_str(&s).expect("json")
}

fn ts() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2027-01-01T09:00:00Z").expect("timestamp").with_timezone(&Utc)
}

fn tenant() -> TenantId {
    TenantId::from_uuid(Uuid::from_bytes([7; 16]))
}

fn uid(b: u8) -> Uuid {
    Uuid::from_bytes([b; 16])
}

fn d(s: &str) -> Decimal {
    s.parse().expect("decimal")
}

fn src() -> SourceSystemRef {
    SourceSystemRef { system: "crm_fixture".into(), object_type: "Account".into(), external_id: "acc-001".into(), api_version: None }
}

// ---- Decimal ----

#[test]
fn decimal_wire_form_is_a_six_digit_string() {
    assert_eq!(serde_json::to_string(&d("960")).expect("ser"), "\"960.000000\"");
    assert_eq!(serde_json::to_string(&d("-0.5")).expect("ser"), "\"-0.500000\"");
    assert_eq!(serde_json::to_string(&d("0.000001")).expect("ser"), "\"0.000001\"");
    assert_eq!(d("12.34").raw(), 12_340_000);
    let from_int: Decimal = serde_json::from_str("42").expect("integer accepted");
    assert_eq!(from_int, Decimal::from_int(42));
    roundtrip(&d("123456789012345678901234567890.123456"));
}

#[test]
fn decimal_rejects_floats_and_malformed_strings() {
    assert!(serde_json::from_str::<Decimal>("1.5").is_err(), "JSON floats must be rejected");
    for bad in ["", "-", ".5", "1.", "1.1234567", "1e3", "+1", "1,0", "abc", " 1", "1 ", "--1"] {
        assert!(bad.parse::<Decimal>().is_err(), "{bad:?} must not parse");
    }
    assert!("123456789012345678901234567890123".parse::<Decimal>().is_err(), "33 integer digits must not parse");
}

#[test]
fn decimal_arithmetic_is_checked() {
    assert_eq!(d("1.25").checked_add(d("0.75")).expect("add"), d("2"));
    assert_eq!(d("1").checked_sub(d("1.5")).expect("sub"), d("-0.5"));
    assert!(Decimal::MAX.checked_add(Decimal::ONE).is_err());
    assert!(Decimal::MIN.checked_sub(Decimal::ONE).is_err());
    assert_eq!(Decimal::MAX.to_string().parse::<Decimal>().expect("MAX round-trips"), Decimal::MAX);
}

#[test]
fn decimal_from_raw_is_bounded() {
    assert!(Decimal::try_from_raw(i128::MAX).is_err());
    assert!(Decimal::try_from_raw(i128::MIN).is_err());
    assert!(Decimal::try_from_raw(Decimal::MAX.raw() + 1).is_err());
    assert_eq!(Decimal::try_from_raw(Decimal::MAX.raw()).expect("max"), Decimal::MAX);
    assert_eq!(Decimal::from_raw(1_500_000), d("1.5"));
    assert!(std::panic::catch_unwind(|| Decimal::from_raw(i128::MAX)).is_err(), "out-of-range raw must panic");
    assert!(d("0.5").is_unit_interval() && d("1").is_unit_interval() && !d("1.000001").is_unit_interval());
}

// ---- data intelligence ----

fn mapping(state: MappingApprovalState) -> OntologyMapping {
    OntologyMapping {
        id: MappingId(uid(1)),
        tenant_id: tenant(),
        version: 1,
        connector_id: "crm_fixture".into(),
        source_object: "Account".into(),
        target_object_type: "customer".into(),
        identity_keys: vec!["Id".into()],
        fields: vec![
            FieldMapping { source_field: "Name".into(), target_property: "name".into(), transform: Some("trim".into()), required: true },
            FieldMapping {
                source_field: "AnnualRevenue".into(),
                target_property: "arr".into(),
                transform: Some("to_decimal".into()),
                required: false,
            },
        ],
        relationships: vec![RelationshipMapping {
            source_field: "ParentId".into(),
            link_type: "parent_of".into(),
            target_object_type: "customer".into(),
            target_key: "Id".into(),
        }],
        state,
        proposed_by: PrincipalId::new("analyst-1"),
        decided_by: None,
        decided_at: None,
        source_schema_fingerprint: Some("sha256:00".into()),
        created_at: ts(),
    }
}

#[test]
fn mapping_round_trips_and_enforces_four_eyes() {
    let m = mapping(MappingApprovalState::InReview);
    m.validate().expect("mapping in review is valid");
    let v = roundtrip(&m);
    assert_eq!(v["state"], "in_review");

    let mut approved = mapping(MappingApprovalState::Approved);
    assert!(approved.validate().is_err(), "approved without decider");
    approved.decided_by = Some(PrincipalId::new("analyst-1"));
    approved.decided_at = Some(ts());
    assert!(approved.validate().is_err(), "proposer cannot approve");
    approved.decided_by = Some(PrincipalId::new("steward-1"));
    approved.validate().expect("four-eyes approval");
    assert!(approved.state.materialises());

    let mut dup = mapping(MappingApprovalState::Draft);
    dup.fields.push(FieldMapping { source_field: "Other".into(), target_property: "name".into(), transform: None, required: false });
    assert!(dup.validate().is_err(), "duplicate target property");
}

#[test]
fn mapping_state_transitions() {
    use MappingApprovalState as S;
    assert!(S::Draft.can_transition_to(S::InReview));
    assert!(S::InReview.can_transition_to(S::Approved));
    assert!(S::Approved.can_transition_to(S::Superseded));
    assert!(S::Approved.can_transition_to(S::Blocked), "breaking drift blocks");
    assert!(S::Blocked.can_transition_to(S::InReview));
    assert!(!S::Blocked.can_transition_to(S::Approved), "blocked needs re-review");
    assert!(!S::Draft.can_transition_to(S::Approved), "no approval without proposal");
    assert!(!S::Rejected.can_transition_to(S::Approved));
    assert!(!S::Superseded.can_transition_to(S::Approved));
}

#[test]
fn connector_record_provenance_drift_round_trip() {
    let rec = ConnectorRecord {
        tenant_id: tenant(),
        source: src(),
        fields: json!({"Name": "Example Co", "AnnualRevenue": "1000"}),
        modified_at: Some(ts()),
        deleted: false,
        record_hash: "sha256:ab".into(),
    };
    roundtrip(&rec);
    let old: ConnectorRecord = serde_json::from_value(json!({
        "tenant_id": tenant(), "source": src(), "fields": {}, "record_hash": "sha256:cd"
    }))
    .expect("optional fields default");
    assert!(!old.deleted);

    let p = SourceProvenance {
        source: src(),
        mapping_id: Some(MappingId(uid(1))),
        mapping_version: Some(1),
        sync_run_id: Some(uid(2)),
        record_hash: "sha256:ab".into(),
        source_modified_at: Some(ts()),
        extracted_at: ts(),
        field: Some("AnnualRevenue".into()),
        property: Some("arr".into()),
        transform: Some("to_decimal".into()),
        value_hash: Some("sha256:ef".into()),
    };
    roundtrip(&p);

    let e = SchemaDriftEvent {
        id: uid(3),
        tenant_id: tenant(),
        connector_id: "crm_fixture".into(),
        source_object: "Account".into(),
        field: Some("AnnualRevenue".into()),
        kind: SchemaDriftKind::TypeChanged,
        severity: DriftSeverity::Breaking,
        previous: Some(json!({"type": "currency"})),
        current: Some(json!({"type": "string"})),
        previous_fingerprint: "sha256:00".into(),
        current_fingerprint: "sha256:01".into(),
        affected_mappings: vec![MappingId(uid(1))],
        detected_at: ts(),
    };
    let v = roundtrip(&e);
    assert_eq!(v["kind"], "type_changed");
    assert_eq!(v["severity"], "breaking");
    assert!(DriftSeverity::Breaking > DriftSeverity::Warning);
}

#[test]
fn dq_metric_and_identity_link_validate() {
    let mut m = DqMetric {
        id: uid(4),
        tenant_id: tenant(),
        rule: "completeness.customer.name".into(),
        dimension: DqDimension::Completeness,
        object_type: "customer".into(),
        property: Some("name".into()),
        value: d("0.98"),
        threshold: Some(d("0.95")),
        status: DqStatus::Pass,
        sample_size: 1000,
        evaluated_at: ts(),
    };
    m.validate().expect("valid");
    let v = roundtrip(&m);
    assert_eq!(v["value"], "0.980000");
    m.value = d("1.5");
    assert!(m.validate().is_err(), "ratio above 1");
    m.dimension = DqDimension::Freshness;
    m.validate().expect("freshness in seconds may exceed 1");
    m.sample_size = 0;
    assert!(m.validate().is_err(), "empty sample cannot pass");
    m.status = DqStatus::NotEvaluated;
    m.validate().expect("empty sample is not_evaluated");

    let mut l = IdentityLink {
        id: uid(5),
        tenant_id: tenant(),
        entity_id: EntityId::from_uuid(uid(6)),
        source: src(),
        method: IdentityLinkMethod::Probabilistic,
        confidence: d("0.91"),
        state: IdentityLinkState::Proposed,
        matched_on: vec!["domain".into(), "name".into()],
        evidence: vec![
            MatchEvidence { attribute: "domain".into(), score: d("1") },
            MatchEvidence { attribute: "name".into(), score: d("0.82") },
        ],
        decided_by: None,
        created_at: ts(),
    };
    l.validate().expect("proposed probabilistic link");
    roundtrip(&l);
    l.state = IdentityLinkState::Confirmed;
    assert!(l.validate().is_err(), "confirmation records the decider");
    l.decided_by = Some(PrincipalId::new("steward-1"));
    l.validate().expect("confirmed");
    l.confidence = d("1.1");
    assert!(l.validate().is_err());
}

// ---- models and agent runs ----

#[test]
fn model_provider_and_call_round_trip() {
    let p = ModelProvider {
        id: "local-ollama".into(),
        display_name: "Local Ollama".into(),
        hosting: ModelHosting::Local,
        api: ModelApiKind::Ollama,
        enabled: true,
        models: vec!["small-instruct".into()],
        secret_ref: None,
        data_residency: Some("in-boundary".into()),
    };
    let v = roundtrip(&p);
    assert_eq!(v["api"], "ollama");
    let minimal: ModelProvider =
        serde_json::from_value(json!({"id": "h", "display_name": "H", "hosting": "hosted", "api": "openai_compatible"})).expect("defaults");
    assert!(!minimal.enabled, "providers are disabled by default");

    let mut c = ModelCall {
        id: uid(7),
        tenant_id: tenant(),
        provider_id: "local-ollama".into(),
        model: "small-instruct".into(),
        purpose: "agent_step".into(),
        agent_run_id: Some(AgentRunId(uid(8))),
        input_tokens: 1200,
        output_tokens: 300,
        cost: d("0.004500"),
        currency: "EUR".into(),
        latency_ms: 850,
        status: ModelCallStatus::Succeeded,
        refusal: None,
        started_at: ts(),
    };
    c.validate().expect("valid");
    assert_eq!(c.total_tokens(), 1500);
    let v = roundtrip(&c);
    assert_eq!(v["cost"], "0.004500");
    c.status = ModelCallStatus::Refused;
    assert!(c.validate().is_err(), "refused call needs a code");
    c.refusal = Some(RefusalReasonCode::TokenBudgetExceeded);
    c.validate().expect("refused with code");
    c.currency = "eur".into();
    assert!(c.validate().is_err());
}

#[test]
fn refusal_codes_are_stable_unique_and_match_serde() {
    // Released codes: never rename or reuse. Append new ones at the end of this list.
    let released = [
        "policy_denied",
        "approval_required",
        "approval_rejected",
        "kill_switch_engaged",
        "step_budget_exceeded",
        "token_budget_exceeded",
        "time_budget_exceeded",
        "cost_budget_exceeded",
        "rate_limited",
        "tenant_disabled",
        "tenant_not_configured",
        "provider_disabled",
        "provider_unavailable",
        "provider_error",
        "no_eligible_model",
        "config_invalid",
        "content_filtered",
        "prompt_injection_detected",
        "data_exfiltration_blocked",
        "classification_exceeded",
        "tool_not_allowed",
        "invalid_tool_arguments",
        "model_output_invalid",
        "evidence_insufficient",
        "external_writes_disabled",
        "cancelled_by_user",
    ];
    assert_eq!(RefusalReasonCode::ALL.len(), released.len());
    let mut seen = BTreeSet::new();
    for (code, want) in RefusalReasonCode::ALL.iter().zip(released) {
        assert_eq!(code.as_str(), want);
        assert_eq!(serde_json::to_value(code).expect("ser"), json!(want), "serde and as_str agree");
        assert!(seen.insert(want), "duplicate code {want}");
        assert_eq!(RefusalReasonCode::from_runtime_code(want), Some(*code));
    }
}

#[test]
fn runtime_codes_map_onto_refusal_codes() {
    use RefusalReasonCode as R;
    for (code, want) in [
        ("config", Some(R::ConfigInvalid)),
        ("provider_unavailable", Some(R::ProviderUnavailable)),
        ("model_unavailable:provider_disabled", Some(R::ProviderUnavailable)),
        ("budget_exceeded", Some(R::CostBudgetExceeded)),
        ("killed", Some(R::KillSwitchEngaged)),
        ("token_budget_exceeded", Some(R::TokenBudgetExceeded)),
        ("completed", None),
        ("unknown_code", None),
    ] {
        assert_eq!(RefusalReasonCode::from_runtime_code(code), want, "{code}");
    }
}

#[test]
fn agent_run_round_trip_and_invariants() {
    let mut r = AgentRun {
        id: AgentRunId(uid(9)),
        tenant_id: tenant(),
        agent_id: "renewal_risk_analyst".into(),
        agent_version: Some("1.0.0".into()),
        initiated_by: PrincipalId::new("agent-svc"),
        acting_for: Some(PrincipalId::new("human-1")),
        status: AgentRunStatus::Running,
        refusal: None,
        refusal_detail: None,
        workflow_execution_id: None,
        outcome_id: Some(OutcomeId(uid(10))),
        steps: 3,
        model_calls: 2,
        input_tokens: 2000,
        output_tokens: 500,
        cost: Decimal::ZERO,
        currency: "EUR".into(),
        approval_refs: vec![],
        evidence_refs: vec![],
        started_at: ts(),
        finished_at: None,
        cancel_requested_at: None,
    };
    r.validate().expect("running");
    roundtrip(&r);
    r.status = AgentRunStatus::Refused;
    r.finished_at = Some(ts());
    assert!(r.validate().is_err(), "refused run needs a code");
    r.refusal = Some(RefusalReasonCode::ApprovalRequired);
    r.validate().expect("refused with code");
    let v = roundtrip(&r);
    assert_eq!(v["refusal"], "approval_required");
    r.finished_at = None;
    assert!(r.validate().is_err(), "terminal run needs finished_at");
}

// ---- bindings, migration, feed ----

#[test]
fn workflow_outcome_binding_validates() {
    let mut b = WorkflowOutcomeBinding {
        tenant_id: tenant(),
        workflow: "renewal_outreach".into(),
        workflow_version: Some("3".into()),
        outcome_id: OutcomeId(uid(11)),
        metric_id: MetricId(uid(12)),
        expected_direction: MetricDirection::Decrease,
        expected_effect: Some(d("-0.02")),
        attribution_window_days: 90,
        verification: VerificationMethod::MetricObservation,
        declared_by: PrincipalId::new("owner-1"),
        declared_at: ts(),
    };
    b.validate().expect("valid");
    let v = roundtrip(&b);
    assert_eq!(v["verification"], "metric_observation");
    b.attribution_window_days = 0;
    assert!(b.validate().is_err());
}

fn step(id: u8, kind: MigrationStepKind, deps: &[u8]) -> MigrationStep {
    MigrationStep {
        id: uid(id),
        kind,
        name: format!("step-{id}"),
        depends_on: deps.iter().map(|b| uid(*b)).collect(),
        external_write: false,
        rollback_step: None,
        status: StepStatus::Pending,
    }
}

fn plan(steps: Vec<MigrationStep>) -> MigrationPlan {
    MigrationPlan {
        id: MigrationPlanId(uid(20)),
        tenant_id: tenant(),
        name: "crm to crm".into(),
        source_system: "crm_a".into(),
        target_system: "crm_b".into(),
        state: MigrationPlanState::Draft,
        steps,
        external_writes_enabled: false,
        created_by: PrincipalId::new("owner-1"),
        approved_by: None,
        created_at: ts(),
    }
}

#[test]
fn migration_plan_orders_steps_and_blocks_external_writes() {
    let p = plan(vec![
        step(3, MigrationStepKind::Load, &[2]),
        step(1, MigrationStepKind::Discover, &[]),
        step(2, MigrationStepKind::Map, &[1]),
        step(4, MigrationStepKind::Reconcile, &[3, 1]),
    ]);
    assert_eq!(p.execution_order().expect("order"), vec![uid(1), uid(2), uid(3), uid(4)]);
    p.validate().expect("valid");
    roundtrip(&p);

    let cyc = plan(vec![step(1, MigrationStepKind::Map, &[2]), step(2, MigrationStepKind::Load, &[1])]);
    assert!(cyc.execution_order().is_err(), "cycle");
    let unknown = plan(vec![step(1, MigrationStepKind::Map, &[9])]);
    assert!(unknown.validate().is_err(), "unknown dependency");

    let mut ext = plan(vec![step(1, MigrationStepKind::Load, &[])]);
    ext.steps[0].external_write = true;
    assert!(ext.validate().is_err(), "external writes disabled by default");
    ext.external_writes_enabled = true;
    ext.validate().expect("explicitly enabled");
    let defaulted: MigrationPlan = {
        let mut v = serde_json::to_value(plan(vec![])).expect("ser");
        v.as_object_mut().expect("obj").remove("external_writes_enabled");
        serde_json::from_value(v).expect("de")
    };
    assert!(!defaulted.external_writes_enabled);

    let mut approved = plan(vec![step(1, MigrationStepKind::Discover, &[])]);
    approved.state = MigrationPlanState::Approved;
    assert!(approved.validate().is_err(), "needs approver");
    approved.approved_by = Some(PrincipalId::new("owner-1"));
    assert!(approved.validate().is_err(), "creator cannot approve");
    approved.approved_by = Some(PrincipalId::new("reviewer-1"));
    approved.validate().expect("approved by someone else");
}

#[test]
fn feed_tags_and_notes() {
    for ok in ["risk", "q1-renewals", "a_b", "0day"] {
        assert!(is_valid_tag(ok), "{ok}");
    }
    let long = "a".repeat(65);
    for bad in ["", "Risk", "-x", "_x", "has space", "emoji\u{1F600}", long.as_str()] {
        assert!(!is_valid_tag(bad), "{bad:?}");
    }
    let item = FeedItemRef { kind: "insight".into(), id: "ins-1".into() };
    let t = FeedTag { tenant_id: tenant(), item: item.clone(), tag: "risk".into(), tagged_by: PrincipalId::new("u1"), tagged_at: ts() };
    roundtrip(&t);
    let mut n = FeedNote {
        id: uid(30),
        tenant_id: tenant(),
        item,
        body: "Follow up with the account owner.".into(),
        visibility: NoteVisibility::Private,
        author: PrincipalId::new("u1"),
        created_at: ts(),
        updated_at: None,
    };
    n.validate().expect("valid");
    let v = roundtrip(&n);
    assert_eq!(v["visibility"], "private");
    n.body = "x".repeat(FEED_NOTE_MAX_CHARS + 1);
    assert!(n.validate().is_err());
    n.body = "   ".into();
    assert!(n.validate().is_err());
}

// ---- schema bundle and compatibility ----

#[test]
fn bundle_has_every_phase2_contract() {
    let b = schema_bundle();
    assert_eq!(b["contracts_version"], "0.3.0");
    let schemas = b["schemas"].as_object().expect("schemas");
    for name in [
        "Decimal",
        "ConnectorRecord",
        "OntologyMapping",
        "MappingApprovalState",
        "SourceProvenance",
        "SchemaDriftEvent",
        "DqMetric",
        "IdentityLink",
        "ModelProvider",
        "ModelCall",
        "AgentRun",
        "RefusalReasonCode",
        "WorkflowOutcomeBinding",
        "MigrationPlan",
        "MigrationStep",
        "FeedTag",
        "FeedNote",
        "Plan",
        "Entitlement",
        "UsageMeter",
        "OutcomeContract",
        "InvoiceDraft",
    ] {
        assert!(schemas.contains_key(name), "{name} missing");
        assert!(!schemas[name].is_null(), "{name} failed to serialize");
    }
    assert_eq!(schemas["Decimal"]["type"], "string");
    let codes: BTreeSet<String> = serde_json::to_string(&schemas["RefusalReasonCode"]).expect("ser").split('"').map(String::from).collect();
    for c in RefusalReasonCode::ALL {
        assert!(codes.contains(c.as_str()), "{} missing from schema", c.as_str());
    }
}

#[test]
fn v0_1_and_v0_2_wire_values_still_deserialize() {
    // Values shaped exactly as 0.1/0.2 emitted them keep working under 0.3.0 (additive only).
    let outcome: Outcome = serde_json::from_value(json!({
        "id": uid(40), "tenant_id": tenant(), "objective_id": uid(41), "metric_id": uid(42),
        "baseline": 10.0, "target": 20.0
    }))
    .expect("0.1 outcome");
    assert!(outcome.observed.is_none());
    let exec: WorkflowExecution = serde_json::from_value(json!({
        "id": uid(43), "tenant_id": tenant(), "workflow": "w", "workflow_version": "1", "status": "running",
        "started_by": {"tenant_id": tenant(), "id": "u1", "kind": "human"},
        "started_at": "2027-01-01T09:00:00Z", "correlation_id": "c1"
    }))
    .expect("0.1 workflow execution");
    assert!(exec.steps.is_empty());
    let v: Verb = serde_json::from_value(json!("expand_access")).expect("0.2 verb");
    assert_eq!(serde_json::to_value(v).expect("ser"), json!("expand_access"));
}

// ---- M18 commercial ----

fn day(s: &str) -> chrono::NaiveDate {
    chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d").expect("date")
}

#[test]
fn plan_and_usage_meter_validate() {
    let mut p = Plan {
        id: "team".into(),
        name: "Team".into(),
        version: 1,
        interval: BillingInterval::Monthly,
        base_fee: d("499.00"),
        currency: "EUR".into(),
        entitlements: vec![
            Entitlement { feature: "agents.execute".into(), limit: Some(d("1000")), meter: Some(MeterKind::AgentRuns) },
            Entitlement { feature: "connectors.crm".into(), limit: None, meter: None },
        ],
        active: true,
    };
    p.validate().expect("valid plan");
    let v = roundtrip(&p);
    assert_eq!(v["base_fee"], "499.000000");
    p.entitlements.push(Entitlement { feature: "agents.execute".into(), limit: None, meter: None });
    assert!(p.validate().is_err(), "duplicate entitlement");

    let mut u = UsageMeter {
        tenant_id: tenant(),
        meter: MeterKind::AgentRuns,
        period_start: day("2027-01-01"),
        period_end: day("2027-02-01"),
        quantity: d("1001"),
        unit: "runs".into(),
        limit: Some(d("1000")),
        idempotency_key: "t7:agent_runs:2027-01".into(),
        recorded_at: ts(),
    };
    u.validate().expect("valid meter");
    assert!(u.over_limit());
    roundtrip(&u);
    u.period_end = day("2027-01-01");
    assert!(u.validate().is_err(), "empty period");
}

#[test]
fn outcome_contract_and_invoice_draft_validate() {
    let term = OutcomeTerm {
        outcome_id: OutcomeId(uid(50)),
        metric_id: MetricId(uid(51)),
        baseline: d("0.12"),
        target: d("0.08"),
        measurement_start: day("2027-01-01"),
        measurement_end: day("2027-07-01"),
        fee_per_unit: d("1000"),
        max_fee: d("50000"),
        attribution_rule: "accounts touched by the renewal workflow inside 90 days".into(),
        evidence_requirements: vec!["metric_observation".into()],
    };
    let mut c = OutcomeContract {
        id: uid(52),
        tenant_id: tenant(),
        currency: "EUR".into(),
        implementation_fee: Some(d("20000")),
        plan_id: Some("team".into()),
        outcome_terms: vec![term],
        state: OutcomeContractState::Active,
        customer_accepted_by: None,
        customer_accepted_at: None,
        created_by: PrincipalId::new("owner-1"),
        created_at: ts(),
    };
    assert!(c.validate().is_err(), "active needs customer acceptance");
    c.customer_accepted_by = Some("customer-signatory".into());
    c.customer_accepted_at = Some(ts());
    c.validate().expect("hybrid contract");
    let v = roundtrip(&c);
    assert_eq!(v["outcome_terms"][0]["max_fee"], "50000.000000");

    let line = |kind, basis, amount: &str, ev: Vec<String>| InvoiceLine {
        description: "line".into(),
        fee_kind: kind,
        basis,
        quantity: d("1"),
        unit_price: d(amount),
        amount: d(amount),
        evidence_refs: ev,
    };
    let mut inv = InvoiceDraft {
        id: uid(53),
        tenant_id: tenant(),
        contract_id: Some(uid(52)),
        period_start: day("2027-01-01"),
        period_end: day("2027-02-01"),
        currency: "EUR".into(),
        lines: vec![
            line(FeeKind::Subscription, ValueBasis::Billable, "499.00", vec![]),
            line(FeeKind::OutcomeBased, ValueBasis::Measured, "0.10", vec!["ev-1".into()]),
            line(FeeKind::OutcomeBased, ValueBasis::Measured, "0.20", vec!["ev-2".into()]),
        ],
        total: d("499.30"),
        state: InvoiceState::Draft,
        idempotency_key: "inv:t7:2027-01".into(),
        created_at: ts(),
    };
    inv.validate().expect("0.1 + 0.2 sums exactly");
    let v = roundtrip(&inv);
    assert_eq!(v["total"], "499.300000");
    inv.total = d("499.31");
    assert!(inv.validate().is_err(), "total mismatch");
    inv.total = d("499.30");
    inv.lines[1].evidence_refs.clear();
    assert!(inv.validate().is_err(), "outcome line without evidence");
    inv.lines[1].evidence_refs.push("ev-1".into());
    inv.lines[0].basis = ValueBasis::Estimated;
    assert!(inv.validate().is_err(), "estimated value is never invoiced");
}
