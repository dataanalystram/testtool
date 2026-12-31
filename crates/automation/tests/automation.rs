//! Unit and property tests of the automation core: definition validation, the restricted
//! expression language, trigger gating (hidden objects never trigger and never influence a
//! condition), the step state machine (no action step succeeds without the governed executor),
//! trigger idempotency keys. Synthetic data only.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axiom_authorization::{Classification, Subject, SubjectKind, default_policy};
use axiom_automation::definition::{StepKind, ValidationContext, WorkflowDefinition};
use axiom_automation::expr::{self, parse};
use axiom_automation::gate::{FieldLabel, Gate, TriggerInput, covers, gate};
use axiom_automation::runtime::{
    DraftObservation, StepEvent, StepStatus, TriggerOccurrence, backoff_ms, schedule_slot, step_transition, trigger_key,
};
use axiom_ontology::security::{ObjectRecord, SecurityContext};
use chrono::{Duration, Utc};
use proptest::prelude::*;
use serde_json::{Map, Value, json};
use uuid::Uuid;

const T: &str = "0193f5a0-0000-7000-8000-00000000a7a0";

fn tenant() -> Uuid {
    Uuid::parse_str(T).unwrap()
}

fn cx() -> ValidationContext {
    ValidationContext {
        ontology_actions: ["set_customer_health", "set_ticket_status", "delete_customer"].iter().map(|s| s.to_string()).collect(),
        event_types: ["ticket_escalated", "invoice_overdue"].iter().map(|s| s.to_string()).collect(),
        object_types: ["customer", "support_ticket", "invoice"].iter().map(|s| s.to_string()).collect(),
        agent_actions: Some(["set_customer_health", "set_ticket_status"].iter().map(|s| s.to_string()).collect()),
    }
}

fn base() -> Value {
    json!({
        "schema": "axiom.workflow/v1",
        "id": "health_followup",
        "name": "Health follow-up (synthetic)",
        "executor_agent": "risk-analyst",
        "max_classification": "confidential",
        "inputs": [{"name": "customer", "type": "object_ref", "object_type": "customer", "required": true}],
        "trigger": {"kind": "manual"},
        "condition": "inputs.customer.properties.health_score < 50",
        "steps": [
            {"name": "check", "kind": "branch", "condition": "inputs.customer.properties.health_score < 45", "then": "lower", "else": "tell"},
            {"name": "lower", "kind": "action", "action_type": "set_customer_health",
             "parameters": {"customer": {"$expr": "inputs.customer.id"}, "new_health_score": 35, "reason": "automated follow-up"}},
            {"name": "tell", "kind": "notify", "recipients": ["owner"], "message": "Follow-up finished."}
        ]
    })
}

fn def(v: &Value) -> WorkflowDefinition {
    serde_json::from_value(v.clone()).unwrap()
}

#[test]
fn au_def_001_valid_definition_compiles() {
    let c = def(&base()).compile(&cx()).unwrap();
    assert_eq!(c.index.len(), 3);
    assert!(c.condition.is_some());
    assert_eq!(c.params.len(), 1);
    assert_eq!(c.def.action_types().into_iter().collect::<Vec<_>>(), vec!["set_customer_health".to_string()]);
}

#[test]
fn au_def_002_yaml_and_json_parse_identically() {
    let yaml = r#"
schema: axiom.workflow/v1
id: health_followup
name: Health follow-up (synthetic)
executor_agent: risk-analyst
max_classification: confidential
inputs:
  - {name: customer, type: object_ref, object_type: customer, required: true}
trigger: {kind: manual}
condition: "inputs.customer.properties.health_score < 50"
steps:
  - {name: check, kind: branch, condition: "inputs.customer.properties.health_score < 45", then: lower, else: tell}
  - name: lower
    kind: action
    action_type: set_customer_health
    parameters:
      customer: {$expr: inputs.customer.id}
      new_health_score: 35
      reason: automated follow-up
  - {name: tell, kind: notify, recipients: [owner], message: Follow-up finished.}
"#;
    let y = WorkflowDefinition::parse(yaml).unwrap();
    let j = WorkflowDefinition::parse(&base().to_string()).unwrap();
    assert_eq!(y, j);
}

#[test]
fn au_def_003_unknown_members_refused() {
    let mut v = base();
    v["steps"][2]["webhook"] = json!("https://example.invalid/hook");
    assert!(WorkflowDefinition::parse(&v.to_string()).is_err(), "unknown step member must be refused");
    let mut v = base();
    v["run_as"] = json!("admin");
    assert!(WorkflowDefinition::parse(&v.to_string()).is_err(), "unknown top-level member must be refused");
    let mut v = base();
    v["steps"][2] = json!({"name": "tell", "kind": "email", "to": "x@example.invalid"});
    assert!(WorkflowDefinition::parse(&v.to_string()).is_err(), "there is no e-mail step kind");
}

#[test]
fn au_def_004_cycles_and_dangling_targets_refused() {
    let mut v = base();
    v["steps"][2]["next"] = json!("check");
    let e = def(&v).compile(&cx()).unwrap_err();
    assert!(e.iter().any(|i| i.message.contains("cycle")), "{e:?}");
    let mut v = base();
    v["steps"][0]["then"] = json!("nowhere");
    let e = def(&v).compile(&cx()).unwrap_err();
    assert!(e.iter().any(|i| i.pointer == "/steps/0/then"), "{e:?}");
}

#[test]
fn au_def_005_action_must_be_published_and_on_agent_allowlist() {
    let mut v = base();
    v["steps"][1]["action_type"] = json!("delete_customer");
    let e = def(&v).compile(&cx()).unwrap_err();
    assert!(e.iter().any(|i| i.message.contains("allowlist")), "{e:?}");
    let mut v = base();
    v["steps"][1]["action_type"] = json!("launch_rocket");
    let e = def(&v).compile(&cx()).unwrap_err();
    assert!(e.iter().any(|i| i.message.contains("published ontology")), "{e:?}");
    let mut c = cx();
    c.agent_actions = None;
    let e = def(&base()).compile(&c).unwrap_err();
    assert!(e.iter().any(|i| i.pointer == "/executor_agent"), "{e:?}");
}

#[test]
fn au_def_006_bad_expressions_and_references_refused() {
    for (cond, why) in [
        ("inputs.customer.properties.health_score <", "syntax"),
        ("system.exit(1)", "unknown root"),
        ("eval('x')", "unknown function"),
        ("steps.nope.status == 'succeeded'", "unknown step"),
        ("inputs.nope == 1", "unknown input"),
    ] {
        let mut v = base();
        v["condition"] = json!(cond);
        assert!(def(&v).compile(&cx()).is_err(), "{why}: {cond}");
    }
    let mut v = base();
    v["steps"][1]["parameters"]["customer"] = json!({"$code": "x"});
    assert!(def(&v).compile(&cx()).is_err(), "only $expr is an operator");
}

#[test]
fn au_def_007_limits_and_trigger_rules() {
    let mut v = base();
    v["limits"] =
        json!({"max_concurrent_runs": 0, "max_runs_per_hour": 1, "max_attempts": 1, "retry_base_ms": 10, "run_timeout_seconds": 60});
    assert!(def(&v).compile(&cx()).is_err());
    let mut v = base();
    v["inputs"] = json!([]);
    v["condition"] = Value::Null;
    v["steps"][0]["condition"] = json!("trigger.payload.severity == 'sev1'");
    v["steps"][1]["parameters"]["customer"] = json!("00000000-0000-0000-0000-000000000000");
    v["trigger"] = json!({"kind": "schedule", "every_seconds": 10});
    assert!(def(&v).compile(&cx()).is_err(), "schedule below 60 s");
    v["trigger"] = json!({"kind": "schedule", "every_seconds": 3600});
    def(&v).compile(&cx()).unwrap();
    v["trigger"] = json!({"kind": "business_event", "event_type": "unknown_event"});
    assert!(def(&v).compile(&cx()).is_err());
    v["trigger"] = json!({"kind": "business_event", "event_type": "ticket_escalated"});
    def(&v).compile(&cx()).unwrap();
    v["trigger"] = json!({"kind": "insight", "category": "renewal_risk", "min_severity": "urgent"});
    assert!(def(&v).compile(&cx()).is_err());
    let mut v2 = base();
    v2["trigger"] = json!({"kind": "insight", "category": "renewal_risk"});
    assert!(def(&v2).compile(&cx()).is_err(), "inputs are only for manual triggers");
}

#[test]
fn au_expr_001_semantics() {
    let scope = json!({"trigger": {"object": {"properties": {"h": 42, "name": "Customer November", "tags": ["a", "b"], "f": 1.5}}},
                       "inputs": {}, "steps": {"lower": {"status": "succeeded"}}, "run": {}});
    let t = |s: &str| parse(s).unwrap().eval(&scope);
    assert_eq!(t("trigger.object.properties.h < 50"), json!(true));
    assert_eq!(t("trigger.object.properties.h + 8 == 50"), json!(true));
    assert_eq!(t("trigger.object.properties.f * 2 == 3"), json!(true));
    assert_eq!(t("trigger.object.properties.missing"), Value::Null);
    assert_eq!(t("trigger.object.properties.missing < 5"), json!(false));
    assert_eq!(t("trigger.object.properties.name < 5"), json!(false), "type mismatch compares false");
    assert_eq!(t("10 / 0"), Value::Null);
    assert_eq!(t("9223372036854775807 + 1"), Value::Null, "overflow is null, never wrapped");
    assert_eq!(t("'a' in trigger.object.properties.tags"), json!(true));
    assert_eq!(t("contains(lower(trigger.object.properties.name), 'november')"), json!(true));
    assert_eq!(t("steps.lower.status == 'succeeded' && !is_null(trigger.object.properties.h)"), json!(true));
    assert_eq!(t("coalesce(trigger.object.properties.missing, 7)"), json!(7));
    assert_eq!(t("len(trigger.object.properties.tags)"), json!(2));
    assert!(!parse("trigger.object.properties.h").unwrap().holds(&scope), "a non-boolean never holds");
    assert!(!parse("trigger.object.properties.missing && true").unwrap().holds(&scope), "null && x does not hold");
}

#[test]
fn au_expr_002_limits() {
    let deep = format!("{}1{}", "(".repeat(64), ")".repeat(64));
    assert!(parse(&deep).is_err(), "nesting limit");
    let long = "1 + ".repeat(600) + "1";
    assert!(parse(&long).is_err(), "size / token limit");
    assert!(parse("").is_err());
    assert!(parse("a.b").is_err(), "unknown root");
    assert!(parse("trigger.x = 1").is_err(), "no assignment");
    assert!(parse("trigger.x; 1").is_err());
}

fn human(markings: &[&str], roles: &[&str], clearance: Classification) -> Subject {
    Subject {
        tenant_id: tenant(),
        id: "owner-1".into(),
        kind: SubjectKind::Human,
        roles: roles.iter().map(|s| s.to_string()).collect(),
        attributes: BTreeMap::new(),
        clearance,
        mfa: false,
        agent_id: None,
        on_behalf_of: None,
    }
    .with_markings(markings.iter().map(|s| s.to_string()))
}

fn sec(s: Subject) -> SecurityContext {
    let marks = s.markings();
    SecurityContext::new(s, Arc::new(default_policy(tenant())), marks)
}

fn object(class: &str, markings: &[&str], props: Value) -> ObjectRecord {
    ObjectRecord {
        id: Uuid::from_u128(7),
        object_type: "customer".into(),
        classification: class.into(),
        markings: markings.iter().map(|s| s.to_string()).collect(),
        owner: None,
        properties: props.as_object().unwrap().clone().into_iter().collect(),
        provenance: json!({}),
        valid_from: Utc::now() - Duration::days(1),
        valid_to: None,
        synthetic: true,
        version: 1,
    }
}

fn input(o: ObjectRecord) -> TriggerInput {
    TriggerInput { kind: "business_event".into(), event_type: Some("ticket_escalated".into()), object: Some(o), ..TriggerInput::default() }
}

#[test]
fn au_gate_001_hidden_and_retired_objects_never_fire() {
    let analyst = sec(human(&[], &["analyst"], Classification::Confidential));
    let finance = object("internal", &["finance"], json!({"health_score": 10}));
    assert_eq!(gate(&analyst, None, &input(finance)), Gate::Hidden, "marking not held");
    let restricted = object("restricted", &[], json!({"health_score": 10}));
    assert_eq!(gate(&analyst, None, &input(restricted)), Gate::Hidden, "above clearance");
    let mut retired = object("internal", &[], json!({"health_score": 10}));
    retired.valid_to = Some(Utc::now() - Duration::hours(1));
    assert_eq!(gate(&analyst, None, &input(retired)), Gate::Hidden, "not current");
    let ok = object("internal", &[], json!({"health_score": 10}));
    assert!(matches!(gate(&analyst, None, &input(ok)), Gate::Fire(_)));
    let nobody = sec(human(&[], &[], Classification::Restricted));
    assert_eq!(gate(&nobody, None, &input(object("internal", &[], json!({})))), Gate::Hidden, "no read grant at all");
}

#[test]
fn au_gate_002_payload_is_an_allowlist_with_labels() {
    let analyst = sec(human(&[], &["analyst"], Classification::Confidential));
    let mut t = input(object("internal", &[], json!({"health_score": 10})));
    t.payload = json!({"severity": "sev1", "amount": 123, "unlabelled": "x"}).as_object().unwrap().clone();
    t.payload_labels.insert("severity".into(), FieldLabel::default());
    t.payload_labels.insert("amount".into(), FieldLabel { classification: Some(Classification::Restricted), markings: BTreeSet::new() });
    let Gate::Fire(scope) = gate(&analyst, None, &t) else { panic!("visible") };
    assert_eq!(scope["trigger"]["payload"], json!({"severity": "sev1"}));
    t.event_markings.insert("finance".into());
    assert_eq!(gate(&analyst, None, &t), Gate::Hidden, "event-level marking not held");
}

#[test]
fn au_gate_003_manual_inputs_must_be_visible() {
    let analyst = sec(human(&[], &["analyst"], Classification::Confidential));
    let mut t = TriggerInput { kind: "manual".into(), ..TriggerInput::default() };
    t.input_objects.insert("customer".into(), Some(object("internal", &["finance"], json!({"health_score": 1}))));
    assert_eq!(gate(&analyst, None, &t), Gate::Hidden);
    t.input_objects.insert("customer".into(), None);
    assert_eq!(gate(&analyst, None, &t), Gate::Hidden, "missing == hidden");
    t.input_objects.insert("customer".into(), Some(object("internal", &[], json!({"health_score": 1}))));
    let Gate::Fire(scope) = gate(&analyst, None, &t) else { panic!("visible") };
    assert_eq!(scope["inputs"]["customer"]["properties"]["health_score"], json!(1));
}

#[test]
fn au_gate_004_view_coverage_fails_closed() {
    // An analyst sees the object with `bank_account` redacted (role field rule); the ontology
    // admin sees it whole. Results over the admin's view must not be shown to the analyst.
    let analyst = sec(human(&[], &["analyst"], Classification::Confidential));
    let admin = sec(human(&[], &["ontology_admin"], Classification::Confidential));
    let mut t = TriggerInput { kind: "manual".into(), ..TriggerInput::default() };
    t.input_objects.insert("customer".into(), Some(object("internal", &[], json!({"health_score": 1, "bank_account": 7}))));
    let (Gate::Fire(a), Gate::Fire(o)) = (gate(&analyst, None, &t), gate(&admin, None, &t)) else { panic!("visible to both") };
    assert!(a["inputs"]["customer"]["properties"].get("bank_account").is_none(), "redacted for the analyst");
    assert!(!covers(&a, &o), "the analyst's view does not cover the admin's");
    assert!(covers(&o, &a), "the admin's view covers the analyst's");
    assert!(covers(&o, &o) && covers(&a, &a));
    assert!(!covers(&json!({"x": [1, 2]}), &json!({"x": [1]})), "arrays must be equal");
    assert!(!covers(&json!({"x": 1}), &json!({"x": 2})));
    assert!(!covers(&json!({}), &json!({"x": null})), "a missing key is not covered, even for null");
}

const MARKS: [&str; 3] = ["finance", "hr", "legal"];
const CLASSES: [&str; 4] = ["public", "internal", "confidential", "restricted"];

fn pick<'a>(bits: u8, from: &[&'a str]) -> Vec<&'a str> {
    from.iter().enumerate().filter(|(i, _)| bits & (1 << i) != 0).map(|(_, m)| *m).collect()
}

const CONDITIONS: [&str; 6] = [
    "trigger.object.properties.ssn > 500",
    "trigger.object.properties.ssn == trigger.object.properties.health_score",
    "is_null(trigger.object.properties.ssn)",
    "len(trigger.object.properties) > 1",
    "coalesce(trigger.object.properties.ssn, -1) < 0",
    "trigger.object.properties.health_score < 50 || trigger.object.properties.ssn > 0",
];

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// AU-P1: hidden objects never trigger, and a condition never depends on a value the
    /// principal cannot see (non-interference): two objects that differ only in hidden content
    /// (a field the role's field rule removes, or anything at all when the object is hidden)
    /// produce the same gate result and the same condition value.
    #[test]
    fn au_p1_hidden_objects_never_trigger_or_influence_conditions(
        obj_marks in 0u8..8, obj_class in 0usize..4, sub_marks in 0u8..8, sub_class in 0usize..4,
        health in -100i64..100, ssn_a in any::<i64>(), ssn_b in any::<i64>(), role in 0usize..3, cond in 0usize..6,
    ) {
        let roles: &[&str] = match role { 0 => &["analyst"], 1 => &["viewer"], _ => &[] };
        let s = sec(human(&pick(sub_marks, &MARKS), roles, Classification::parse(CLASSES[sub_class]).unwrap()));
        let om = pick(obj_marks, &MARKS);
        let a = object(CLASSES[obj_class], &om, json!({"health_score": health, "ssn": ssn_a}));
        let b = object(CLASSES[obj_class], &om, json!({"health_score": health, "ssn": ssn_b}));
        let ga = gate(&s, None, &input(a.clone()));
        let gb = gate(&s, None, &input(b));
        let visible = s.can_see(&a);
        prop_assert_eq!(matches!(ga, Gate::Hidden), !visible, "fires exactly when the object is visible");
        prop_assert_eq!(matches!(gb, Gate::Hidden), !visible);
        if let (Gate::Fire(sa), Gate::Fire(sb)) = (&ga, &gb) {
            let ssn_visible = sa["trigger"]["object"]["properties"].get("ssn").is_some();
            if role == 0 {
                prop_assert!(!ssn_visible, "the analyst field rule removes ssn before any condition sees it");
            }
            if !ssn_visible {
                // Non-interference: content the principal cannot see never changes what a
                // condition evaluates to.
                prop_assert_eq!(sa, sb);
                let e = parse(CONDITIONS[cond]).unwrap();
                prop_assert_eq!(e.eval(sa), e.eval(sb));
            }
        }
    }

    /// AU-P2: an action step succeeds ONLY after the governed executor executed its draft; an
    /// approval step only on a recorded human approval. Random event sequences.
    #[test]
    fn au_p2_no_success_without_the_governed_path(events in proptest::collection::vec(0usize..17, 0..24), kind in 0usize..2) {
        let kind = ["action", "approval"][kind];
        let all = [
            StepEvent::Start, StepEvent::Proposed, StepEvent::Draft(DraftObservation::PendingApproval),
            StepEvent::Draft(DraftObservation::Approved), StepEvent::Draft(DraftObservation::Executed),
            StepEvent::Draft(DraftObservation::Failed), StepEvent::Draft(DraftObservation::Rejected),
            StepEvent::ApprovalRequested, StepEvent::Decided(true), StepEvent::Decided(false), StepEvent::Armed,
            StepEvent::Fired, StepEvent::Done, StepEvent::TimedOut, StepEvent::Refused, StepEvent::Cancel, StepEvent::Compensated,
        ];
        let mut s = StepStatus::Pending;
        let mut executed_seen = false;
        let mut approved_seen = false;
        for i in events {
            let ev = all[i];
            if let Ok(next) = step_transition(kind, s, ev) {
                if next == StepStatus::Succeeded && s != StepStatus::Succeeded {
                    match kind {
                        "action" => prop_assert!(ev == StepEvent::Draft(DraftObservation::Executed)),
                        _ => prop_assert!(ev == StepEvent::Decided(true)),
                    }
                }
                if ev == StepEvent::Draft(DraftObservation::Executed) { executed_seen = true; }
                if ev == StepEvent::Decided(true) { approved_seen = true; }
                s = next;
            }
        }
        if s == StepStatus::Succeeded || s == StepStatus::Compensated {
            let governed = if kind == "action" { executed_seen } else { approved_seen };
            prop_assert!(governed, "success only via the governed path");
        }
    }

    /// AU-P3: idempotent re-delivery - delivering any multiset of trigger occurrences, in any
    /// order and any number of times, yields exactly one key per distinct occurrence.
    #[test]
    fn au_p3_idempotent_redelivery(ids in proptest::collection::vec(0u128..20, 1..60), kinds in proptest::collection::vec(0usize..3, 60)) {
        let mut runs: BTreeSet<String> = BTreeSet::new();
        let mut distinct: BTreeSet<(usize, u128)> = BTreeSet::new();
        for (n, id) in ids.iter().enumerate() {
            let k = kinds[n % kinds.len()];
            let key = match k {
                0 => trigger_key(&TriggerOccurrence::BusinessEvent { event_id: Uuid::from_u128(*id) }),
                1 => trigger_key(&TriggerOccurrence::Outbox { event_id: Uuid::from_u128(*id) }),
                _ => trigger_key(&TriggerOccurrence::Schedule { slot_unix: i64::try_from(*id).unwrap() * 3600 }),
            };
            runs.insert(key);
            distinct.insert((k, *id));
        }
        prop_assert_eq!(runs.len(), distinct.len());
    }

    /// AU-P4: the parser and evaluator are total on arbitrary input (no panic, no hang).
    #[test]
    fn au_p4_parser_total(src in "[a-z_.()\\[\\]0-9 '!=<>&|+*/%,-]{0,120}", h in any::<i64>()) {
        if let Ok(e) = expr::parse(&src) {
            let scope = json!({"trigger": {"object": {"properties": {"h": h}}}, "inputs": {}, "steps": {}, "run": {}});
            let _ = e.eval(&scope);
        }
    }
}

#[test]
fn au_rt_001_backoff_slots_and_terminal_states() {
    assert_eq!(backoff_ms(1000, 1), 1000);
    assert_eq!(backoff_ms(1000, 3), 4000);
    assert_eq!(backoff_ms(1000, 40), 300_000);
    assert_eq!(schedule_slot(7_250, 3600), 7200);
    assert_eq!(schedule_slot(-1, 60), -60);
    assert!(step_transition("action", StepStatus::Failed, StepEvent::Draft(DraftObservation::Executed)).is_err());
    assert!(step_transition("action", StepStatus::Running, StepEvent::Draft(DraftObservation::Executed)).is_err(), "not proposed yet");
    assert_eq!(step_transition("wait", StepStatus::Running, StepEvent::Armed), Ok(StepStatus::Waiting));
    assert_eq!(StepStatus::WaitingForApproval.contract(), "running");
    let k = trigger_key(&TriggerOccurrence::Manual { key: "abc12345" });
    assert_eq!(k, "manual:abc12345");
}

#[test]
fn au_def_008_step_kinds_roundtrip() {
    let d = def(&base());
    let back: WorkflowDefinition = serde_json::from_value(serde_json::to_value(&d).unwrap()).unwrap();
    assert_eq!(d, back);
    assert!(matches!(d.steps[1].kind, StepKind::Action { .. }));
    let empty: Map<String, Value> = Map::new();
    assert!(serde_json::from_value::<WorkflowDefinition>(Value::Object(empty)).is_err());
}
