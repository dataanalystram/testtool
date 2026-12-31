//! M7 automation against REAL PostgreSQL 18 (fresh database, migrations, RLS forced, runtime
//! role): certification with separation of duties (database-enforced), the governed write path
//! (workflow step -> M5 draft -> second MFA human -> M5 executor; nothing written before),
//! hidden objects never trigger (M1 business events, outcome-breach events, ceilings), idempotent
//! re-delivery, approval steps without self-approval, kill switch, crash recovery, dead letter,
//! simulation without writes, compensation chaining, rate / concurrency limits, schedules and the
//! `axiom.action_taken/v1` events accepted by the M6 consumer. Synthetic data only.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../../agents/tests/support/script.rs"]
mod support;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use axiom_agents::definition::{AgentDefinition, AgentMode, Budgets, HumanSnapshot};
use axiom_agents::drafts::DraftStatus;
use axiom_agents::executor::required_authz;
use axiom_agents::planner::ModelClient;
use axiom_agents::policy::{ONTOLOGY_ACTION, agent_grants};
use axiom_agents::tools::{ONTOLOGY_GET, ONTOLOGY_SEARCH, PROPOSE_ACTION};
use axiom_agents_store_pg::exec::action_resource;
use axiom_agents_store_pg::queue::{self as aqueue, JobKind};
use axiom_agents_store_pg::registry;
use axiom_agents_store_pg::store::{self as astore, DraftRow};
use axiom_agents_store_pg::worker::Worker;
use axiom_authorization::durable::APPROVE_CAPABILITY as AUTHZ_APPROVE;
use axiom_authorization::{
    Action, ApprovalRequest, Channel, Classification, Enforcer, FieldRule, RequestContext, RoleGrant, Subject, SubjectKind, Verb,
    default_policy,
};
use axiom_automation::definition::WorkflowDefinition;
use axiom_automation::policy::{ADMINISTER_CAPABILITY, APPROVE_CAPABILITY, CERTIFY_CAPABILITY, automation_grants};
use axiom_automation::runtime::RunStatus;
use axiom_automation_store_pg::context::{OwnerState, RunContext};
use axiom_automation_store_pg::triggers::{self, Occurrence, StartOutcome};
use axiom_automation_store_pg::worker::{AutomationWorker, Processed};
use axiom_automation_store_pg::{StoreError, compensate, definitions, kill, queue, runs, simulate};
use axiom_evidence::Evidence;
use axiom_ontology::model::{ActionRule, ActionType, DataType, OntologyDefinition, PropertyDef, ValueSource};
use axiom_ontology::security::SecurityContext;
use axiom_ontology_store_pg::store as ostore;
use axiom_ontology_store_pg::usecase;
use axiom_tenancy::{ActorType, BoundPrincipal, TenantContext, TenantId, TenantTx};
use axiom_testkit::TestDb;
use chrono::Utc;
use serde_json::{Value, json};
use uuid::Uuid;

const SUITE: &str = "automation-pg";
const CONTROLS: &[&str] =
    &["DIRECTIVE-M7-AUTOMATION", "SOC2-CC6.1", "SOC2-CC6.3", "SOC2-CC7.2", "SOC2-CC8.1", "ISO27001-A.5.15", "ISO27001-A.8.2", "OWASP-A01"];
const AGENT: &str = "wf-executor";
const FIN_AGENT: &str = "wf-finance";

fn record(id: &str, expected: &str, ok: bool, actual: String) {
    Evidence::new(SUITE, id).controls(CONTROLS).expected(expected).outcome(ok, actual.clone());
    assert!(ok, "{id}: expected {expected}; actual {actual}");
}

fn tctx(t: Uuid, actor: &str, kind: ActorType) -> TenantContext {
    TenantContext::new(TenantId::from_uuid(t), actor, kind, "corr-automation-pg")
}

async fn as_human(db: &TestDb, t: Uuid, id: &str, mfa: bool, caps: &[&str]) -> TenantTx {
    let mut p = BoundPrincipal::new(id, ActorType::Human, mfa);
    for c in caps {
        p = p.with_capability(c);
    }
    db.tdb.begin_as(&tctx(t, id, ActorType::Human), &p).await.unwrap()
}

async fn as_service(db: &TestDb, t: Uuid) -> TenantTx {
    db.tdb.begin_as(&tctx(t, "test-svc", ActorType::Service), &BoundPrincipal::new("test-svc", ActorType::Service, false)).await.unwrap()
}

fn prop(name: &str, dt: DataType, required: bool) -> PropertyDef {
    PropertyDef { api_name: name.into(), display_name: name.into(), data_type: dt, required, ..PropertyDef::default() }
}

fn ontology() -> OntologyDefinition {
    let mut d = usecase::definition();
    d.action_types.push(ActionType {
        api_name: "set_customer_health".into(),
        display_name: "Set customer health score".into(),
        target: "customer".into(),
        parameters: vec![
            prop("customer", DataType::ObjectRef { object_type: "customer".into() }, true),
            prop("new_health_score", DataType::Integer, true),
            prop("reason", DataType::String, true),
        ],
        requires_approval: true,
        rules: vec![ActionRule::ModifyObject {
            object: "customer".into(),
            set: [("health_score".to_string(), ValueSource::FromParameter("new_health_score".into()))].into_iter().collect(),
        }],
        ..ActionType::default()
    });
    d.action_types.push(ActionType {
        api_name: "set_ticket_status".into(),
        display_name: "Set support ticket status".into(),
        target: "support_ticket".into(),
        parameters: vec![
            prop("ticket", DataType::ObjectRef { object_type: "support_ticket".into() }, true),
            prop("status", DataType::Enum { values: vec!["open".into(), "closed".into()] }, true),
        ],
        requires_approval: true,
        rules: vec![ActionRule::ModifyObject {
            object: "ticket".into(),
            set: [("status".to_string(), ValueSource::FromParameter("status".into()))].into_iter().collect(),
        }],
        ..ActionType::default()
    });
    d
}

fn agent_def(id: &str, ceiling: &[&str]) -> AgentDefinition {
    AgentDefinition {
        agent_id: id.into(),
        display_name: "Workflow executor (synthetic)".into(),
        description: String::new(),
        objective: "Execute certified workflow steps; every write is approved by a second human.".into(),
        purpose: "workflow_automation".into(),
        allowed_tools: [ONTOLOGY_SEARCH, ONTOLOGY_GET, PROPOSE_ACTION].iter().map(|s| s.to_string()).collect(),
        allowed_actions: ["set_customer_health", "set_ticket_status"].iter().map(|s| s.to_string()).collect(),
        markings_ceiling: ceiling.iter().map(|s| s.to_string()).collect(),
        max_classification: Classification::Confidential,
        model_preference: vec![support::SCRIPT_MODEL.into()],
        budgets: Budgets::default(),
        mode: AgentMode::ApprovalRequired,
    }
}

fn olga(markings: &[&str]) -> HumanSnapshot {
    HumanSnapshot {
        id: "olga".into(),
        roles: ["ontology_admin".to_string()].into_iter().collect(),
        clearance: Classification::Confidential,
        markings: markings.iter().map(|s| s.to_string()).collect(),
        groups: BTreeSet::new(),
    }
}

fn subject(t: Uuid, id: &str, role: &str, clearance: Classification, mfa: bool) -> Subject {
    Subject {
        tenant_id: t,
        id: id.into(),
        kind: SubjectKind::Human,
        roles: [role.to_string()].into_iter().collect(),
        attributes: BTreeMap::new(),
        clearance,
        mfa,
        agent_id: None,
        on_behalf_of: None,
    }
}

struct Env {
    db: TestDb,
    t: Uuid,
    enforcer: Enforcer,
    m5: Worker,
    worker: AutomationWorker,
}

async fn setup() -> Env {
    let db = TestDb::create().await;
    let t = db.provision_tenant("automation").await;
    let mut tx = db.begin(&tctx(t, "seed", ActorType::Service)).await.unwrap();
    usecase::seed(tx.conn(), "seed").await.unwrap();
    let v = ostore::save_draft(tx.conn(), &ontology(), "seed").await.unwrap();
    ostore::publish(tx.conn(), v, "seed").await.unwrap();
    tx.commit().await.unwrap();
    let def = ontology();
    let enforcer = Enforcer::new();
    let mut p = default_policy(t);
    p.roles.extend(agent_grants("ontology_admin", "axiom_admin", "axiom_admin", &[ONTOLOGY_SEARCH, ONTOLOGY_GET, PROPOSE_ACTION]));
    p.roles.extend(automation_grants("ontology_admin", "axiom_admin", "axiom_admin"));
    let mut tx = as_human(&db, t, "bob", true, &[]).await;
    for a in [agent_def(AGENT, &[]), agent_def(FIN_AGENT, &["finance"])] {
        let needs = required_authz(&def, &a.allowed_actions).unwrap();
        p.agents.insert(a.agent_id.clone(), a.profile(&needs, false));
        registry::register(&mut tx, &a, &needs, "bob").await.unwrap();
    }
    tx.commit().await.unwrap();
    enforcer.bootstrap_policy(p).unwrap();
    let (gw, _) = support::scripted_gateway(&[t], vec![]);
    let model: Arc<dyn ModelClient> = Arc::new(gw);
    let mut m5 = Worker::new(db.tdb.clone(), enforcer.clone(), model, "m5-worker");
    m5.retry_base = Duration::from_millis(10);
    let mut worker = AutomationWorker::new(db.tdb.clone(), enforcer.clone(), "automation-worker");
    worker.poll = Duration::from_secs(3600);
    worker.retry_base = Duration::from_millis(10);
    Env { db, t, enforcer, m5, worker }
}

async fn id_of(env: &Env, object_type: &str, name_prefix: &str) -> Uuid {
    sqlx::query_scalar(
        "SELECT e.id FROM axiom.entities e JOIN axiom.object_types t ON t.tenant_id = e.tenant_id AND t.id = e.object_type_id
         WHERE e.tenant_id = $1 AND t.api_name = $2 AND coalesce(e.properties->>'name', '') LIKE $3 AND e.valid_to IS NULL ORDER BY e.id LIMIT 1",
    )
    .bind(env.t)
    .bind(object_type)
    .bind(format!("{name_prefix}%"))
    .fetch_one(&env.db.admin)
    .await
    .unwrap()
}

async fn props(env: &Env, id: Uuid) -> (Value, i32) {
    sqlx::query_as("SELECT properties, version FROM axiom.entities WHERE id = $1").bind(id).fetch_one(&env.db.admin).await.unwrap()
}

async fn count(env: &Env, sql: &str) -> i64 {
    sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_string())).bind(env.t).fetch_one(&env.db.admin).await.unwrap()
}

fn manual_wf(id: &str, steps: Value) -> Value {
    json!({
        "schema": "axiom.workflow/v1", "id": id, "name": format!("{id} (synthetic)"), "executor_agent": AGENT,
        "max_classification": "confidential",
        "inputs": [{"name": "customer", "type": "object_ref", "object_type": "customer", "required": true}],
        "trigger": {"kind": "manual"}, "steps": steps
    })
}

fn lower_step() -> Value {
    json!({"name": "lower", "kind": "action", "action_type": "set_customer_health",
           "parameters": {"customer": {"$expr": "inputs.customer.id"}, "new_health_score": 35, "reason": "automated follow-up (synthetic)"}})
}

/// Author (olga) creates + submits; reviewer (bob, MFA, certify capability) publishes.
async fn publish(env: &Env, def: &Value, owner: &HumanSnapshot) -> RunContext {
    let d: WorkflowDefinition = serde_json::from_value(def.clone()).unwrap();
    let mut tx = as_human(&env.db, env.t, &owner.id, false, &[]).await;
    let v = definitions::create_version(&mut tx, &d, owner).await.unwrap();
    definitions::submit(&mut tx, &d.id, v.version).await.unwrap();
    tx.commit().await.unwrap();
    let mut tx = as_human(&env.db, env.t, "bob", true, &[CERTIFY_CAPABILITY]).await;
    let agent = registry::current(&mut tx, &d.executor_agent).await.unwrap().unwrap();
    definitions::publish(&mut tx, &d.id, v.version, "bob", agent.version).await.unwrap();
    let pv = definitions::published(&mut tx, &d.id).await.unwrap().unwrap();
    let ctx = RunContext::load(&mut tx, pv).await.unwrap();
    tx.commit().await.unwrap();
    ctx
}

async fn start_manual(env: &Env, ctx: &RunContext, key: &str, inputs: Value, by: &str) -> StartOutcome {
    let mut tx = as_human(&env.db, env.t, by, false, &[]).await;
    let occ =
        Occurrence { kind: "manual".into(), key: format!("manual:{key}"), trigger_ref: json!({"inputs": inputs}), started_by: by.into() };
    let o = triggers::start(&mut tx, env.enforcer.policy_for(env.t), ctx, &occ, Utc::now()).await.unwrap();
    tx.commit().await.unwrap();
    o
}

async fn run(env: &Env, id: Uuid) -> runs::RunRow {
    let mut tx = as_service(&env.db, env.t).await;
    let r = runs::get(&mut tx, id, false).await.unwrap().unwrap();
    tx.rollback().await.unwrap();
    r
}

async fn steps(env: &Env, id: Uuid) -> Vec<runs::StepRow> {
    let mut tx = as_service(&env.db, env.t).await;
    let r = runs::steps(&mut tx, id).await.unwrap();
    tx.rollback().await.unwrap();
    r
}

async fn draft(env: &Env, id: Uuid) -> DraftRow {
    let mut tx = as_service(&env.db, env.t).await;
    let d = astore::draft(&mut tx, id, false).await.unwrap().unwrap();
    tx.rollback().await.unwrap();
    d
}

/// What the M5 API does on approve (a different MFA human).
async fn approve_draft(env: &Env, d: &DraftRow, approver: &Subject) -> Result<(), String> {
    let mut tx = as_human(&env.db, env.t, &approver.id, approver.mfa, &[AUTHZ_APPROVE]).await;
    let marks: BTreeSet<String> = d.markings.iter().cloned().collect();
    let res = action_resource(env.t, Some(d.id), &d.requested_by, Classification::parse(&d.classification).unwrap(), &marks);
    let c = RequestContext { now: Utc::now(), channel: Channel::Rest, approval_ref: None };
    let permit = env
        .enforcer
        .check_durable(approver, &Action::new(Verb::Approve, ONTOLOGY_ACTION), &res, &c, &mut tx)
        .await
        .map_err(|d| format!("{:?}", d.0.reason))?;
    let req = ApprovalRequest {
        requester: d.agent_id.clone(),
        tenant_id: env.t,
        resource_type: ONTOLOGY_ACTION.into(),
        resource_id: Some(d.id.to_string()),
        verb: Verb::Execute,
    };
    let r = env.enforcer.record_approval_durable(approver, permit, req, &res, &c, &mut tx).await.map_err(|e| e.to_string())?;
    astore::decide(&mut tx, d.id, d.version, DraftStatus::Approved, &approver.id, Some("ok"), Some(&r)).await.map_err(|e| e.to_string())?;
    aqueue::enqueue(&mut tx, JobKind::Execute, d.id, &format!("exec-{}", d.id), 5).await.map_err(|e| e.to_string())?;
    tx.commit().await.map_err(|e| e.to_string())?;
    Ok(())
}

async fn reject_draft(env: &Env, d: &DraftRow) {
    let mut tx = as_human(&env.db, env.t, "bob", true, &[]).await;
    astore::decide(&mut tx, d.id, d.version, DraftStatus::Rejected, "bob", Some("no"), None).await.unwrap();
    tx.commit().await.unwrap();
}

fn created(o: &StartOutcome) -> Uuid {
    match o {
        StartOutcome::Created(id) => *id,
        other => panic!("expected a created run, got {other:?}"),
    }
}

#[tokio::test]
async fn ap_001_certification_separation_of_duties() {
    let env = setup().await;
    let d: WorkflowDefinition = serde_json::from_value(manual_wf("sod_check", json!([lower_step()]))).unwrap();
    let mut tx = as_human(&env.db, env.t, "olga", false, &[]).await;
    let v = definitions::create_version(&mut tx, &d, &olga(&[])).await.unwrap();
    definitions::submit(&mut tx, &d.id, v.version).await.unwrap();
    tx.commit().await.unwrap();
    // The author cannot publish, even with MFA and the certify capability (database guard).
    let mut tx = as_human(&env.db, env.t, "olga", true, &[CERTIFY_CAPABILITY]).await;
    let self_publish = sqlx::query(
        "UPDATE axiom.automation_workflow_versions SET status = 'published', certified_by = 'olga', certified_at = now(), agent_version = 1
         WHERE workflow_id = 'sod_check'",
    )
    .execute(tx.conn())
    .await;
    let _ = tx.rollback().await;
    // A reviewer without the capability (or without MFA) cannot either.
    let mut tx = as_human(&env.db, env.t, "bob", true, &[]).await;
    let no_cap = definitions::publish(&mut tx, "sod_check", 1, "bob", 1).await;
    let _ = tx.rollback().await;
    let mut tx = as_human(&env.db, env.t, "bob", false, &[CERTIFY_CAPABILITY]).await;
    let no_mfa = definitions::publish(&mut tx, "sod_check", 1, "bob", 1).await;
    let _ = tx.rollback().await;
    let mut tx = as_human(&env.db, env.t, "bob", true, &[CERTIFY_CAPABILITY]).await;
    let ok = definitions::publish(&mut tx, "sod_check", 1, "bob", 1).await;
    tx.commit().await.unwrap();
    // A published version is frozen.
    let mut tx = as_human(&env.db, env.t, "olga", false, &[]).await;
    let edit = sqlx::query("UPDATE axiom.automation_workflow_versions SET definition = '{}'::jsonb WHERE workflow_id = 'sod_check'")
        .execute(tx.conn())
        .await;
    let _ = tx.rollback().await;
    // Only the owner authors new versions.
    let mut tx = as_human(&env.db, env.t, "mallory", false, &[]).await;
    let mut m = olga(&[]);
    m.id = "mallory".into();
    let foreign = definitions::create_version(&mut tx, &d, &m).await;
    let _ = tx.rollback().await;
    record(
        "AP-001-certification-sod",
        "author cannot publish (DB 42501, even MFA + capability); reviewer needs MFA and automation.certify; published versions are frozen; only the owner versions a workflow",
        self_publish.is_err()
            && matches!(no_cap, Err(StoreError::Forbidden(_)))
            && matches!(no_mfa, Err(StoreError::Forbidden(_)))
            && ok.is_ok()
            && edit.is_err()
            && matches!(foreign, Err(StoreError::Forbidden(_))),
        format!("self={:?} no_cap={no_cap:?} no_mfa={no_mfa:?} ok={ok:?} edit={:?} foreign={foreign:?}", self_publish.err(), edit.err()),
    );
}

#[tokio::test]
async fn ap_002_governed_path_end_to_end() {
    let env = setup().await;
    let customer = id_of(&env, "customer", "Customer November").await;
    let (before, v0) = props(&env, customer).await;
    let wf = manual_wf(
        "health_followup",
        json!([lower_step(), {"name": "tell", "kind": "notify", "recipients": ["owner", "initiator"], "message": "Health follow-up done (synthetic)."}]),
    );
    let ctx = publish(&env, &wf, &olga(&[])).await;
    let run_id = created(&start_manual(&env, &ctx, "k-002", json!({"customer": customer}), "olga").await);
    let out = env.worker.run_until_idle(env.t, 5).await.unwrap();
    let s = steps(&env, run_id).await;
    let did = s[0].draft_id.unwrap();
    let d = draft(&env, did).await;
    let (mid, v1) = props(&env, customer).await;
    record(
        "AP-002a-step-is-an-m5-draft",
        "the action step proposes one M5 draft (requested by the owner, executor agent, pending approval) and writes NOTHING",
        matches!(out.as_slice(), [Processed::Waiting { .. }])
            && d.status == DraftStatus::PendingApproval
            && d.requested_by == "olga"
            && d.agent_id == AGENT
            && mid == before
            && v1 == v0
            && run(&env, run_id).await.status == RunStatus::WaitingForApproval,
        format!("out={out:?} draft={:?}/{}/{} v0={v0} v1={v1}", d.status, d.requested_by, d.agent_id),
    );
    // The owner cannot approve the workflow's draft (policy and database).
    let owner_try = approve_draft(&env, &d, &subject(env.t, "olga", "ontology_admin", Classification::Confidential, true)).await;
    let bob = subject(env.t, "bob", "axiom_admin", Classification::Restricted, true);
    approve_draft(&env, &d, &bob).await.unwrap();
    let exec = env.m5.run_until_idle(env.t, 5).await.unwrap();
    env.worker.wake_waiting(env.t).await.unwrap();
    let out2 = env.worker.run_until_idle(env.t, 5).await.unwrap();
    let (after, _) = props(&env, customer).await;
    let r = run(&env, run_id).await;
    let notes = count(&env, "SELECT count(*) FROM axiom.automation_notifications WHERE tenant_id = $1 AND recipient = 'olga'").await;
    record(
        "AP-002b-executed-by-m5-after-second-human",
        "the owner's approval is refused; after a different MFA human approves, the M5 worker executes; the run continues, notifies in-app and succeeds",
        owner_try.is_err()
            && exec.iter().any(|p| matches!(p, axiom_agents_store_pg::worker::Processed::Executed { .. }))
            && after["health_score"] == json!(35)
            && before["health_score"] != json!(35)
            && r.status == RunStatus::Succeeded
            && notes == 1
            && matches!(out2.last(), Some(Processed::Finished { status: RunStatus::Succeeded, .. })),
        format!("owner={owner_try:?} exec={exec:?} out2={out2:?} after={} status={:?} notes={notes}", after["health_score"], r.status),
    );
    // axiom.action_taken/v1 through the outbox, accepted by the M6 consumer.
    let row: (Uuid, String, Uuid, String, Option<String>, chrono::DateTime<Utc>, Value) = sqlx::query_as(
        "SELECT id, aggregate_type, aggregate_id, idempotency_key, correlation_id, created_at, payload FROM axiom.outbox_events
         WHERE tenant_id = $1 AND event_type = 'outcomes.action_taken'",
    )
    .bind(env.t)
    .fetch_one(&env.db.admin)
    .await
    .unwrap();
    let envelope = axiom_contracts::events::EventEnvelope {
        event_id: row.0,
        tenant_id: axiom_contracts::ids::TenantId::from_uuid(env.t),
        event_type: "outcomes.action_taken".into(),
        aggregate_type: row.1,
        aggregate_id: row.2,
        idempotency_key: row.3,
        correlation_id: row.4,
        occurred_at: row.5,
        attempt: 1,
        payload: row.6.clone(),
        payload_schema: None,
    };
    let ev = axiom_outcomes::actions::ActionTakenEvent::from_envelope(&envelope);
    let valid = ev.as_ref().map(|e| e.validate(Utc::now()).is_ok()).unwrap_or(false);
    let mut tx = as_human(&env.db, env.t, "olga", false, &[]).await;
    let olga_s = subject(env.t, "olga", "ontology_admin", Classification::Confidential, false);
    let sec = SecurityContext::new(olga_s, env.enforcer.policy_for(env.t), BTreeSet::new());
    let ingested = match &ev {
        Ok(e) => {
            axiom_outcomes_store_pg::actions::ingest(tx.conn(), &sec, e, Utc::now()).await.map(|i| i.created).map_err(|e| e.to_string())
        }
        Err(e) => Err(format!("{e:?}")),
    };
    tx.commit().await.unwrap();
    let audits = count(&env, "SELECT count(*) FROM axiom.audit_events WHERE tenant_id = $1 AND resource_type = 'workflow_run'").await;
    record(
        "AP-002c-action-taken-event",
        "exactly one outcomes.action_taken event (source automation, status completed, approval_ref set, customer targeted) that the M6 consumer decodes, validates and ingests; run lifecycle audited",
        valid
            && ingested == Ok(true)
            && row.6["source"] == "automation"
            && row.6["status"] == "completed"
            && row.6["approval_ref"].is_string()
            && row.6["targets"].as_array().is_some_and(|a| a.iter().any(|x| x == &json!(customer)))
            && audits >= 2,
        format!("valid={valid} ingested={ingested:?} payload={} audits={audits}", row.6),
    );
}

async fn record_event(env: &Env, event_type: &str, subject_id: Uuid, payload: Value, source_id: &str) {
    let mut tx = env.db.begin(&tctx(env.t, "connector", ActorType::Service)).await.unwrap();
    let (v, d) = ostore::published(tx.conn()).await.unwrap().unwrap();
    ostore::record_event(
        tx.conn(),
        &d,
        v,
        &axiom_ontology::api::EventInput {
            event_type: event_type.into(),
            subject: subject_id,
            occurred_at: Utc::now(),
            payload: payload.as_object().cloned().unwrap(),
            source_system: "cs_platform_b".into(),
            source_id: source_id.into(),
            evidence_id: None,
            synthetic: true,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

fn event_wf(id: &str, agent: &str, event: &str, ceiling: &[&str], condition: Option<&str>) -> Value {
    let mut v = json!({
        "schema": "axiom.workflow/v1", "id": id, "name": format!("{id} (synthetic)"), "executor_agent": agent,
        "max_classification": "confidential", "markings_ceiling": ceiling,
        "trigger": {"kind": "business_event", "event_type": event},
        "steps": [{"name": "tell", "kind": "notify", "recipients": ["owner"], "message": "event seen (synthetic)"}]
    });
    if let Some(c) = condition {
        v["condition"] = json!(c);
    }
    v
}

#[tokio::test]
async fn ap_003_hidden_objects_never_trigger_and_redelivery_is_idempotent() {
    let env = setup().await;
    let invoice: Uuid = sqlx::query_scalar(
        "SELECT e.id FROM axiom.entities e JOIN axiom.object_types t ON t.tenant_id = e.tenant_id AND t.id = e.object_type_id
         WHERE e.tenant_id = $1 AND t.api_name = 'invoice' ORDER BY e.id LIMIT 1",
    )
    .bind(env.t)
    .fetch_one(&env.db.admin)
    .await
    .unwrap();
    let ticket = id_of(&env, "support_ticket", "").await;
    // finance-marked invoices: olga has no finance marking; olga2 has it but the ceilings differ.
    publish(&env, &event_wf("invoice_watch", AGENT, "invoice_overdue", &[], None), &olga(&[])).await;
    let mut o2 = olga(&["finance"]);
    o2.id = "olga2".into();
    publish(&env, &event_wf("invoice_watch_noceil", AGENT, "invoice_overdue", &[], None), &o2).await;
    publish(&env, &event_wf("invoice_watch_agentceil", AGENT, "invoice_overdue", &["finance"], None), &o2).await;
    publish(&env, &event_wf("invoice_watch_fin", FIN_AGENT, "invoice_overdue", &["finance"], None), &o2).await;
    // visible tickets, with a condition over the payload (and a restricted payload field that
    // must not be visible to a confidential principal).
    publish(
        &env,
        &event_wf(
            "ticket_watch",
            AGENT,
            "ticket_escalated",
            &[],
            Some("trigger.payload.severity == 'sev1' && trigger.object.object_type == 'support_ticket'"),
        ),
        &olga(&[]),
    )
    .await;
    record_event(&env, "invoice_overdue", invoice, json!({"days_overdue": 12}), "inv-ovd-1").await;
    record_event(&env, "ticket_escalated", ticket, json!({"severity": "sev1"}), "tkt-esc-1").await;
    record_event(&env, "ticket_escalated", ticket, json!({"severity": "sev3"}), "tkt-esc-2").await;
    tokio::time::sleep(Duration::from_millis(2600)).await;
    let first = env.worker.ingest(env.t, Utc::now()).await.unwrap();
    let again = env.worker.ingest(env.t, Utc::now()).await.unwrap();
    let by_wf = |wf: &'static str| {
        let env = &env;
        async move {
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM axiom.automation_runs WHERE tenant_id = $1 AND workflow_id = $2")
                .bind(env.t)
                .bind(wf)
                .fetch_one(&env.db.admin)
                .await
                .unwrap()
        }
    };
    let (iw, inc, iac, ifin, tw) = (
        by_wf("invoice_watch").await,
        by_wf("invoice_watch_noceil").await,
        by_wf("invoice_watch_agentceil").await,
        by_wf("invoice_watch_fin").await,
        by_wf("ticket_watch").await,
    );
    let leak = count(
        &env,
        "SELECT count(*) FROM axiom.audit_events WHERE tenant_id = $1 AND resource_id IN ('invoice_watch', 'invoice_watch_noceil', 'invoice_watch_agentceil')",
    )
    .await;
    record(
        "AP-003a-hidden-objects-never-trigger",
        "a finance-marked invoice event starts no run for an owner without the marking, nor when the workflow ceiling or the executor agent's ceiling lacks it (agent ∩ owner ∩ workflow); only all three allow it; nothing names the hidden event; the ticket condition fires for sev1 only",
        iw == 0 && inc == 0 && iac == 0 && ifin == 1 && tw == 1 && leak == 0 && again.created.is_empty() && again.read == 0,
        format!("iw={iw} noceil={inc} agentceil={iac} fin={ifin} ticket={tw} leak={leak} first={first:?} again={again:?}"),
    );
    // Re-delivery of the same occurrence (any number of times) -> one run.
    let mut tx = as_service(&env.db, env.t).await;
    let v = definitions::published(&mut tx, "ticket_watch").await.unwrap().unwrap();
    let ctx = RunContext::load(&mut tx, v).await.unwrap();
    let eid: Uuid =
        sqlx::query_scalar("SELECT id FROM axiom.business_events WHERE source_id = 'tkt-esc-1'").fetch_one(tx.conn()).await.unwrap();
    let occ = Occurrence {
        kind: "business_event".into(),
        key: format!("be:{eid}"),
        trigger_ref: json!({"event_id": eid, "event_type": "ticket_escalated", "object_id": ticket}),
        started_by: "trigger:business_event".into(),
    };
    let mut outcomes = vec![];
    for _ in 0..5 {
        outcomes.push(triggers::start(&mut tx, env.enforcer.policy_for(env.t), &ctx, &occ, Utc::now()).await.unwrap());
    }
    tx.commit().await.unwrap();
    record(
        "AP-003b-idempotent-redelivery",
        "five deliveries of an already-processed event are all Duplicate of the one run",
        outcomes.iter().all(|o| matches!(o, StartOutcome::Duplicate(_))) && by_wf("ticket_watch").await == 1,
        format!("{outcomes:?}"),
    );
}

#[tokio::test]
async fn ap_004_approval_step_no_self_approval() {
    let env = setup().await;
    let customer = id_of(&env, "customer", "Customer November").await;
    let wf = manual_wf(
        "gate_check",
        json!([{"name": "gate", "kind": "approval", "summary": "Confirm the synthetic follow-up"},
               {"name": "tell", "kind": "notify", "recipients": ["owner"], "message": "approved (synthetic)"}]),
    );
    let ctx = publish(&env, &wf, &olga(&[])).await;
    let r1 = created(&start_manual(&env, &ctx, "k-004a", json!({"customer": customer}), "olga").await);
    let r2 = created(&start_manual(&env, &ctx, "k-004b", json!({"customer": customer}), "olga").await);
    env.worker.run_until_idle(env.t, 5).await.unwrap();
    let a1 = steps(&env, r1).await[0].approval_id.unwrap();
    let a2 = steps(&env, r2).await[0].approval_id.unwrap();
    let mut tx = as_human(&env.db, env.t, "olga", true, &[APPROVE_CAPABILITY]).await;
    let owner = runs::decide_approval(&mut tx, a1, true, "olga", None).await;
    let _ = tx.rollback().await;
    let mut tx = as_human(&env.db, env.t, "bob", false, &[APPROVE_CAPABILITY]).await;
    let no_mfa = runs::decide_approval(&mut tx, a1, true, "bob", None).await;
    let _ = tx.rollback().await;
    let mut tx = as_human(&env.db, env.t, "bob", true, &[]).await;
    let no_cap = runs::decide_approval(&mut tx, a1, true, "bob", None).await;
    let _ = tx.rollback().await;
    let mut tx = as_human(&env.db, env.t, "bob", true, &[APPROVE_CAPABILITY]).await;
    runs::decide_approval(&mut tx, a1, true, "bob", Some("ok")).await.unwrap();
    runs::decide_approval(&mut tx, a2, false, "bob", Some("no")).await.unwrap();
    tx.commit().await.unwrap();
    env.worker.wake_waiting(env.t).await.unwrap();
    env.worker.run_until_idle(env.t, 5).await.unwrap();
    let (s1, s2) = (run(&env, r1).await.status, run(&env, r2).await.status);
    record(
        "AP-004-approval-step",
        "the owner cannot decide (DB, even with MFA + capability), nor a reviewer without MFA or capability; an approved gate continues to success, a rejected one fails the run",
        owner.is_err() && no_mfa.is_err() && no_cap.is_err() && s1 == RunStatus::Succeeded && s2 == RunStatus::Failed,
        format!("owner={owner:?} no_mfa={no_mfa:?} no_cap={no_cap:?} s1={s1:?} s2={s2:?}"),
    );
}

#[tokio::test]
async fn ap_005_kill_switch() {
    let env = setup().await;
    let customer = id_of(&env, "customer", "Customer November").await;
    let ctx = publish(
        &env,
        &manual_wf("kill_check", json!([{"name": "tell", "kind": "notify", "recipients": ["owner"], "message": "x"}])),
        &olga(&[]),
    )
    .await;
    let pending = created(&start_manual(&env, &ctx, "k-005a", json!({"customer": customer}), "olga").await);
    let mut tx = as_human(&env.db, env.t, "olga", false, &[]).await;
    let by_non_mfa = kill::set(&mut tx, "kill_check", true, "drill", "olga").await;
    let _ = tx.rollback().await;
    let mut tx = as_human(&env.db, env.t, "bob", true, &[]).await;
    kill::set(&mut tx, "kill_check", true, "synthetic drill", "bob").await.unwrap();
    tx.commit().await.unwrap();
    let blocked = start_manual(&env, &ctx, "k-005b", json!({"customer": customer}), "olga").await;
    let paused = env.worker.run_until_idle(env.t, 1).await.unwrap();
    let mut tx = as_human(&env.db, env.t, "bob", true, &[]).await;
    let release_no_cap = kill::set(&mut tx, "kill_check", false, "over", "bob").await;
    let _ = tx.rollback().await;
    let mut tx = as_human(&env.db, env.t, "bob", true, &[ADMINISTER_CAPABILITY]).await;
    kill::set(&mut tx, "kill_check", false, "drill over", "bob").await.unwrap();
    tx.commit().await.unwrap();
    env.worker.wake_waiting(env.t).await.unwrap();
    let resumed = env.worker.run_until_idle(env.t, 3).await.unwrap();
    record(
        "AP-005-kill-switch",
        "only an MFA human engages; while engaged a trigger starts no run and pending runs pause; release needs automation.administer; the run then resumes",
        by_non_mfa.is_err()
            && blocked == StartOutcome::Killed
            && matches!(paused.as_slice(), [Processed::Paused { .. }])
            && release_no_cap.is_err()
            && run(&env, pending).await.status == RunStatus::Succeeded
            && !resumed.is_empty(),
        format!("non_mfa={by_non_mfa:?} blocked={blocked:?} paused={paused:?} release={release_no_cap:?} resumed={resumed:?}"),
    );
}

#[tokio::test]
async fn ap_006_crash_recovery_and_dead_letter() {
    let env = setup().await;
    let customer = id_of(&env, "customer", "Customer November").await;
    let ctx = publish(&env, &manual_wf("crash_check", json!([lower_step()])), &olga(&[])).await;
    let r = created(&start_manual(&env, &ctx, "k-006", json!({"customer": customer}), "olga").await);
    // A worker claims the job and dies (never completes): the lease expires.
    let mut tx = as_service(&env.db, env.t).await;
    let job = queue::claim(&mut tx, "dead-worker", Duration::from_millis(300)).await.unwrap().unwrap();
    tx.commit().await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let out = env.worker.run_until_idle(env.t, 3).await.unwrap();
    let drafts = count(&env, "SELECT count(*) FROM axiom.agent_drafts WHERE tenant_id = $1").await;
    let mut tx = as_service(&env.db, env.t).await;
    let stale_complete = queue::complete(&mut tx, job.id, "dead-worker").await.unwrap();
    tx.rollback().await.unwrap();
    record(
        "AP-006a-crash-recovery",
        "an expired lease is reclaimed by another worker; the step is proposed exactly once; the dead worker can no longer complete the job",
        matches!(out.first(), Some(Processed::Waiting { .. })) && drafts == 1 && !stale_complete && job.ref_id == r,
        format!("out={out:?} drafts={drafts} stale_complete={stale_complete}"),
    );
    // Dead letter: a job whose last attempt's lease expires fails the run.
    let mut wf = manual_wf("dead_check", json!([{"name": "tell", "kind": "notify", "recipients": ["owner"], "message": "x"}]));
    wf["limits"] =
        json!({"max_concurrent_runs": 5, "max_runs_per_hour": 60, "max_attempts": 1, "retry_base_ms": 10, "run_timeout_seconds": 3600});
    let ctx = publish(&env, &wf, &olga(&[])).await;
    let r2 = created(&start_manual(&env, &ctx, "k-006b", json!({"customer": customer}), "olga").await);
    let mut tx = as_service(&env.db, env.t).await;
    let j2 = queue::claim(&mut tx, "dead-worker", Duration::from_millis(200)).await.unwrap().unwrap();
    tx.commit().await.unwrap();
    tokio::time::sleep(Duration::from_millis(400)).await;
    env.worker.run_until_idle(env.t, 2).await.unwrap();
    let rr = run(&env, r2).await;
    record(
        "AP-006b-dead-letter",
        "a run whose job exhausted its attempts is failed as dead_lettered",
        j2.ref_id == r2 && rr.status == RunStatus::Failed && rr.outcome.as_deref() == Some("dead_lettered"),
        format!("status={:?} outcome={:?}", rr.status, rr.outcome),
    );
}

#[tokio::test]
async fn ap_007_simulation_writes_nothing() {
    let env = setup().await;
    let customer = id_of(&env, "customer", "Customer November").await;
    let invoice: Uuid = sqlx::query_scalar(
        "SELECT e.id FROM axiom.entities e JOIN axiom.object_types t ON t.tenant_id = e.tenant_id AND t.id = e.object_type_id
         WHERE e.tenant_id = $1 AND t.api_name = 'invoice' ORDER BY e.id LIMIT 1",
    )
    .bind(env.t)
    .fetch_one(&env.db.admin)
    .await
    .unwrap();
    let ctx = publish(
        &env,
        &manual_wf(
            "sim_check",
            json!([{"name": "check", "kind": "branch", "condition": "inputs.customer.properties.health_score < 1000", "then": "lower", "else": "end"},
                   lower_step()]),
        ),
        &olga(&[]),
    )
    .await;
    let rows_before = count(&env, "SELECT (SELECT count(*) FROM axiom.agent_drafts WHERE tenant_id = $1) + (SELECT count(*) FROM axiom.automation_runs WHERE tenant_id = $1) + (SELECT count(*) FROM axiom.outbox_events WHERE tenant_id = $1)").await;
    let (p0, v0) = props(&env, customer).await;
    let caller = SecurityContext::new(
        subject(env.t, "olga", "ontology_admin", Classification::Confidential, false),
        env.enforcer.policy_for(env.t),
        BTreeSet::new(),
    );
    let mut tx = as_human(&env.db, env.t, "olga", false, &[]).await;
    let sim = simulate::simulate(
        &mut tx,
        env.enforcer.policy_for(env.t),
        &ctx,
        &caller,
        "manual",
        &json!({"inputs": {"customer": customer}}),
        Utc::now(),
    )
    .await
    .unwrap();
    let hidden = simulate::simulate(
        &mut tx,
        env.enforcer.policy_for(env.t),
        &ctx,
        &caller,
        "manual",
        &json!({"inputs": {"customer": invoice}}),
        Utc::now(),
    )
    .await;
    tx.rollback().await.unwrap();
    let rows_after = count(&env, "SELECT (SELECT count(*) FROM axiom.agent_drafts WHERE tenant_id = $1) + (SELECT count(*) FROM axiom.automation_runs WHERE tenant_id = $1) + (SELECT count(*) FROM axiom.outbox_events WHERE tenant_id = $1)").await;
    let (p1, v1) = props(&env, customer).await;
    let lower = sim.steps.iter().find(|s| s.name == "lower").cloned();
    record(
        "AP-007-simulation",
        "the simulation walks the branch, reports the M5 dry-run diff of the action step (health 35), writes nothing (no draft, run, outbox row, object change); a hidden or wrong-type input is NotFound",
        sim.result == "would_succeed"
            && sim.proposed_drafts == 1
            && sim.writes_performed == 0
            && lower.as_ref().is_some_and(|s| {
                s.outcome == "would_propose" && s.detail.as_ref().is_some_and(|d| d["diff"]["edits"].to_string().contains("35"))
            })
            && rows_before == rows_after
            && p0 == p1
            && v0 == v1
            && matches!(hidden, Err(StoreError::NotFound)),
        format!("sim={sim:?} rows {rows_before}->{rows_after} hidden={hidden:?}"),
    );
}

#[tokio::test]
async fn ap_008_compensation_chain() {
    let env = setup().await;
    let customer = id_of(&env, "customer", "Customer November").await;
    let ticket = id_of(&env, "support_ticket", "").await;
    let (p0, _) = props(&env, customer).await;
    let (t0, _) = props(&env, ticket).await;
    let mut wf = manual_wf(
        "comp_check",
        json!([lower_step(),
               {"name": "close", "kind": "action", "action_type": "set_ticket_status",
                "parameters": {"ticket": {"$expr": "inputs.ticket.id"}, "status": "closed"}},
               {"name": "gate", "kind": "approval", "summary": "final confirmation (synthetic)"}]),
    );
    wf["inputs"] = json!([{"name": "customer", "type": "object_ref", "object_type": "customer", "required": true},
                          {"name": "ticket", "type": "object_ref", "object_type": "support_ticket", "required": true}]);
    let ctx = publish(&env, &wf, &olga(&[])).await;
    let r = created(&start_manual(&env, &ctx, "k-008", json!({"customer": customer, "ticket": ticket}), "olga").await);
    let bob = subject(env.t, "bob", "axiom_admin", Classification::Restricted, true);
    for _ in 0..2 {
        env.worker.wake_waiting(env.t).await.unwrap();
        env.worker.run_until_idle(env.t, 5).await.unwrap();
        let s = steps(&env, r).await;
        let d = draft(&env, s.last().unwrap().draft_id.unwrap()).await;
        approve_draft(&env, &d, &bob).await.unwrap();
        env.m5.run_until_idle(env.t, 5).await.unwrap();
    }
    env.worker.wake_waiting(env.t).await.unwrap();
    env.worker.run_until_idle(env.t, 5).await.unwrap();
    let a = steps(&env, r).await.last().unwrap().approval_id.unwrap();
    let mut tx = as_human(&env.db, env.t, "bob", true, &[APPROVE_CAPABILITY]).await;
    runs::decide_approval(&mut tx, a, false, "bob", Some("roll back")).await.unwrap();
    tx.commit().await.unwrap();
    env.worker.wake_waiting(env.t).await.unwrap();
    env.worker.run_until_idle(env.t, 5).await.unwrap();
    let st = run(&env, r).await.status;
    let (p_mid, _) = props(&env, customer).await;
    let (t_mid, _) = props(&env, ticket).await;
    // The owner cannot compensate (MFA human who is not the requester only).
    let mut tx = as_human(&env.db, env.t, "olga", true, &[]).await;
    let by_owner = compensate::compensate_run(
        &mut tx,
        &env.enforcer.policy_for(env.t),
        &subject(env.t, "olga", "ontology_admin", Classification::Confidential, true),
        r,
        Utc::now(),
    )
    .await;
    let _ = tx.rollback().await;
    let mut tx = as_human(&env.db, env.t, "bob", true, &[]).await;
    let ok = compensate::compensate_run(&mut tx, &env.enforcer.policy_for(env.t), &bob, r, Utc::now()).await;
    tx.commit().await.unwrap();
    let (p1, _) = props(&env, customer).await;
    let (t1, _) = props(&env, ticket).await;
    record(
        "AP-008-compensation-chain",
        "both actions executed, then the final gate is rejected -> run compensating; the owner cannot compensate; an MFA reviewer compensates both steps newest-first through the M5 path and the original values return",
        st == RunStatus::Compensating
            && p_mid["health_score"] == json!(35)
            && t_mid["status"] == json!("closed")
            && by_owner.is_err()
            && ok.as_ref().is_ok_and(|v| v.len() == 2)
            && p1["health_score"] == p0["health_score"]
            && t1["status"] == t0["status"]
            && run(&env, r).await.status == RunStatus::Compensated,
        format!(
            "st={st:?} mid={}/{} owner={by_owner:?} ok={ok:?} after={}/{}",
            p_mid["health_score"], t_mid["status"], p1["health_score"], t1["status"]
        ),
    );
}

#[tokio::test]
async fn ap_009_limits_schedule_and_outcome_breach() {
    let env = setup().await;
    let customer = id_of(&env, "customer", "Customer November").await;
    let mut wf = manual_wf("limit_check", json!([{"name": "gate", "kind": "approval", "summary": "hold (synthetic)"}]));
    wf["limits"] =
        json!({"max_concurrent_runs": 1, "max_runs_per_hour": 2, "max_attempts": 3, "retry_base_ms": 10, "run_timeout_seconds": 3600});
    let ctx = publish(&env, &wf, &olga(&[])).await;
    let a = created(&start_manual(&env, &ctx, "k-009a", json!({"customer": customer}), "olga").await);
    let b = created(&start_manual(&env, &ctx, "k-009b", json!({"customer": customer}), "olga").await);
    let third = start_manual(&env, &ctx, "k-009c", json!({"customer": customer}), "olga").await;
    let out = env.worker.run_until_idle(env.t, 2).await.unwrap();
    let (sa, sb) = (run(&env, a).await.status, run(&env, b).await.status);
    record(
        "AP-009a-rate-and-concurrency",
        "the third start within the hour is Throttled; with max_concurrent_runs 1 the second run stays pending while the first waits",
        third == StartOutcome::Throttled
            && sa == RunStatus::WaitingForApproval
            && sb == RunStatus::Pending
            && out.iter().any(|p| matches!(p, Processed::Throttled { .. })),
        format!("third={third:?} a={sa:?} b={sb:?} out={out:?}"),
    );
    // Schedule: one run per slot however often the scheduler ticks.
    publish(
        &env,
        &json!({"schema": "axiom.workflow/v1", "id": "nightly", "name": "nightly (synthetic)", "executor_agent": AGENT,
                "max_classification": "confidential", "trigger": {"kind": "schedule", "every_seconds": 3600},
                "steps": [{"name": "tell", "kind": "notify", "recipients": ["owner"], "message": "tick"}]}),
        &olga(&[]),
    )
    .await;
    let now = Utc::now();
    let t1 = env.worker.ingest(env.t, now).await.unwrap();
    let t2 = env.worker.ingest(env.t, now).await.unwrap();
    // Outcome breach events (M6 interface): a finance-marked breach is hidden for olga.
    publish(
        &env,
        &json!({"schema": "axiom.workflow/v1", "id": "breach_watch", "name": "breach (synthetic)", "executor_agent": AGENT,
                "max_classification": "confidential", "trigger": {"kind": "outcome_breach"},
                "condition": "trigger.payload.status == 'breached'",
                "steps": [{"name": "tell", "kind": "notify", "recipients": ["owner"], "message": "breach"}]}),
        &olga(&[]),
    )
    .await;
    let mut tx = env.db.begin(&tctx(env.t, "outcomes", ActorType::Service)).await.unwrap();
    for (k, marks) in [("b1", json!([])), ("b2", json!(["finance"]))] {
        axiom_events::enqueue(
            &mut tx,
            &axiom_events::NewEvent {
                aggregate_type: "outcome".into(),
                aggregate_id: Uuid::now_v7(),
                event_type: "outcomes.outcome_breached".into(),
                payload: json!({"outcome": "renewal_rate", "status": "breached", "markings": marks, "subject_entity_id": customer}),
                idempotency_key: format!("breach-{k}"),
            },
        )
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();
    tokio::time::sleep(Duration::from_millis(2600)).await;
    env.worker.ingest(env.t, Utc::now()).await.unwrap();
    let breach_runs = count(&env, "SELECT count(*) FROM axiom.automation_runs WHERE tenant_id = $1 AND workflow_id = 'breach_watch'").await;
    record(
        "AP-009b-schedule-and-breach",
        "two scheduler ticks in one slot create one run; of two breach events only the unmarked one starts a run",
        t1.created.len() == 1 && t2.created.is_empty() && t2.duplicates == 1 && breach_runs == 1,
        format!("t1={t1:?} t2={t2:?} breach_runs={breach_runs}"),
    );
}

#[tokio::test]
async fn ap_010_rejected_draft_fails_run_and_reports() {
    let env = setup().await;
    let customer = id_of(&env, "customer", "Customer November").await;
    let ctx = publish(&env, &manual_wf("reject_check", json!([lower_step()])), &olga(&[])).await;
    let r = created(&start_manual(&env, &ctx, "k-010", json!({"customer": customer}), "olga").await);
    env.worker.run_until_idle(env.t, 3).await.unwrap();
    let d = draft(&env, steps(&env, r).await[0].draft_id.unwrap()).await;
    reject_draft(&env, &d).await;
    env.worker.wake_waiting(env.t).await.unwrap();
    env.worker.run_until_idle(env.t, 3).await.unwrap();
    let rr = run(&env, r).await;
    let ev: Value =
        sqlx::query_scalar("SELECT payload FROM axiom.outbox_events WHERE tenant_id = $1 AND event_type = 'outcomes.action_taken'")
            .bind(env.t)
            .fetch_one(&env.db.admin)
            .await
            .unwrap();
    record(
        "AP-010-rejected-draft",
        "a rejected M5 draft fails the run (nothing executed, so failed, not compensating) and reports action_taken status cancelled",
        rr.status == RunStatus::Failed && ev["status"] == "cancelled",
        format!("status={:?} ev={ev}", rr.status),
    );
}

fn denied<T: std::fmt::Debug>(r: &Result<T, sqlx::Error>) -> bool {
    matches!(r, Err(e) if e.as_database_error().and_then(|d| d.code()).as_deref() == Some("42501"))
}

/// Run raw SQL as a principal and roll back.
async fn sql_as(env: &Env, who: &str, kind: ActorType, mfa: bool, caps: &[&str], sql: &str, id: Uuid) -> Result<u64, sqlx::Error> {
    let mut p = BoundPrincipal::new(who, kind, mfa);
    for c in caps {
        p = p.with_capability(c);
    }
    let mut tx = env.db.tdb.begin_as(&tctx(env.t, who, kind), &p).await.unwrap();
    let r = sqlx::query(sqlx::AssertSqlSafe(sql.to_string())).bind(id).execute(tx.conn()).await.map(|r| r.rows_affected());
    let _ = tx.rollback().await;
    r
}

#[tokio::test]
async fn ap_011_run_starter_never_decides_their_runs_draft() {
    let env = setup().await;
    let customer = id_of(&env, "customer", "Customer November").await;
    let ctx = publish(&env, &manual_wf("starter_sod", json!([lower_step()])), &olga(&[])).await;
    // mira (MFA admin, holds the M5 reviewer grant) starts a run of olga's workflow.
    let r = created(&start_manual(&env, &ctx, "k-011", json!({"customer": customer}), "mira").await);
    let r2 = created(&start_manual(&env, &ctx, "k-011b", json!({"customer": customer}), "mira").await);
    env.worker.run_until_idle(env.t, 5).await.unwrap();
    let d = draft(&env, steps(&env, r).await[0].draft_id.unwrap()).await;
    let mira = subject(env.t, "mira", "axiom_admin", Classification::Restricted, true);
    let by_starter = approve_draft(&env, &d, &mira).await;
    let raw_reject = sql_as(
        &env,
        "mira",
        ActorType::Human,
        true,
        &[],
        "UPDATE axiom.agent_drafts SET status = 'rejected', decided_by = 'mira', decided_at = now() WHERE id = $1",
        d.id,
    )
    .await;
    let raw_changes = sql_as(
        &env,
        "mira",
        ActorType::Human,
        true,
        &[],
        "UPDATE axiom.agent_drafts SET status = 'changes_requested', decided_by = 'mira', decided_at = now() WHERE id = $1",
        d.id,
    )
    .await;
    // m8: the requester (owner) cannot edit an automation draft before it is decided.
    let owner_edit = sql_as(
        &env,
        "olga",
        ActorType::Human,
        false,
        &[],
        "UPDATE axiom.agent_drafts SET version = version + 1, parameters = parameters || '{\"new_health_score\": 1}'::jsonb WHERE id = $1",
        d.id,
    )
    .await;
    // m2: an action step cannot be marked succeeded while its draft is not executed.
    let early = sql_as(
        &env,
        AGENT,
        ActorType::Agent,
        false,
        &[],
        "UPDATE axiom.automation_run_steps SET status = 'succeeded' WHERE run_id = $1 AND kind = 'action'",
        r2,
    )
    .await;
    let bob = subject(env.t, "bob", "axiom_admin", Classification::Restricted, true);
    let by_bob = approve_draft(&env, &d, &bob).await;
    env.m5.run_until_idle(env.t, 5).await.unwrap();
    env.worker.wake_waiting(env.t).await.unwrap();
    env.worker.run_until_idle(env.t, 5).await.unwrap();
    let st = run(&env, r).await.status;
    record(
        "AP-011a-starter-sod",
        "the run's starter (an MFA reviewer) cannot approve, reject or request changes on the draft their run proposed (DB 42501); the owner cannot edit it; an action step cannot succeed before its draft executed; a different MFA human approves and the run succeeds",
        by_starter.is_err()
            && denied(&raw_reject)
            && denied(&raw_changes)
            && denied(&owner_edit)
            && denied(&early)
            && by_bob.is_ok()
            && st == RunStatus::Succeeded,
        format!(
            "starter={by_starter:?} reject={raw_reject:?} changes={raw_changes:?} edit={owner_edit:?} early={early:?} bob={by_bob:?} st={st:?}"
        ),
    );
    // m3: a run's starter is the bound principal; trigger runs only by the trigger service.
    let mut tx = as_human(&env.db, env.t, "mallory", false, &[]).await;
    let occ = Occurrence {
        kind: "manual".into(),
        key: "manual:k-011c".into(),
        trigger_ref: json!({"inputs": {"customer": customer}}),
        started_by: "olga".into(),
    };
    let spoofed = triggers::start(&mut tx, env.enforcer.policy_for(env.t), &ctx, &occ, Utc::now()).await;
    let _ = tx.rollback().await;
    let mut tx = as_human(&env.db, env.t, "mallory", false, &[]).await;
    let occ = Occurrence { started_by: "trigger:schedule".into(), key: "manual:k-011d".into(), ..occ };
    let fake_trigger = triggers::start(&mut tx, env.enforcer.policy_for(env.t), &ctx, &occ, Utc::now()).await;
    let _ = tx.rollback().await;
    // m3: approval cancel / expire only by the system, the owner, the starter or an MFA admin.
    let gate_wf = manual_wf("cancel_sod", json!([{"name": "gate", "kind": "approval", "summary": "hold (synthetic)"}]));
    let gate = publish(&env, &gate_wf, &olga(&[])).await;
    let g = created(&start_manual(&env, &gate, "k-011e", json!({"customer": customer}), "olga").await);
    env.worker.run_until_idle(env.t, 5).await.unwrap();
    let a = steps(&env, g).await[0].approval_id.unwrap();
    let cancel_sql = "UPDATE axiom.automation_approvals SET status = 'cancelled' WHERE id = $1";
    let by_other = sql_as(&env, "mallory", ActorType::Human, true, &[], cancel_sql, a).await;
    let expire_sql = "UPDATE axiom.automation_approvals SET status = 'expired' WHERE id = $1";
    let expire_by_owner = sql_as(&env, "olga", ActorType::Human, false, &[], expire_sql, a).await;
    let by_owner = sql_as(&env, "olga", ActorType::Human, false, &[], cancel_sql, a).await;
    let by_admin = sql_as(&env, "bob", ActorType::Human, true, &[ADMINISTER_CAPABILITY], cancel_sql, a).await;
    record(
        "AP-011b-starter-binding-and-cancel",
        "a human cannot start a run as someone else or as a trigger (DB 42501); a pending approval is cancelled only by the owner / starter / MFA admin / system, and expired only by the system",
        matches!(spoofed, Err(StoreError::Forbidden(_)))
            && matches!(fake_trigger, Err(StoreError::Forbidden(_)))
            && denied(&by_other)
            && denied(&expire_by_owner)
            && matches!(by_owner, Ok(1))
            && matches!(by_admin, Ok(1)),
        format!(
            "spoofed={spoofed:?} fake={fake_trigger:?} other={by_other:?} expire={expire_by_owner:?} owner={by_owner:?} admin={by_admin:?}"
        ),
    );
}

#[tokio::test]
async fn ap_012_hidden_fields_never_reach_a_reader() {
    let env = setup().await;
    let customer = id_of(&env, "customer", "Customer November").await;
    // Two certified workflows whose conditions disagree over health_score.
    let mut lo = manual_wf("leak_lo", json!([{"name": "tell", "kind": "notify", "recipients": ["owner", "initiator"], "message": "x"}]));
    lo["condition"] = json!("inputs.customer.properties.health_score < 1000");
    let mut hi = lo.clone();
    hi["id"] = json!("leak_hi");
    hi["condition"] = json!("inputs.customer.properties.health_score < 0");
    let lo = publish(&env, &lo, &olga(&[])).await;
    let hi = publish(&env, &hi, &olga(&[])).await;
    // rita reads customers with health_score redacted (role field rule); olga sees it.
    let mut p = default_policy(env.t);
    p.roles.push(RoleGrant {
        id: "redacted-reader".into(),
        role: "redacted_reader".into(),
        resource_type: "entity".into(),
        verbs: [Verb::Read, Verb::List].into_iter().collect(),
        max_classification: Classification::Confidential,
        conditions: vec![],
        fields: FieldRule::Except(["health_score".to_string()].into_iter().collect()),
    });
    let rita_s = subject(env.t, "rita", "redacted_reader", Classification::Confidential, false);
    let rita = SecurityContext::new(rita_s, Arc::new(p), BTreeSet::new());
    let owner = SecurityContext::new(
        subject(env.t, "olga", "ontology_admin", Classification::Confidential, false),
        env.enforcer.policy_for(env.t),
        BTreeSet::new(),
    );
    let inputs = json!({"inputs": {"customer": customer}});
    let mut tx = as_human(&env.db, env.t, "rita", false, &[]).await;
    let pol = env.enforcer.policy_for(env.t);
    let r_lo = simulate::simulate(&mut tx, pol.clone(), &lo, &rita, "manual", &inputs, Utc::now()).await.unwrap();
    let r_hi = simulate::simulate(&mut tx, pol.clone(), &hi, &rita, "manual", &inputs, Utc::now()).await.unwrap();
    let o_lo = simulate::simulate(&mut tx, pol.clone(), &lo, &owner, "manual", &inputs, Utc::now()).await.unwrap();
    let o_hi = simulate::simulate(&mut tx, pol.clone(), &hi, &owner, "manual", &inputs, Utc::now()).await.unwrap();
    tx.rollback().await.unwrap();
    let strip = |s: &simulate::Simulation| (s.condition_holds, s.steps.clone(), s.result.clone(), s.proposed_drafts, s.withheld.clone());
    record(
        "AP-012a-simulation-withholds",
        "for a reader with the field redacted, simulations of workflows whose conditions differ on that field are indistinguishable (result withheld, no condition, no steps); the owner sees condition true / false",
        strip(&r_lo) == strip(&r_hi)
            && r_lo.result == "withheld"
            && r_lo.condition_holds.is_none()
            && r_lo.steps.is_empty()
            && o_lo.condition_holds == Some(true)
            && o_hi.condition_holds == Some(false)
            && o_hi.result == "condition_false",
        format!("r_lo={r_lo:?} r_hi={r_hi:?} o_lo={o_lo:?} o_hi={o_hi:?}"),
    );
    // Manual starts: the same outcome whatever the condition says; the coverage is recorded.
    let s_lo = start_as(&env, &lo, "rita", "manual:k-012a", &rita, json!({"customer": customer})).await;
    let s_hi = start_as(&env, &hi, "rita", "manual:k-012b", &rita, json!({"customer": customer})).await;
    let s_own = start_as(&env, &hi, "olga", "manual:k-012c", &owner, json!({"customer": customer})).await;
    let again = start_as(&env, &hi, "olga", "manual:k-012c", &owner, json!({"customer": customer})).await;
    let reused = start_as(&env, &hi, "olga", "manual:k-012c", &owner, json!({"customer": customer, "note": "other body"})).await;
    let (id_lo, id_hi, id_own) = (created(&s_lo), created(&s_hi), created(&s_own));
    env.worker.run_until_idle(env.t, 10).await.unwrap();
    let (rl, rh, ro) = (run(&env, id_lo).await, run(&env, id_hi).await, run(&env, id_own).await);
    let rita_notes = count(&env, "SELECT count(*) FROM axiom.automation_notifications WHERE tenant_id = $1 AND recipient = 'rita'").await;
    record(
        "AP-012b-start-is-uniform",
        "both starts are Created whatever the condition; rita's view did not cover the principal's (recorded), olga's did; the worker evaluates the condition (succeeded vs cancelled:condition_false); rita gets no notification; same key + same body = Duplicate, different body = KeyReused",
        rl.condition_deferred
            && !rl.starter_view_covers
            && !rh.starter_view_covers
            && ro.starter_view_covers
            && rl.status == RunStatus::Succeeded
            && rh.status == RunStatus::Cancelled
            && rh.outcome.as_deref() == Some("condition_false")
            && rita_notes == 0
            && again == StartOutcome::Duplicate(id_own)
            && reused == StartOutcome::KeyReused(id_own),
        format!(
            "lo={:?}/{} hi={:?}/{:?}/{} own={} notes={rita_notes} again={again:?} reused={reused:?}",
            rl.status, rl.starter_view_covers, rh.status, rh.outcome, rh.starter_view_covers, ro.starter_view_covers
        ),
    );
}

async fn load_ctx(env: &Env, wf: &str) -> RunContext {
    let mut tx = as_service(&env.db, env.t).await;
    let v = definitions::published(&mut tx, wf).await.unwrap().unwrap();
    let c = RunContext::load(&mut tx, v).await.unwrap();
    tx.rollback().await.unwrap();
    c
}

async fn start_as(env: &Env, ctx: &RunContext, who: &str, key: &str, sec: &SecurityContext, inputs: Value) -> StartOutcome {
    let mut tx = as_human(&env.db, env.t, who, false, &[]).await;
    let occ = Occurrence { kind: "manual".into(), key: key.into(), trigger_ref: json!({"inputs": inputs}), started_by: who.into() };
    let o = triggers::start_manual(&mut tx, env.enforcer.policy_for(env.t), ctx, &occ, sec, Utc::now()).await.unwrap();
    tx.commit().await.unwrap();
    o
}

async fn backdate_attestation(env: &Env, wf: &str, hours: i64) {
    let mut c = env.db.admin.begin().await.unwrap();
    sqlx::query("SET LOCAL session_replication_role = replica").execute(&mut *c).await.unwrap();
    let sql = "UPDATE axiom.automation_owner_attestations SET attested_at = now() - make_interval(hours => $2)
               WHERE tenant_id = $1 AND workflow_id = $3";
    sqlx::query(sql).bind(env.t).bind(i32::try_from(hours).unwrap()).bind(wf).execute(&mut *c).await.unwrap();
    c.commit().await.unwrap();
}

#[tokio::test]
async fn ap_013_owner_authority_must_stay_fresh() {
    let env = setup().await;
    let customer = id_of(&env, "customer", "Customer November").await;
    let wf = manual_wf("fresh_check", json!([{"name": "gate", "kind": "approval", "summary": "hold (synthetic)"}]));
    let ctx = publish(&env, &wf, &olga(&[])).await;
    let r1 = created(&start_manual(&env, &ctx, "k-013a", json!({"customer": customer}), "olga").await);
    env.worker.run_until_idle(env.t, 5).await.unwrap();
    // The attestation passes its maximum age: no new run; the in-flight run pauses.
    backdate_attestation(&env, "fresh_check", 25).await;
    let ctx = load_ctx(&env, "fresh_check").await;
    let expired = start_manual(&env, &ctx, "k-013b", json!({"customer": customer}), "olga").await;
    env.worker.wake_waiting(env.t).await.unwrap();
    let paused = env.worker.run_until_idle(env.t, 1).await.unwrap();
    let marker = run(&env, r1).await.outcome;
    // Only the owner refreshes, and only with MFA.
    let mut tx = as_human(&env.db, env.t, "olga", false, &[]).await;
    let no_mfa = definitions::attest(&mut tx, "fresh_check", &olga(&[])).await;
    let _ = tx.rollback().await;
    let mut tx = as_human(&env.db, env.t, "bob", true, &[]).await;
    let mut b = olga(&[]);
    b.id = "bob".into();
    let foreign = definitions::attest(&mut tx, "fresh_check", &b).await;
    let _ = tx.rollback().await;
    let raw_foreign = sql_as(
        &env,
        "bob",
        ActorType::Human,
        true,
        &[],
        "UPDATE axiom.automation_owner_attestations SET attested_at = now() WHERE workflow_id = 'fresh_check' AND $1 IS NOT NULL",
        Uuid::nil(),
    )
    .await;
    let mut tx = as_human(&env.db, env.t, "olga", true, &[]).await;
    let refreshed = definitions::attest(&mut tx, "fresh_check", &olga(&[])).await;
    tx.commit().await.unwrap();
    env.worker.wake_waiting(env.t).await.unwrap();
    env.worker.run_until_idle(env.t, 1).await.unwrap();
    let resumed = run(&env, r1).await;
    record(
        "AP-013a-attestation-max-age",
        "after 24 h without re-attestation no run starts (OwnerStale) and the in-flight run pauses with outcome paused:owner_attestation_expired; refresh needs the owner with MFA (DB 42501 otherwise); after it the run resumes",
        expired == StartOutcome::OwnerStale(OwnerState::Expired)
            && matches!(paused.as_slice(), [Processed::Paused { .. }])
            && marker.as_deref() == Some("paused:owner_attestation_expired")
            && matches!(no_mfa, Err(StoreError::Forbidden(_)))
            && matches!(foreign, Err(StoreError::Forbidden(_)))
            && denied(&raw_foreign)
            && refreshed.is_ok()
            && resumed.outcome.is_none()
            && resumed.status == RunStatus::WaitingForApproval,
        format!(
            "expired={expired:?} paused={paused:?} marker={marker:?} no_mfa={no_mfa:?} foreign={foreign:?} raw={raw_foreign:?} refreshed={refreshed:?} resumed={:?}/{:?}",
            resumed.status, resumed.outcome
        ),
    );
    // A session revocation recorded for the owner after the attestation stops the workflow too.
    let revoke = "SELECT axiom.record_session_revocation('https://idp.example.test/realms/axiom', NULL, 'olga', 'logout-ap013',
                  clock_timestamp(), 3600)";
    sqlx::query(revoke).execute(&env.db.admin).await.unwrap();
    let ctx = load_ctx(&env, "fresh_check").await;
    let revoked = start_manual(&env, &ctx, "k-013c", json!({"customer": customer}), "olga").await;
    env.worker.wake_waiting(env.t).await.unwrap();
    env.worker.run_until_idle(env.t, 1).await.unwrap();
    let marker2 = run(&env, r1).await.outcome;
    let mut tx = as_human(&env.db, env.t, "olga", true, &[]).await;
    definitions::attest(&mut tx, "fresh_check", &olga(&[])).await.unwrap();
    tx.commit().await.unwrap();
    let ctx = load_ctx(&env, "fresh_check").await;
    let again = start_manual(&env, &ctx, "k-013d", json!({"customer": customer}), "olga").await;
    let suppressed = count(
        &env,
        "SELECT count(*) FROM axiom.audit_events WHERE tenant_id = $1 AND action = 'trigger_suppressed' AND decision_policy LIKE 'automation:owner_%'",
    )
    .await;
    record(
        "AP-013b-owner-revocation",
        "a session revocation of the owner after the attestation: no run starts (OwnerStale Revoked), in-flight runs pause (paused:owner_session_revoked), audited; a fresh attestation resumes",
        revoked == StartOutcome::OwnerStale(OwnerState::Revoked)
            && marker2.as_deref() == Some("paused:owner_session_revoked")
            && matches!(again, StartOutcome::Created(_))
            && suppressed >= 2,
        format!("revoked={revoked:?} marker={marker2:?} again={again:?} suppressed={suppressed}"),
    );
}
