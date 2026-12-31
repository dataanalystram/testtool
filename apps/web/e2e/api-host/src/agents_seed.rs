//! CI-only synthetic ontology + agent draft for the frontend e2e suite, written through PUBLIC store and
//! runtime APIs only (no route, no product code change, no model call):
//!
//! 1. the synthetic demo dataset via `axiom_ontology_store_pg::usecase::seed` (the same data the
//!    local-profile `POST /v1/demo/synthetic-dataset` route writes; a later call answers "already loaded");
//! 2. the tenant policy: `default_policy` plus `axiom_agents::policy::agent_grants` for the e2e roles
//!    (ontology admins use agents; analysts read agents and their own drafts; reviewers and agent
//!    administrators are `axiom_admin` with MFA, which no CI browser session has) and the agent's
//!    least-privilege profile, installed with `Enforcer::bootstrap_policy` before the API starts;
//! 3. a synthetic agent registered with `registry::register`, one run for the e2e admin, and ONE draft
//!    produced exactly as the agent worker does after a model turn: `exec::dry_run` under the agent
//!    session, then `store::insert_draft` in a transaction bound to the agent principal. The scripted
//!    proposal (open an exposure review on Customer November, health 42 -> 35) stands in for the model.
//!
//! The draft's requester is the e2e admin (Keycloak subject passed in `AXIOM_E2E_ADMIN_SUB`), so the UI
//! can show the requester's edit and the server's refusal of a self-approval without MFA. The analyst and
//! the restricted user are neither requester nor reviewer: the draft is never listed for them.
use std::collections::BTreeSet;

use axiom_agents::definition::{AgentDefinition, AgentMode, Budgets, HumanSnapshot, session};
use axiom_agents::executor::required_authz;
use axiom_agents::policy::agent_grants;
use axiom_agents::tools::{ONTOLOGY_GET, ONTOLOGY_SEARCH, PROPOSE_ACTION, ToolRegistry};
use axiom_agents_store_pg::exec::{dry_run, published};
use axiom_agents_store_pg::registry;
use axiom_agents_store_pg::store::{self, NewDraft};
use axiom_agents_store_pg::worker::class_str;
use axiom_authorization::{Classification, Enforcer, default_policy};
use axiom_tenancy::{ActorType, BoundPrincipal, TenantContext, TenantDb, TenantId};
use chrono::Utc;
use serde_json::{Map, Value, json};
use uuid::Uuid;

pub const AGENT_ID: &str = "exposure-reviewer";
const SEEDER: &str = "e2e-synthetic-seed";

fn e<E: std::fmt::Display>(x: E) -> String {
    x.to_string()
}

fn ctx(tenant: Uuid, actor: &str, kind: ActorType) -> TenantContext {
    TenantContext::new(TenantId::from_uuid(tenant), actor, kind, "e2e-agents-seed")
}

fn definition() -> AgentDefinition {
    AgentDefinition {
        agent_id: AGENT_ID.into(),
        display_name: "Exposure reviewer (synthetic)".into(),
        description: "CI-only synthetic agent; its proposal is scripted, no model is called.".into(),
        objective: "Find synthetic customers with financial exposure and propose an exposure review.".into(),
        purpose: "exposure_review".into(),
        allowed_tools: [ONTOLOGY_SEARCH, ONTOLOGY_GET, PROPOSE_ACTION].iter().map(|s| s.to_string()).collect(),
        allowed_actions: ["open_exposure_review".to_string()].into_iter().collect(),
        markings_ceiling: ["finance".to_string()].into_iter().collect(),
        max_classification: Classification::Confidential,
        model_preference: vec!["no-model-scripted-e2e".into()],
        budgets: Budgets::default(),
        mode: AgentMode::ApprovalRequired,
    }
}

/// Seed everything above for `tenant`. `requester` is the e2e admin's Keycloak subject.
pub async fn seed(tdb: &TenantDb, enforcer: &Enforcer, tenant: Uuid, requester: &str) -> Result<String, String> {
    // 1. Synthetic dataset (publishes the demo ontology with the `open_exposure_review` action type).
    let mut tx = tdb.begin_as(&ctx(tenant, SEEDER, ActorType::Service), &BoundPrincipal::new(SEEDER, ActorType::Service, false)).await.map_err(e)?;
    let report = axiom_ontology_store_pg::usecase::seed(tx.conn(), SEEDER).await.map_err(e)?;
    tx.commit().await.map_err(e)?;

    // 2. Agent definition + least-privilege needs from the published action types.
    let def = definition();
    def.validate(&ToolRegistry::builtin().names()).map_err(e)?;
    let human = HumanSnapshot {
        id: requester.to_string(),
        roles: ["ontology_admin".to_string(), "analyst".to_string()].into_iter().collect(),
        clearance: Classification::Confidential,
        markings: ["finance".to_string()].into_iter().collect(),
        groups: ["account_managers".to_string()].into_iter().collect(),
    };
    let mut tx = tdb.begin_as(&ctx(tenant, requester, ActorType::Human), &BoundPrincipal::new(requester, ActorType::Human, false)).await.map_err(e)?;
    let (_, onto) = published(&mut tx).await.map_err(e)?;
    let needs = required_authz(&onto, &def.allowed_actions).map_err(e)?;
    let stored = registry::register(&mut tx, &def, &needs, requester).await.map_err(e)?;
    let run = store::create_run(&mut tx, AGENT_ID, stored.version, &human, "Review synthetic customers with overdue exposure (scripted e2e run).")
        .await
        .map_err(e)?;
    // The customer, not the organisation of the same name.
    let customer: Uuid = sqlx::query_scalar(
        "SELECT e.id FROM axiom.entities e JOIN axiom.object_types t ON t.tenant_id = e.tenant_id AND t.id = e.object_type_id
         WHERE t.api_name = 'customer' AND e.properties->>'name' = 'Customer November (synthetic)' AND e.valid_to IS NULL LIMIT 1",
    )
        .fetch_one(tx.conn())
        .await
        .map_err(e)?;
    tx.commit().await.map_err(e)?;

    // 3. Tenant policy with the agent grants and the agent profile.
    let mut policy = default_policy(tenant);
    let mut extra = agent_grants("ontology_admin", "axiom_admin", "axiom_admin", &[ONTOLOGY_SEARCH, ONTOLOGY_GET, PROPOSE_ACTION]);
    extra.extend(
        agent_grants("analyst", "axiom_admin", "axiom_admin", &[])
            .into_iter()
            .filter(|g| g.role == "analyst" && !g.id.ends_with("-execute")),
    );
    let have: BTreeSet<String> = policy.roles.iter().map(|g| g.id.clone()).collect();
    policy.roles.extend(extra.into_iter().filter(|g| !have.contains(&g.id)));
    policy.agents.insert(AGENT_ID.into(), def.profile(&needs, false));
    enforcer.bootstrap_policy(policy).map_err(e)?;

    // 4. The draft, as the worker writes it: dry run under the agent session, insert bound to the agent.
    let now = Utc::now();
    let subject = session(&def, &needs, tenant, run, &human, now).subject(now).map_err(e)?;
    let policy = enforcer.policy_for(tenant);
    let mut params = Map::new();
    params.insert("customer".into(), Value::String(customer.to_string()));
    params.insert("new_health_score".into(), json!(35));
    params.insert("reason".into(), Value::String("Overdue invoices on an at-risk contract (synthetic)".into()));
    let mut tx = tdb.begin_as(&ctx(tenant, AGENT_ID, ActorType::Agent), &BoundPrincipal::new(AGENT_ID, ActorType::Agent, false)).await.map_err(e)?;
    let dr = dry_run(&mut tx, &policy, &subject, &human, "open_exposure_review", &params, now).await.map_err(e)?;
    let nd = NewDraft {
        run_id: run,
        agent_id: AGENT_ID.into(),
        requested_by: requester.to_string(),
        proposal_index: 0,
        action_type: "open_exposure_review".into(),
        parameters: Value::Object(params),
        rationale: "Customer November has overdue invoices on a contract whose delivery is at risk; an exposure review lowers the health score for follow-up (scripted synthetic proposal)."
            .into(),
        diff: dr.plan.diff(),
        touched: dr.touched.clone(),
        classification: class_str(dr.classification),
        markings: dr.markings.clone(),
        risk_class: dr.risk_class.to_string(),
    };
    let draft = store::insert_draft(&mut tx, &nd).await.map_err(e)?;
    tx.commit().await.map_err(e)?;
    Ok(format!(
        "agents seed: dataset objects={} already_seeded={}; agent {AGENT_ID} v{}; run {run}; draft {draft} ({} edits, risk {})",
        report.objects,
        report.already_seeded,
        stored.version,
        dr.plan.edits.len(),
        dr.risk_class
    ))
}
