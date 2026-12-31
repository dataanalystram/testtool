//! M0.3 durable agent policy profiles (migration 20261231000010) and permit-ledger retention purge
//! (migration 20261231000011) against REAL PostgreSQL (testkit database, migrations applied as
//! axiom_migrator, runtime as axiom_app). A "restart" is a brand-new `Enforcer` with an empty
//! in-memory policy. Synthetic principals only.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use axiom_authorization::durable::{PERMIT_PURGE_CAPABILITY, purge_permit_redemptions, run_permit_purge};
use axiom_authorization::profiles::{
    AGENT_PROFILE_CAPABILITY, AGENT_SUSPEND_CAPABILITY, ProfileStoreError, load_agent_profile, load_agent_profiles, put_agent_profile,
    set_agent_suspended,
};
use axiom_authorization::*;
use axiom_evidence::Evidence;
use axiom_tenancy::{ActorType, BoundPrincipal, TenantContext, TenantId, TenantTx};
use axiom_testkit::TestDb;
use chrono::{Duration, Utc};
use uuid::Uuid;

const SUITE: &str = "authz-m03-durable";
const CONTROLS: &[&str] =
    &["DIRECTIVE-M0.3-AUTHZ", "SOC2-CC6.1", "SOC2-CC6.2", "SOC2-CC7.2", "ISO27001-A.5.15", "ISO27001-A.8.10", "OWASP-A01"];

fn record(id: &str, expected: &str, ok: bool, actual: String) {
    Evidence::new(SUITE, id).controls(CONTROLS).expected(expected).outcome(ok, actual.clone());
    assert!(ok, "{id}: expected {expected}; actual {actual}");
}

async fn begin(db: &TestDb, tenant: Uuid, id: &str, kind: ActorType, mfa: bool, caps: &[&str]) -> TenantTx {
    let ctx = TenantContext::new(TenantId::from_uuid(tenant), id, kind, format!("m03-{}", Uuid::new_v4().simple()));
    let mut p = BoundPrincipal::new(id, kind, mfa);
    for c in caps {
        p = p.with_capability(c);
    }
    db.tdb.begin_as(&ctx, &p).await.expect("tenant-bound transaction")
}

fn profile(agent: &str, mode: ExecutionMode) -> AgentProfile {
    AgentProfile {
        agent_id: agent.into(),
        allowed_tools: ["ontology.search".to_string()].into_iter().collect(),
        allowed_actions: [("entity".to_string(), Verb::Read), ("tool:ontology.search".to_string(), Verb::Read)].into_iter().collect(),
        max_classification: Classification::Internal,
        mode,
        suspended: false,
    }
}

fn agent_subject(tenant: Uuid, agent: &str) -> Subject {
    Subject {
        tenant_id: tenant,
        id: agent.into(),
        kind: SubjectKind::Agent,
        roles: ["analyst".to_string()].into_iter().collect(),
        attributes: BTreeMap::new(),
        clearance: Classification::Confidential,
        mfa: false,
        agent_id: Some(agent.into()),
        on_behalf_of: None,
    }
}

fn entity(tenant: Uuid) -> Resource {
    Resource {
        tenant_id: tenant,
        resource_type: "entity".into(),
        id: Some("e1".into()),
        owner: None,
        classification: Classification::Internal,
        attributes: BTreeMap::new(),
        fields: BTreeSet::new(),
    }
}

fn ctx() -> RequestContext {
    RequestContext { now: Utc::now(), channel: Channel::Rest, approval_ref: None }
}

fn code(e: &sqlx::Error) -> String {
    e.as_database_error().and_then(|d| d.code()).map(|c| c.to_string()).unwrap_or_default()
}

#[tokio::test]
async fn agent_profiles_are_durable_and_written_only_by_authorised_principals() {
    let db = TestDb::create().await;
    let alpha = db.provision_tenant("alpha").await;
    let beta = db.provision_tenant("beta").await;
    const AG: &str = "agent.triage";

    // PRF-001: an MFA human with the capability creates a profile; a fresh enforcer (restart)
    // hydrates it and the central policy then decides with it.
    let mut tx = begin(&db, alpha, "ada", ActorType::Human, true, &[AGENT_PROFILE_CAPABILITY]).await;
    let v1 = put_agent_profile(&mut tx, &profile(AG, ExecutionMode::ReadOnly), None).await;
    tx.commit().await.unwrap();
    let restarted = Enforcer::new();
    let before =
        authorize(&restarted.policy_for(alpha), &agent_subject(alpha, AG), &Action::new(Verb::Read, "entity"), &entity(alpha), &ctx());
    let mut tx = begin(&db, alpha, "api", ActorType::Service, false, &[]).await;
    let hv = restarted.hydrate_agent_profiles(&mut tx).await;
    tx.rollback().await.unwrap();
    let p = restarted.policy_for(alpha);
    let read = authorize(&p, &agent_subject(alpha, AG), &Action::new(Verb::Read, "entity"), &entity(alpha), &ctx());
    let write = authorize(&p, &agent_subject(alpha, AG), &Action::new(Verb::Update, "entity"), &entity(alpha), &ctx());
    let ok = v1 == Ok(1) && before.reason == Reason::AgentUnknown && hv.is_ok() && read.allowed && !write.allowed && p.agents.len() == 1;
    record(
        "PRF-001-durable-profile-hydrated-after-restart",
        "MFA human + capability creates v1; a new enforcer denies the unknown agent, then after hydrate allows read and denies write",
        ok,
        format!("v1={v1:?} before={:?} hydrate={hv:?} read={:?} write={:?}", before.reason, read.reason, write.reason),
    );

    // PRF-002: the kill switch survives a restart. An automated detector (workload) with only
    // the suspend capability pulls it; a new enforcer sees the agent suspended. Resuming needs an
    // MFA human with the profile capability.
    let mut tx = begin(&db, alpha, "job:detector", ActorType::Workload, false, &[AGENT_SUSPEND_CAPABILITY]).await;
    let sv = set_agent_suspended(&mut tx, AG, true).await;
    tx.commit().await.unwrap();
    let mut tx = begin(&db, alpha, "job:detector", ActorType::Workload, false, &[AGENT_SUSPEND_CAPABILITY]).await;
    let resume_by_job = set_agent_suspended(&mut tx, AG, false).await;
    tx.rollback().await.unwrap();
    let mut tx = begin(&db, alpha, "ada", ActorType::Human, false, &[AGENT_PROFILE_CAPABILITY]).await;
    let resume_no_mfa = set_agent_suspended(&mut tx, AG, false).await;
    tx.rollback().await.unwrap();
    let restarted2 = Enforcer::new();
    let mut tx = begin(&db, alpha, "api", ActorType::Service, false, &[]).await;
    restarted2.hydrate_agent_profiles(&mut tx).await.unwrap();
    let stored = load_agent_profile(&mut tx, AG).await.unwrap().unwrap();
    tx.rollback().await.unwrap();
    let killed =
        authorize(&restarted2.policy_for(alpha), &agent_subject(alpha, AG), &Action::new(Verb::Read, "entity"), &entity(alpha), &ctx());
    let ok = sv == Ok(2)
        && resume_by_job == Err(ProfileStoreError::Forbidden)
        && resume_no_mfa == Err(ProfileStoreError::Forbidden)
        && stored.profile.suspended
        && stored.updated_by == "job:detector"
        && killed.reason == Reason::AgentSuspended;
    record(
        "PRF-002-kill-switch-survives-restart",
        "workload with suspend capability suspends (v2); it cannot resume, nor can a non-MFA human; a restarted enforcer denies with agent_suspended",
        ok,
        format!("suspend={sv:?} resume_job={resume_by_job:?} resume_no_mfa={resume_no_mfa:?} stored={stored:?} killed={:?}", killed.reason),
    );

    // PRF-003: refusals. No MFA, no capability, a non-human, a stale version, malformed entries,
    // and direct table writes by the runtime role are all refused by the database.
    let attempt = |id: &'static str, kind: ActorType, mfa: bool, caps: &'static [&'static str], p: AgentProfile, ver: Option<i64>| {
        let db = &db;
        async move {
            let mut tx = begin(db, alpha, id, kind, mfa, caps).await;
            let r = put_agent_profile(&mut tx, &p, ver).await;
            tx.rollback().await.unwrap();
            r
        }
    };
    let caps: &'static [&'static str] = &[AGENT_PROFILE_CAPABILITY];
    let no_mfa = attempt("ada", ActorType::Human, false, caps, profile("agent.x", ExecutionMode::ReadOnly), None).await;
    let no_cap = attempt("ada", ActorType::Human, true, &[], profile("agent.x", ExecutionMode::ReadOnly), None).await;
    let agent_writer = attempt("agent.triage", ActorType::Agent, true, caps, profile("agent.x", ExecutionMode::Delegated), None).await;
    let stale = attempt("ada", ActorType::Human, true, caps, profile(AG, ExecutionMode::Delegated), Some(1)).await;
    let dup_create = attempt("ada", ActorType::Human, true, caps, profile(AG, ExecutionMode::Delegated), None).await;
    let mut bad_tool = profile("agent.y", ExecutionMode::ReadOnly);
    bad_tool.allowed_tools.insert("Bad Tool;drop".into());
    let bad_tool = attempt("ada", ActorType::Human, true, caps, bad_tool, None).await;
    let mut bad_action = profile("agent.y", ExecutionMode::ReadOnly);
    bad_action.allowed_actions.insert(("entity:x,y".into(), Verb::Read));
    let bad_action = attempt("ada", ActorType::Human, true, caps, bad_action, None).await;
    let mut tx = begin(&db, alpha, "ada", ActorType::Human, true, caps).await;
    let direct_insert = sqlx::query(
        "INSERT INTO axiom.agent_policy_profiles (agent_id, version, allowed_actions, max_classification, mode, updated_by)
         VALUES ('agent.z', 1, '[]', 'restricted', 'delegated', 'ada')",
    )
    .execute(tx.conn())
    .await;
    tx.rollback().await.unwrap();
    let mut tx = begin(&db, alpha, "ada", ActorType::Human, true, caps).await;
    let direct_update = sqlx::query("UPDATE axiom.agent_policy_profiles SET suspended = false").execute(tx.conn()).await;
    tx.rollback().await.unwrap();
    let ok = no_mfa == Err(ProfileStoreError::Forbidden)
        && no_cap == Err(ProfileStoreError::Forbidden)
        && agent_writer == Err(ProfileStoreError::Forbidden)
        && stale == Err(ProfileStoreError::Conflict)
        && dup_create == Err(ProfileStoreError::Conflict)
        && matches!(bad_tool, Err(ProfileStoreError::Invalid(_)))
        && matches!(bad_action, Err(ProfileStoreError::Invalid(_)))
        && direct_insert.as_ref().err().map(code).as_deref() == Some("42501")
        && direct_update.as_ref().err().map(code).as_deref() == Some("42501");
    record(
        "PRF-003-writes-only-by-mfa-human-with-capability",
        "no MFA / no capability / agent writer -> forbidden; stale or duplicate create -> conflict; malformed tool/action -> invalid; runtime INSERT/UPDATE -> 42501",
        ok,
        format!(
            "no_mfa={no_mfa:?} no_cap={no_cap:?} agent={agent_writer:?} stale={stale:?} dup={dup_create:?} bad_tool={bad_tool:?} bad_action={bad_action:?} insert={:?} update={:?}",
            direct_insert.err().map(|e| code(&e)),
            direct_update.err().map(|e| code(&e))
        ),
    );

    // PRF-004: a replace bumps the version and keeps the suspension; history is append-only
    // (even for the superuser) and every row is tenant-scoped (RLS).
    let mut tx = begin(&db, alpha, "ada", ActorType::Human, true, caps).await;
    let v3 = put_agent_profile(&mut tx, &profile(AG, ExecutionMode::Delegated), Some(2)).await;
    let after = load_agent_profile(&mut tx, AG).await.unwrap().unwrap();
    let history: i64 = sqlx::query_scalar("SELECT count(*) FROM axiom.agent_policy_profile_history WHERE agent_id = $1")
        .bind(AG)
        .fetch_one(tx.conn())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let tamper = sqlx::query("UPDATE axiom.agent_policy_profile_history SET mode = 'delegated'").execute(&db.admin).await;
    let delete = sqlx::query("DELETE FROM axiom.agent_policy_profiles").execute(&db.admin).await;
    let mut tx = begin(&db, beta, "bea", ActorType::Human, true, caps).await;
    let beta_rows = load_agent_profiles(&mut tx).await.unwrap();
    let beta_suspend = set_agent_suspended(&mut tx, AG, true).await;
    tx.rollback().await.unwrap();
    let ok = v3 == Ok(3)
        && after.profile.suspended
        && after.profile.mode == ExecutionMode::Delegated
        && history == 3
        && tamper.as_ref().err().map(code).as_deref() == Some("42501")
        && delete.as_ref().err().map(code).as_deref() == Some("42501")
        && beta_rows.is_empty()
        && beta_suspend == Err(ProfileStoreError::NotFound);
    record(
        "PRF-004-versioned-history-and-tenant-isolation",
        "replace -> v3, suspension kept; 3 history rows; history UPDATE and profile DELETE refused even for the superuser; tenant beta sees and touches nothing",
        ok,
        format!(
            "v3={v3:?} after={after:?} history={history} tamper={:?} delete={:?} beta_rows={} beta_suspend={beta_suspend:?}",
            tamper.err().map(|e| code(&e)),
            delete.err().map(|e| code(&e)),
            beta_rows.len()
        ),
    );
}

#[tokio::test]
async fn permit_ledger_retention_purge() {
    let db = TestDb::create().await;
    let alpha = db.provision_tenant("alpha").await;
    let beta = db.provision_tenant("beta").await;
    // Synthetic aged ledger rows (inserted as the test superuser; the runtime cannot insert).
    let insert = |tenant: Uuid, expired_ago: Duration| {
        let db = &db;
        async move {
            let id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO axiom.permit_redemptions (tenant_id, permit_id, principal_id, verb, resource_type, expires_at, redeemed_at)
                 VALUES ($1, $2, 'alice', 'read', 'entity', $3, $3 - interval '1 minute')",
            )
            .bind(tenant)
            .bind(id)
            .bind(Utc::now() - expired_ago)
            .execute(&db.admin)
            .await
            .unwrap();
            id
        }
    };
    let old_a = insert(alpha, Duration::days(40)).await;
    let mid_a = insert(alpha, Duration::days(2)).await;
    let recent_a = insert(alpha, Duration::hours(2)).await;
    let live_a = insert(alpha, -Duration::minutes(1)).await;
    let old_b = insert(beta, Duration::days(40)).await;
    let exists = |id: Uuid| {
        let db = &db;
        async move {
            sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT 1 FROM axiom.permit_redemptions WHERE permit_id = $1)")
                .bind(id)
                .fetch_one(&db.admin)
                .await
                .unwrap()
        }
    };

    // PUR-001: the scheduled job (alpha only, 30-day retention) removes only alpha's 40-day-old row.
    let report = run_permit_purge(&db.tdb, &[TenantId::from_uuid(alpha)], Duration::days(30)).await;
    let ok = report.purged == vec![(TenantId::from_uuid(alpha), 1)]
        && report.failed.is_empty()
        && !exists(old_a).await
        && exists(mid_a).await
        && exists(recent_a).await
        && exists(live_a).await
        && exists(old_b).await;
    record(
        "PUR-001-scheduled-purge-30-days",
        "job purges alpha's row expired 40 days ago only; newer alpha rows and beta's row stay",
        ok,
        format!("report={report:?}"),
    );

    // PUR-002: the retention floor and the capability are enforced by the database.
    let job = |caps: &'static [&'static str]| begin(&db, alpha, "job:permit-purge", ActorType::System, false, caps);
    let mut tx = job(&[PERMIT_PURGE_CAPABILITY]).await;
    let below_floor = purge_permit_redemptions(&mut tx, Duration::hours(1)).await;
    tx.rollback().await.unwrap();
    let mut tx = job(&[]).await;
    let no_cap = purge_permit_redemptions(&mut tx, Duration::days(30)).await;
    tx.rollback().await.unwrap();
    let mut tx = job(&[PERMIT_PURGE_CAPABILITY]).await;
    let floor = purge_permit_redemptions(&mut tx, Duration::days(1)).await;
    tx.commit().await.unwrap();
    let mut tx = job(&[PERMIT_PURGE_CAPABILITY]).await;
    let runtime_delete = sqlx::query("DELETE FROM axiom.permit_redemptions").execute(tx.conn()).await;
    tx.rollback().await.unwrap();
    let su_recent = sqlx::query("DELETE FROM axiom.permit_redemptions WHERE permit_id = $1").bind(recent_a).execute(&db.admin).await;
    let su_live = sqlx::query("DELETE FROM axiom.permit_redemptions WHERE permit_id = $1").bind(live_a).execute(&db.admin).await;
    let ok = below_floor.is_err()
        && no_cap.is_err()
        && floor == Ok(1)
        && !exists(mid_a).await
        && exists(recent_a).await
        && exists(live_a).await
        && runtime_delete.as_ref().err().map(code).as_deref() == Some("42501")
        && su_recent.as_ref().err().map(code).as_deref() == Some("42501")
        && su_live.as_ref().err().map(code).as_deref() == Some("42501");
    record(
        "PUR-002-retention-floor-and-capability",
        "retention < 1 day refused; no capability refused; 1-day purge removes the 2-day-old row; runtime DELETE 42501; even the superuser cannot delete rows expired < 1 day ago or unexpired",
        ok,
        format!(
            "below_floor={below_floor:?} no_cap={no_cap:?} floor={floor:?} runtime_delete={:?} su_recent={:?} su_live={:?}",
            runtime_delete.err().map(|e| code(&e)),
            su_recent.err().map(|e| code(&e)),
            su_live.err().map(|e| code(&e))
        ),
    );
}
