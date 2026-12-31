//! M0.2 durable permit ledger + approval store against REAL PostgreSQL (testkit database,
//! migrations applied as axiom_migrator, runtime as axiom_app). "Instances" are separate
//! `Enforcer` objects sharing one permit key, each with its OWN connection pool, exactly like
//! separate API processes. Synthetic principals only.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use axiom_authorization::durable::APPROVE_CAPABILITY;
use axiom_authorization::*;
use axiom_evidence::Evidence;
use axiom_tenancy::{ActorType, BoundPrincipal, TenantContext, TenantDb, TenantId, TenantTx};
use axiom_testkit::TestDb;
use chrono::Utc;
use futures::future::join_all;
use uuid::Uuid;

const SUITE: &str = "authz-durable-store";
const CONTROLS: &[&str] =
    &["DIRECTIVE-M0.2-AUTHZ", "SOC2-CC6.1", "SOC2-CC6.3", "ISO27001-A.5.15", "ISO27001-A.8.2", "OWASP-A01", "CWE-362"];
const KEY: [u8; 32] = [42u8; 32];

fn record(id: &str, expected: &str, ok: bool, actual: String) {
    Evidence::new(SUITE, id).controls(CONTROLS).expected(expected).outcome(ok, actual.clone());
    assert!(ok, "{id}: expected {expected}; actual {actual}");
}

fn human(tenant: Uuid, id: &str, roles: &[&str], mfa: bool) -> Subject {
    Subject {
        tenant_id: tenant,
        id: id.into(),
        kind: SubjectKind::Human,
        roles: roles.iter().map(|r| r.to_string()).collect(),
        attributes: BTreeMap::new(),
        clearance: Classification::Restricted,
        mfa,
        agent_id: None,
        on_behalf_of: None,
    }
}

fn entity(tenant: Uuid, id: &str) -> Resource {
    Resource {
        tenant_id: tenant,
        resource_type: "entity".into(),
        id: Some(id.into()),
        owner: None,
        classification: Classification::Internal,
        attributes: BTreeMap::new(),
        fields: BTreeSet::new(),
    }
}

fn ctx(approval_ref: Option<String>) -> RequestContext {
    RequestContext { now: Utc::now(), channel: Channel::Rest, approval_ref }
}

/// One simulated API instance: its own enforcer (shared key) and its own pool.
struct Instance {
    enforcer: Enforcer,
    tdb: TenantDb,
}

async fn instance(db: &TestDb) -> Instance {
    Instance { enforcer: Enforcer::with_key(KEY), tdb: TenantDb::pooled(db.pool_for("axiom_app", 4, None).await, db.binder.clone()) }
}

async fn begin(i: &Instance, tenant: Uuid, s: &Subject, caps: &[&str]) -> TenantTx {
    let tctx = TenantContext::new(TenantId::from_uuid(tenant), s.id.clone(), ActorType::Human, format!("dur-{}", Uuid::new_v4().simple()));
    let mut p = BoundPrincipal::new(s.id.clone(), ActorType::Human, s.mfa);
    for c in caps {
        p = p.with_capability(c);
    }
    i.tdb.begin_as(&tctx, &p).await.expect("tenant-bound transaction")
}

#[tokio::test]
async fn permit_is_single_use_across_instances_under_concurrency() {
    let db = TestDb::create().await;
    let alpha = db.provision_tenant("alpha").await;
    let issuer = instance(&db).await;
    let mut instances = Vec::new();
    for _ in 0..6 {
        instances.push(instance(&db).await);
    }
    let alice = human(alpha, "alice", &["analyst"], false);
    let read = Action::new(Verb::Read, "entity");
    let res = entity(alpha, "e1");

    // DUR-001: 25 rounds; in each, 6 instances race to redeem the same sealed permit.
    let mut winners = Vec::new();
    for _ in 0..25 {
        let c = ctx(None);
        let sealed = issuer.enforcer.check(&alice, &read, &res, &c).unwrap().seal();
        let results = join_all(instances.iter().map(|i| {
            let sealed = sealed.clone();
            let (alice, read, res, c) = (alice.clone(), read.clone(), res.clone(), c.clone());
            async move {
                let permit = i.enforcer.unseal(&sealed).unwrap();
                let mut tx = begin(i, alpha, &alice, &[]).await;
                let r = i.enforcer.redeem_durable(permit, &alice, &read, &res, &c, &mut tx).await;
                tx.commit().await.unwrap();
                r.is_ok()
            }
        }))
        .await;
        winners.push(results.iter().filter(|ok| **ok).count());
    }
    let ok = winners.iter().all(|w| *w == 1);
    record(
        "DUR-001-single-use-across-instances",
        "25 rounds x 6 concurrent instances (own pools): exactly one redemption of each permit commits",
        ok,
        format!("winners per round={winners:?}"),
    );

    // DUR-002: a rolled-back redemption does not spend the permit; a committed one does, for
    // every instance; the ledger row is tenant-scoped (RLS).
    let c = ctx(None);
    let sealed = issuer.enforcer.check(&alice, &read, &res, &c).unwrap().seal();
    let (a, b, d) = (&instances[0], &instances[1], &instances[2]);
    let mut tx = begin(a, alpha, &alice, &[]).await;
    let first = a.enforcer.redeem_durable(a.enforcer.unseal(&sealed).unwrap(), &alice, &read, &res, &c, &mut tx).await;
    tx.rollback().await.unwrap();
    let mut tx = begin(b, alpha, &alice, &[]).await;
    let second = b.enforcer.redeem_durable(b.enforcer.unseal(&sealed).unwrap(), &alice, &read, &res, &c, &mut tx).await;
    tx.commit().await.unwrap();
    let mut tx = begin(d, alpha, &alice, &[]).await;
    let third = d.enforcer.redeem_durable(d.enforcer.unseal(&sealed).unwrap(), &alice, &read, &res, &c, &mut tx).await;
    let rows_alpha: i64 = sqlx::query_scalar("SELECT count(*) FROM axiom.permit_redemptions").fetch_one(tx.conn()).await.unwrap();
    tx.rollback().await.unwrap();
    let beta = db.provision_tenant("beta").await;
    let bob = human(beta, "bob", &["analyst"], false);
    let mut tx = begin(d, beta, &bob, &[]).await;
    let rows_beta: i64 = sqlx::query_scalar("SELECT count(*) FROM axiom.permit_redemptions").fetch_one(tx.conn()).await.unwrap();
    tx.rollback().await.unwrap();
    let ok = first.is_ok()
        && second.is_ok()
        && third.as_ref().err() == Some(&PermitError::AlreadyRedeemed)
        && rows_alpha == 26
        && rows_beta == 0;
    record(
        "DUR-002-atomic-with-operation-and-tenant-scoped",
        "rolled-back redemption leaves the permit usable; after a commit every instance gets AlreadyRedeemed; ledger rows invisible to another tenant",
        ok,
        format!("first={first:?} second={:?} third={third:?} rows_alpha={rows_alpha} rows_beta={rows_beta}", second.as_ref().map(|_| ())),
    );

    // DUR-003: the database refuses writes that bypass the definer functions, and refuses a
    // redemption by a principal other than the permit's.
    let mut tx = begin(a, alpha, &alice, &[]).await;
    let direct = sqlx::query("INSERT INTO axiom.permit_redemptions (permit_id, principal_id, verb, resource_type, expires_at) VALUES ($1, 'alice', 'read', 'entity', now() + interval '1 minute')")
        .bind(Uuid::new_v4())
        .execute(tx.conn())
        .await;
    tx.rollback().await.unwrap();
    let mut tx = begin(a, alpha, &alice, &[]).await;
    let other: Result<bool, _> =
        sqlx::query_scalar("SELECT axiom.consume_permit($1, 'mallory', 'read', 'entity', NULL, now() + interval '1 minute')")
            .bind(Uuid::new_v4())
            .fetch_one(tx.conn())
            .await;
    tx.rollback().await.unwrap();
    let code = |e: &sqlx::Error| e.as_database_error().and_then(|d| d.code()).map(|c| c.to_string()).unwrap_or_default();
    let ok = direct.as_ref().err().map(code).as_deref() == Some("42501") && other.as_ref().err().map(code).as_deref() == Some("42501");
    record(
        "DUR-003-ledger-writes-only-through-definer",
        "runtime INSERT into permit_redemptions denied (42501); consume_permit for another principal denied (42501)",
        ok,
        format!("direct={:?} other={:?}", direct.err().map(|e| code(&e)), other.err().map(|e| code(&e))),
    );
}

#[tokio::test]
async fn approvals_are_shared_revocable_and_tenant_scoped() {
    let db = TestDb::create().await;
    let alpha = db.provision_tenant("alpha").await;
    let beta = db.provision_tenant("beta").await;
    let a = instance(&db).await;
    let b = instance(&db).await;
    let ada = human(alpha, "ada", &["axiom_admin"], true);
    let rita = human(alpha, "rita", &["ontology_admin"], true);
    let res = entity(alpha, "e1");
    let update = Action::new(Verb::Update, "entity");
    let request = ApprovalRequest {
        requester: "rita".into(),
        tenant_id: alpha,
        resource_type: "entity".into(),
        resource_id: Some("e1".into()),
        verb: Verb::Update,
    };

    // APR-001: recorded on instance A, honoured on instance B.
    let c = ctx(None);
    let permit = a.enforcer.check(&ada, &Action::new(Verb::Approve, "entity"), &res, &c).unwrap();
    let mut tx = begin(&a, alpha, &ada, &[APPROVE_CAPABILITY]).await;
    let apr = a.enforcer.record_approval_durable(&ada, permit, request.clone(), &res, &c, &mut tx).await.unwrap();
    tx.commit().await.unwrap();
    let c = ctx(Some(apr.clone()));
    let mut tx = begin(&b, alpha, &rita, &[]).await;
    let p = b.enforcer.check_durable(&rita, &update, &res, &c, &mut tx).await.map_err(|d| d.0.reason).unwrap();
    let used = b.enforcer.redeem_durable(p, &rita, &update, &res, &c, &mut tx).await;
    tx.commit().await.unwrap();
    let in_memory_view = b.enforcer.approval(&apr);
    let ok = apr.starts_with("apr_") && used.is_ok() && in_memory_view.is_none();
    record(
        "APR-001-approval-shared-across-instances",
        "approval recorded on instance A authorises the requester's operation on instance B (store is PostgreSQL, not process memory)",
        ok,
        format!("ref={apr} used={:?} memory_view={in_memory_view:?}", used.map(|_| ())),
    );

    // APR-002: revocation on A is seen by B, including for a permit issued before the revocation.
    let c = ctx(Some(apr.clone()));
    let mut tx = begin(&b, alpha, &rita, &[]).await;
    let early = b.enforcer.check_durable(&rita, &update, &res, &c, &mut tx).await.unwrap();
    tx.rollback().await.unwrap();
    let mut tx = begin(&a, alpha, &ada, &[]).await;
    let revoked = a.enforcer.revoke_approval_durable(&apr, &mut tx).await.unwrap();
    tx.commit().await.unwrap();
    let mut tx = begin(&b, alpha, &rita, &[]).await;
    let late = b.enforcer.redeem_durable(early, &rita, &update, &res, &c, &mut tx).await;
    let fresh = b.enforcer.check_durable(&rita, &update, &res, &c, &mut tx).await;
    tx.rollback().await.unwrap();
    let ok = revoked
        && late.as_ref().err() == Some(&PermitError::Revoked(Reason::ApprovalRequired))
        && fresh.as_ref().err().map(|d| d.0.reason) == Some(Reason::ApprovalRequired);
    record(
        "APR-002-revocation-visible-everywhere",
        "revoked on A: a permit issued earlier on B fails at redemption (Revoked/approval_required) and a new check on B is denied",
        ok,
        format!("revoked={revoked} late={:?} fresh={:?}", late.map(|_| ()), fresh.map(|_| ()).map_err(|d| d.0.reason)),
    );

    // APR-003: tenant isolation, self-approval, missing capability, direct writes.
    let c = ctx(None);
    let permit = a.enforcer.check(&ada, &Action::new(Verb::Approve, "entity"), &res, &c).unwrap();
    let mut tx = begin(&a, alpha, &ada, &[APPROVE_CAPABILITY]).await;
    let apr2 = a.enforcer.record_approval_durable(&ada, permit, request.clone(), &res, &c, &mut tx).await.unwrap();
    tx.commit().await.unwrap();
    let bob = human(beta, "rita", &["ontology_admin"], true); // same subject name, other tenant
    let mut tx = begin(&b, beta, &bob, &[]).await;
    let cross = b.enforcer.load_approval(&mut tx, &apr2).await.unwrap();
    let cross_check = b.enforcer.check_durable(&bob, &update, &entity(beta, "e1"), &ctx(Some(apr2.clone())), &mut tx).await;
    tx.rollback().await.unwrap();
    let mut tx = begin(&a, alpha, &ada, &[APPROVE_CAPABILITY]).await;
    let self_approve: Result<String, _> =
        sqlx::query_scalar("SELECT axiom.record_authz_approval('ada', 'entity', 'e1', 'update', 60)").fetch_one(tx.conn()).await;
    tx.rollback().await.unwrap();
    let mut tx = begin(&a, alpha, &ada, &[]).await;
    let no_cap: Result<String, _> =
        sqlx::query_scalar("SELECT axiom.record_authz_approval('rita', 'entity', 'e1', 'update', 60)").fetch_one(tx.conn()).await;
    tx.rollback().await.unwrap();
    let mut tx = begin(&a, alpha, &ada, &[APPROVE_CAPABILITY]).await;
    let direct = sqlx::query(
        "INSERT INTO axiom.authz_approvals (approval_ref, requester_id, resource_type, verb, approver_id, approver_kind, approver_mfa, expires_at)
         VALUES ('apr_00000000000000000000000000000000', 'rita', 'entity', 'update', 'ada', 'human', true, now() + interval '1 minute')",
    )
    .execute(tx.conn())
    .await;
    tx.rollback().await.unwrap();
    let mut tx = begin(&a, alpha, &ada, &[APPROVE_CAPABILITY]).await;
    let unrevoke = sqlx::query("UPDATE axiom.authz_approvals SET revoked_at = NULL, revoked_by = NULL").execute(tx.conn()).await;
    tx.rollback().await.unwrap();
    let code = |e: &sqlx::Error| e.as_database_error().and_then(|d| d.code()).map(|c| c.to_string()).unwrap_or_default();
    fn denied<T>(r: &Result<T, sqlx::Error>) -> bool {
        r.as_ref().err().and_then(|e| e.as_database_error()).and_then(|d| d.code()).as_deref() == Some("42501")
    }
    let ok = cross.is_none()
        && cross_check.as_ref().err().map(|d| d.0.reason) == Some(Reason::ApprovalRequired)
        && denied(&self_approve)
        && denied(&no_cap)
        && denied(&direct)
        && denied(&unrevoke);
    record(
        "APR-003-approval-store-integrity",
        "approval invisible to another tenant; self-approval, approval without authz.approve, direct INSERT and UPDATE all refused (42501)",
        ok,
        format!(
            "cross={cross:?} cross_check={:?} self={:?} no_cap={:?}",
            cross_check.map(|_| ()).map_err(|d| d.0.reason),
            self_approve.err().map(|e| code(&e)),
            no_cap.err().map(|e| code(&e))
        ),
    );
}
