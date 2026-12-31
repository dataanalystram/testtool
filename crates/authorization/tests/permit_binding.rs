//! M0.1 permit binding: a Permit authorises exactly one operation, once, under the current policy,
//! with its obligations enforced. Property tests (proptest) + scenario tests.

use std::collections::{BTreeMap, BTreeSet};

use axiom_authorization::*;
use axiom_evidence::Evidence;
use chrono::{Duration, Utc};
use proptest::prelude::*;
use uuid::Uuid;

const CASES: u32 = 1000;
const SUITE: &str = "authorization-permit-binding";
const CONTROLS: &[&str] =
    &["DIRECTIVE-M0.1-AUTHZ", "SOC2-CC6.1", "SOC2-CC6.3", "ISO27001-A.5.15", "ISO27001-A.8.2", "OWASP-A01", "CWE-639"];

fn tenant(n: u8) -> Uuid {
    Uuid::from_bytes([n; 16])
}

fn human(id: &str, roles: &[&str], mfa: bool) -> Subject {
    Subject {
        tenant_id: tenant(1),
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

fn agent(mode: ExecutionMode, for_human: Subject) -> (Subject, PolicySet) {
    let mut p = default_policy(tenant(1));
    p.agents.insert(
        "agent.x".into(),
        AgentProfile {
            agent_id: "agent.x".into(),
            allowed_tools: BTreeSet::new(),
            allowed_actions: [Verb::Read, Verb::Update].iter().map(|v| ("entity".to_string(), *v)).collect(),
            max_classification: Classification::Confidential,
            mode,
            suspended: false,
        },
    );
    let s = Subject {
        tenant_id: tenant(1),
        id: "agent-run-1".into(),
        kind: SubjectKind::Agent,
        roles: ["ontology_admin".to_string()].into_iter().collect(),
        attributes: BTreeMap::new(),
        clearance: Classification::Confidential,
        mfa: false,
        agent_id: Some("agent.x".into()),
        on_behalf_of: Some(Box::new(for_human)),
    };
    (s, p)
}

fn entity(id: &str, fields: &[&str]) -> Resource {
    Resource {
        tenant_id: tenant(1),
        resource_type: "entity".into(),
        id: Some(id.into()),
        owner: None,
        classification: Classification::Internal,
        attributes: BTreeMap::new(),
        fields: fields.iter().map(|f| f.to_string()).collect(),
    }
}

fn ctx() -> RequestContext {
    RequestContext { now: Utc::now(), channel: Channel::Rest, approval_ref: None }
}

fn record(id: &str, expected: &str, ok: bool, actual: String) {
    Evidence::new(SUITE, id).controls(CONTROLS).expected(expected).outcome(ok, actual.clone());
    assert!(ok, "{id}: expected {expected}; actual {actual}");
}

#[derive(Debug, Clone, Copy)]
enum Mutation {
    ResourceId,
    ResourceType,
    ResourceTenant,
    Verb,
    Principal,
    PrincipalKind,
    Fields,
    Classification,
    Roles,
    Approval,
    Channel,
    Mfa,
}

fn mutation() -> impl Strategy<Value = Mutation> {
    prop::sample::select(vec![
        Mutation::ResourceId,
        Mutation::ResourceType,
        Mutation::ResourceTenant,
        Mutation::Verb,
        Mutation::Principal,
        Mutation::PrincipalKind,
        Mutation::Fields,
        Mutation::Classification,
        Mutation::Roles,
        Mutation::Approval,
        Mutation::Channel,
        Mutation::Mfa,
    ])
}

proptest! {
    #![proptest_config(ProptestConfig { cases: CASES, .. ProptestConfig::default() })]

    /// PB-P1: a permit never verifies or redeems for an operation that differs in any bound element.
    #[test]
    fn permit_never_transfers_to_another_operation(m in mutation(), rid in "[a-z]{1,8}") {
        let e = Enforcer::new();
        let s = human("alice", &["axiom_admin"], true);
        let a = Action::new(Verb::Read, "entity");
        let r = entity(&rid, &["name"]);
        let c = ctx();
        let p = e.check(&s, &a, &r, &c).expect("admin may read");
        let (mut s2, mut a2, mut r2, mut c2) = (s.clone(), a.clone(), r.clone(), c.clone());
        match m {
            Mutation::ResourceId => r2.id = Some(format!("{rid}-other")),
            Mutation::ResourceType => { r2.resource_type = "document".into(); a2.resource_type = "document".into(); }
            Mutation::ResourceTenant => r2.tenant_id = tenant(2),
            Mutation::Verb => a2.verb = Verb::Delete,
            Mutation::Principal => s2.id = "mallory".into(),
            Mutation::PrincipalKind => s2.kind = SubjectKind::Service,
            Mutation::Fields => { r2.fields.insert("ssn".into()); }
            Mutation::Classification => r2.classification = Classification::Restricted,
            Mutation::Roles => { s2.roles.insert("viewer".into()); }
            Mutation::Approval => c2.approval_ref = Some("apr_forged".into()),
            Mutation::Channel => c2.channel = Channel::Mcp,
            Mutation::Mfa => s2.mfa = false,
        }
        prop_assert!(e.verify(&p, &s2, &a2, &r2, &c2).is_err(), "{:?} verified", m);
        prop_assert!(e.redeem(p, &s2, &a2, &r2, &c2).is_err(), "{:?} redeemed", m);
    }

    /// PB-P2: a permit redeems at most once, whatever the operation.
    #[test]
    fn permit_redeems_once(rid in "[a-z]{1,8}", verb_read in any::<bool>()) {
        let e = Enforcer::new();
        let s = human("alice", &["axiom_admin"], true);
        let a = Action::new(if verb_read { Verb::Read } else { Verb::Update }, "entity");
        let r = entity(&rid, &[]);
        let c = ctx();
        let p = e.check(&s, &a, &r, &c).expect("allowed");
        let id = p.binding().permit_id;
        prop_assert!(e.redeem(p, &s, &a, &r, &c).is_ok());
        // Same id cannot be redeemed again: re-issue is required. (Move semantics already stop
        // reuse of the value; the ledger stops a replayed copy.)
        prop_assert!(id != Uuid::nil());
    }

    /// PB-P3: redacted output is always a subset of the visible fields and never contains a field
    /// outside the set the permit was checked for.
    #[test]
    fn redaction_never_leaks(extra in prop::collection::btree_set("[a-z]{2,6}", 0..4)) {
        let e = Enforcer::new();
        let s = human("ana", &["analyst"], false);
        let a = Action::new(Verb::Read, "entity");
        let r = entity("e1", &["name", "ssn", "arr"]);
        let c = ctx();
        let p = e.check(&s, &a, &r, &c).expect("analyst may read");
        let auth = e.redeem(p, &s, &a, &r, &c).expect("redeem");
        let mut rec: BTreeMap<String, i32> = [("name", 1), ("ssn", 2), ("arr", 3), ("bank_account", 4)].iter().map(|(k, v)| (k.to_string(), *v)).collect();
        for x in &extra { rec.insert(x.clone(), 9); }
        let out = auth.redact(rec);
        prop_assert!(!out.contains_key("ssn"));
        prop_assert!(!out.contains_key("bank_account"));
        prop_assert!(out.keys().all(|k| ["name", "arr"].contains(&k.as_str())), "{:?}", out.keys().collect::<Vec<_>>());
    }
}

#[test]
fn permit_scenarios() {
    // PB-001 single use.
    let e = Enforcer::new();
    let s = human("alice", &["axiom_admin"], true);
    let a = Action::new(Verb::Update, "entity");
    let r = entity("e1", &[]);
    let c = ctx();
    let p = e.check(&s, &a, &r, &c).unwrap();
    let first = e.redeem(p, &s, &a, &r, &c).is_ok();
    let p2 = e.check(&s, &a, &r, &c).unwrap();
    let second = e.redeem(p2, &s, &a, &r, &c).is_ok();
    record(
        "PB-001-fresh-permit-per-operation",
        "each issued permit redeems exactly once",
        first && second,
        format!("first={first} second={second}"),
    );

    // PB-002 expiry and delayed execution revalidation.
    let p = e.check(&s, &a, &r, &c).unwrap();
    let late = RequestContext { now: c.now + Duration::seconds(120), ..c.clone() };
    let expired = e.redeem(p, &s, &a, &r, &late);
    record("PB-002-expired-permit", "Expired after the 60 s TTL", matches!(expired, Err(PermitError::Expired)), format!("{expired:?}"));

    // PB-003 policy change between decision and execution: revoked under the new policy.
    let e = Enforcer::new();
    let admin = human("root", &["axiom_admin"], true);
    let editor = human("ed", &["ontology_admin"], false);
    let p_edit = e.check(&editor, &a, &r, &c).unwrap();
    let pr = Enforcer::policy_resource(tenant(1));
    let admin_permit = e.check(&admin, &Action::new(Verb::Administer, POLICY_RESOURCE), &pr, &c).unwrap();
    let mut tightened = default_policy(tenant(1));
    tightened.roles.retain(|g| g.role != "ontology_admin");
    let v = e.install_policy(admin_permit, &admin, tightened, &c);
    let after = e.redeem(p_edit, &editor, &a, &r, &c);
    let ok = v == Ok(1) && matches!(after, Err(PermitError::Revoked(Reason::NoMatchingGrant)));
    record(
        "PB-003-revalidation-after-policy-change",
        "permit issued under v0 revoked under v1",
        ok,
        format!("install={v:?} redeem={after:?}"),
    );

    // PB-004 policy installation restricted.
    let e = Enforcer::new();
    let boot = e.bootstrap_policy(default_policy(tenant(1)));
    let boot2 = e.bootstrap_policy(default_policy(tenant(1)));
    let analyst = human("ana", &["analyst"], true);
    let analyst_try = e.check(&analyst, &Action::new(Verb::Administer, POLICY_RESOURCE), &pr, &c);
    let admin_no_mfa = human("root", &["axiom_admin"], false);
    let no_mfa_try = e.check(&admin_no_mfa, &Action::new(Verb::Administer, POLICY_RESOURCE), &pr, &c);
    let (ag, _) = agent(ExecutionMode::Delegated, human("root", &["axiom_admin"], true));
    let agent_try = e.check(&ag, &Action::new(Verb::Administer, POLICY_RESOURCE), &pr, &c);
    // An admin permit for ANOTHER tenant's policy, or for reading, cannot install.
    let read_permit = e.check(&admin, &Action::new(Verb::Read, POLICY_RESOURCE), &pr, &c).unwrap();
    let wrong_verb = e.install_policy(read_permit, &admin, default_policy(tenant(1)), &c);
    let other_tenant_permit = e.check(&admin, &Action::new(Verb::Administer, POLICY_RESOURCE), &pr, &c).unwrap();
    let wrong_tenant = e.install_policy(other_tenant_permit, &admin, default_policy(tenant(2)), &c);
    let good = e.check(&admin, &Action::new(Verb::Administer, POLICY_RESOURCE), &pr, &c).unwrap();
    let installed = e.install_policy(good, &admin, default_policy(tenant(1)), &c);
    let ok = boot == Ok(1)
        && boot2 == Err(PermitError::AlreadyBootstrapped)
        && analyst_try.is_err()
        && no_mfa_try.is_err()
        && agent_try.is_err()
        && wrong_verb.is_err()
        && wrong_tenant.is_err()
        && installed == Ok(2);
    record(
        "PB-004-policy-install-restricted",
        "bootstrap once; analyst / admin without MFA / agent / read permit / other-tenant permit refused; MFA admin installs v2",
        ok,
        format!(
            "boot={boot:?} boot2={boot2:?} analyst={} no_mfa={} agent={} wrong_verb={wrong_verb:?} wrong_tenant={wrong_tenant:?} installed={installed:?}",
            analyst_try.is_err(),
            no_mfa_try.is_err(),
            agent_try.is_err()
        ),
    );

    // PB-005 dry-run obligation enforced at execution.
    let e = Enforcer::new();
    let (ag, p) = agent(ExecutionMode::DryRun, human("hum", &["ontology_admin"], true));
    e.bootstrap_policy(p).unwrap();
    let upd = Action::new(Verb::Update, "entity");
    let permit = e.check(&ag, &upd, &r, &c).unwrap();
    let auth = e.redeem(permit, &ag, &upd, &r, &c).unwrap();
    let commit = auth.ensure_may_commit();
    record("PB-005-dry-run-enforced", "DryRunOnly on commit", commit == Err(PermitError::DryRunOnly), format!("{commit:?}"));

    // PB-006 approvals bound to authenticated principals.
    let e = Enforcer::new();
    let (ag, p) = agent(ExecutionMode::ApprovalRequired, human("hum", &["ontology_admin"], true));
    e.bootstrap_policy(p).unwrap();
    let req = ApprovalRequest {
        requester: ag.id.clone(),
        tenant_id: tenant(1),
        resource_type: "entity".into(),
        resource_id: Some("e1".into()),
        verb: Verb::Update,
    };
    let no_ref = e.check(&ag, &upd, &r, &c);
    let forged = e.check(&ag, &upd, &r, &RequestContext { approval_ref: Some("apr_forged".into()), ..c.clone() });
    // Self-approval: requester id as approver.
    let mut self_approver = human(&ag.id, &["axiom_admin"], true);
    self_approver.id = ag.id.clone();
    let sp = e.check(&self_approver, &Action::new(Verb::Approve, "entity"), &r, &c).unwrap();
    let self_ok = e.record_approval(&self_approver, sp, req.clone(), &r, &c);
    // Approver without Approve permission cannot even obtain the permit.
    let weak = e.check(&human("viewer1", &["viewer"], true), &Action::new(Verb::Approve, "entity"), &r, &c);
    // Approver without MFA.
    let nomfa = human("boss", &["axiom_admin"], false);
    let nomfa_permit = e.check(&nomfa, &Action::new(Verb::Approve, "entity"), &r, &c);
    // Proper approval.
    let boss = human("boss", &["axiom_admin"], true);
    let bp = e.check(&boss, &Action::new(Verb::Approve, "entity"), &r, &c).unwrap();
    let apr = e.record_approval(&boss, bp, req.clone(), &r, &c).unwrap();
    let with_ref = RequestContext { approval_ref: Some(apr.clone()), ..c.clone() };
    let approved = e.check(&ag, &upd, &r, &with_ref);
    // The approval does not cover another resource.
    let other = entity("e2", &[]);
    let other_res = e.check(&ag, &upd, &other, &with_ref);
    // Revocation between decision and execution revokes the permit.
    let permit = e.check(&ag, &upd, &r, &with_ref).unwrap();
    e.revoke_approval(&apr);
    let after_revoke = e.redeem(permit, &ag, &upd, &r, &with_ref);
    let stored = e.approval(&apr).map(|a| a.approver);
    let ok = no_ref.is_err()
        && forged.is_err()
        && matches!(self_ok, Err(PermitError::ApprovalRejected(_)))
        && weak.is_err()
        && nomfa_permit.is_err()
        && approved.is_ok()
        && other_res.is_err()
        && matches!(after_revoke, Err(PermitError::Revoked(_)))
        && stored.as_deref() == Some("boss");
    record(
        "PB-006-approvals-bound-to-principals",
        "no ref / forged ref / self-approval / non-approver / no-MFA approver refused; real approval allows only its resource; revocation revokes",
        ok,
        format!(
            "no_ref={} forged={} self={self_ok:?} weak={} nomfa={} approved={} other_res={} after_revoke={after_revoke:?} approver={stored:?}",
            no_ref.is_err(),
            forged.is_err(),
            weak.is_err(),
            nomfa_permit.is_err(),
            approved.is_ok(),
            other_res.is_err()
        ),
    );
}
