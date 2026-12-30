use super::*;
use chrono::Duration;

pub(crate) fn t(n: u8) -> Uuid {
    Uuid::from_bytes([n; 16])
}

pub(crate) fn human(tenant: Uuid, id: &str, roles: &[&str]) -> Subject {
    Subject {
        tenant_id: tenant,
        id: id.into(),
        kind: SubjectKind::Human,
        roles: roles.iter().map(|r| r.to_string()).collect(),
        attributes: BTreeMap::new(),
        clearance: Classification::Confidential,
        mfa: true,
        agent_id: None,
        on_behalf_of: None,
    }
}

pub(crate) fn entity(tenant: Uuid, class: Classification, owner: Option<&str>) -> Resource {
    Resource {
        tenant_id: tenant,
        resource_type: "entity".into(),
        id: Some("e1".into()),
        owner: owner.map(str::to_string),
        classification: class,
        attributes: BTreeMap::new(),
        fields: BTreeSet::new(),
    }
}

pub(crate) fn ctx() -> RequestContext {
    RequestContext { now: Utc::now(), channel: Channel::Rest, approval_ref: None }
}

#[test]
fn default_deny_without_roles() {
    let p = default_policy(t(1));
    let d = authorize(&p, &human(t(1), "u", &[]), &Action::new(Verb::Read, "entity"), &entity(t(1), Classification::Public, None), &ctx());
    assert!(!d.allowed);
    assert_eq!(d.reason, Reason::NoMatchingGrant);
}

#[test]
fn analyst_reads_but_cannot_write() {
    let p = default_policy(t(1));
    let s = human(t(1), "u", &["analyst"]);
    assert!(authorize(&p, &s, &Action::new(Verb::Read, "entity"), &entity(t(1), Classification::Confidential, None), &ctx()).allowed);
    assert!(!authorize(&p, &s, &Action::new(Verb::Update, "entity"), &entity(t(1), Classification::Internal, None), &ctx()).allowed);
}

#[test]
fn cross_tenant_denied_without_explicit_grant() {
    let p = default_policy(t(1));
    let s = human(t(1), "u", &["axiom_admin"]);
    let d = authorize(&p, &s, &Action::new(Verb::Read, "entity"), &entity(t(2), Classification::Public, None), &ctx());
    assert_eq!(d.reason, Reason::CrossTenantDenied);
}

#[test]
fn explicit_cross_tenant_grant_allows_only_until_expiry() {
    let mut p = default_policy(t(1));
    p.cross_tenant.push(CrossTenantGrant {
        id: "support-1".into(),
        subject_tenant: t(1),
        target_tenant: t(2),
        resource_type: "entity".into(),
        verbs: [Verb::Read].into_iter().collect(),
        expires_at: Utc::now() + Duration::minutes(10),
        approval_ref: "CHG-1".into(),
    });
    let s = human(t(1), "u", &["analyst"]);
    let a = Action::new(Verb::Read, "entity");
    assert!(authorize(&p, &s, &a, &entity(t(2), Classification::Internal, None), &ctx()).allowed);
    let later = RequestContext { now: Utc::now() + Duration::minutes(11), ..ctx() };
    assert!(!authorize(&p, &s, &a, &entity(t(2), Classification::Internal, None), &later).allowed);
    assert!(!authorize(&p, &s, &Action::new(Verb::Update, "entity"), &entity(t(2), Classification::Internal, None), &ctx()).allowed);
}

#[test]
fn clearance_blocks_restricted() {
    let p = default_policy(t(1));
    let s = human(t(1), "u", &["axiom_admin"]);
    let d = authorize(&p, &s, &Action::new(Verb::Read, "entity"), &entity(t(1), Classification::Restricted, None), &ctx());
    assert_eq!(d.reason, Reason::ClearanceExceeded);
}

#[test]
fn admin_requires_mfa() {
    let p = default_policy(t(1));
    let mut s = human(t(1), "u", &["axiom_admin"]);
    s.mfa = false;
    assert!(!authorize(&p, &s, &Action::new(Verb::Delete, "entity"), &entity(t(1), Classification::Internal, None), &ctx()).allowed);
}

#[test]
fn owner_only_record_level() {
    let p = default_policy(t(1));
    let s = human(t(1), "alice", &["editor"]);
    let a = Action::new(Verb::Update, "entity");
    assert!(authorize(&p, &s, &a, &entity(t(1), Classification::Internal, Some("alice")), &ctx()).allowed);
    assert!(!authorize(&p, &s, &a, &entity(t(1), Classification::Internal, Some("bob")), &ctx()).allowed);
}

#[test]
fn field_level_redaction_for_reads() {
    let p = default_policy(t(1));
    let s = human(t(1), "u", &["analyst"]);
    let mut r = entity(t(1), Classification::Internal, None);
    r.fields = ["name", "ssn", "arr"].iter().map(|s| s.to_string()).collect();
    let d = authorize(&p, &s, &Action::new(Verb::Read, "entity"), &r, &ctx());
    assert!(d.allowed);
    assert_eq!(d.obligations.visible_fields, Some(["arr", "name"].iter().map(|s| s.to_string()).collect()));
}

fn agent_policy(mode: ExecutionMode) -> PolicySet {
    let mut p = default_policy(t(1));
    p.agents.insert(
        "agent.analyst".into(),
        AgentProfile {
            agent_id: "agent.analyst".into(),
            allowed_tools: ["search_entities"].iter().map(|s| s.to_string()).collect(),
            allowed_actions: [
                ("entity".to_string(), Verb::Read),
                ("entity".to_string(), Verb::Update),
                ("tool:search_entities".to_string(), Verb::Execute),
            ]
            .into_iter()
            .collect(),
            max_classification: Classification::Internal,
            mode,
            suspended: false,
        },
    );
    p.roles.push(RoleGrant {
        id: "agent-tool".into(),
        role: "agent_runtime".into(),
        resource_type: "*".into(),
        verbs: Verb::ALL.into_iter().collect(),
        max_classification: Classification::Confidential,
        conditions: vec![],
        fields: FieldRule::All,
    });
    p
}

fn agent(on_behalf: Option<Subject>) -> Subject {
    Subject {
        kind: SubjectKind::Agent,
        agent_id: Some("agent.analyst".into()),
        on_behalf_of: on_behalf.map(Box::new),
        ..human(t(1), "agent-sa", &["agent_runtime"])
    }
}

#[test]
fn agent_bounded_by_profile_and_mode() {
    let p = agent_policy(ExecutionMode::ReadOnly);
    let a = agent(None);
    assert!(authorize(&p, &a, &Action::new(Verb::Read, "entity"), &entity(t(1), Classification::Internal, None), &ctx()).allowed);
    assert_eq!(
        authorize(&p, &a, &Action::new(Verb::Update, "entity"), &entity(t(1), Classification::Internal, None), &ctx()).reason,
        Reason::AgentReadOnly
    );
    assert_eq!(
        authorize(&p, &a, &Action::new(Verb::Read, "entity"), &entity(t(1), Classification::Confidential, None), &ctx()).reason,
        Reason::AgentClassificationExceeded
    );
    assert_eq!(
        authorize(&p, &a, &Action::new(Verb::Execute, "tool:run_sql"), &entity(t(1), Classification::Public, None), &ctx()).reason,
        Reason::AgentToolNotAllowed
    );
    assert_eq!(
        authorize(&p, &a, &Action::new(Verb::Export, "entity"), &entity(t(1), Classification::Public, None), &ctx()).reason,
        Reason::ExplicitDeny
    );
}

#[test]
fn approval_required_mode_needs_approval_ref() {
    let p = agent_policy(ExecutionMode::ApprovalRequired);
    let a = agent(None);
    let act = Action::new(Verb::Update, "entity");
    let r = entity(t(1), Classification::Internal, None);
    assert_eq!(authorize(&p, &a, &act, &r, &ctx()).reason, Reason::ApprovalRequired);
    let approved = RequestContext { approval_ref: Some("APR-7".into()), ..ctx() };
    assert!(authorize(&p, &a, &act, &r, &approved).allowed);
}

#[test]
fn dry_run_mode_sets_obligation() {
    let p = agent_policy(ExecutionMode::DryRun);
    let d = authorize(&p, &agent(None), &Action::new(Verb::Update, "entity"), &entity(t(1), Classification::Internal, None), &ctx());
    assert!(d.allowed && d.obligations.dry_run_only);
}

#[test]
fn suspended_agent_is_terminated() {
    let mut p = agent_policy(ExecutionMode::Delegated);
    if let Some(a) = p.agents.get_mut("agent.analyst") {
        a.suspended = true;
    }
    assert_eq!(
        authorize(&p, &agent(None), &Action::new(Verb::Read, "entity"), &entity(t(1), Classification::Public, None), &ctx()).reason,
        Reason::AgentSuspended
    );
}

#[test]
fn agent_cannot_exceed_delegating_human() {
    let p = agent_policy(ExecutionMode::Delegated);
    let viewer = human(t(1), "vic", &["viewer"]);
    let a = agent(Some(viewer));
    // Agent profile allows Internal reads, but the viewer may only read Public.
    let d = authorize(&p, &a, &Action::new(Verb::Read, "entity"), &entity(t(1), Classification::Internal, None), &ctx());
    assert_eq!(d.reason, Reason::DelegatorDenied);
    assert!(authorize(&p, &a, &Action::new(Verb::Read, "entity"), &entity(t(1), Classification::Public, None), &ctx()).allowed);
}

#[test]
fn delegated_grant_is_time_boxed_and_revocable() {
    let mut p = default_policy(t(1));
    let now = Utc::now();
    p.delegations.push(DelegatedGrant {
        id: "dg-1".into(),
        grantee: "temp".into(),
        granted_by: "alice".into(),
        resource_type: "entity".into(),
        resource_id: Some("e1".into()),
        verbs: [Verb::Read].into_iter().collect(),
        not_before: now - Duration::minutes(1),
        expires_at: now + Duration::minutes(30),
        revoked: false,
    });
    let s = human(t(1), "temp", &[]);
    let a = Action::new(Verb::Read, "entity");
    let r = entity(t(1), Classification::Internal, None);
    assert!(authorize(&p, &s, &a, &r, &ctx()).allowed);
    let mut other = r.clone();
    other.id = Some("e2".into());
    assert!(!authorize(&p, &s, &a, &other, &ctx()).allowed, "grant is scoped to one record");
    assert!(!authorize(&p, &s, &a, &r, &RequestContext { now: now + Duration::hours(1), ..ctx() }).allowed);
    p.delegations[0].revoked = true;
    assert!(!authorize(&p, &s, &a, &r, &ctx()).allowed);
}

#[test]
fn connected_entities_are_not_implied() {
    let p = default_policy(t(1));
    let s = human(t(1), "alice", &["editor"]);
    let mine = entity(t(1), Classification::Internal, Some("alice"));
    let mut neighbour = entity(t(1), Classification::Internal, Some("bob"));
    neighbour.id = Some("e2".into());
    let mut foreign = entity(t(2), Classification::Public, Some("alice"));
    foreign.id = Some("e3".into());
    let all = vec![mine.clone(), neighbour, foreign];
    let visible = filter_authorized(&p, &s, &Action::new(Verb::Read, "entity"), &all, &ctx());
    assert_eq!(visible.len(), 1);
    assert_eq!(visible[0].id.as_deref(), Some("e1"));
}

#[test]
fn enforcer_permit_only_on_allow() {
    let e = Enforcer::new();
    let s = human(t(1), "u", &["analyst"]);
    assert!(e.check(&s, &Action::new(Verb::Read, "entity"), &entity(t(1), Classification::Internal, None), &ctx()).is_ok());
    assert!(e.check(&s, &Action::new(Verb::Delete, "entity"), &entity(t(1), Classification::Internal, None), &ctx()).is_err());
}
