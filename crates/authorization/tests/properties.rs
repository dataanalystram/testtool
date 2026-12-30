//! Property-based tests for the authorization invariants (proptest).

use std::collections::{BTreeMap, BTreeSet};

use axiom_authorization::*;
use axiom_evidence::Evidence;
use chrono::{Duration, Utc};
use proptest::prelude::*;
use uuid::Uuid;

const CASES: u32 = 2000;
const CONTROLS: &[&str] = &["DIRECTIVE-6.3", "SOC2-CC6.3", "ISO27001-A.5.15", "OWASP-A01"];

fn tenant(n: u8) -> Uuid {
    Uuid::from_bytes([n; 16])
}

fn verb() -> impl Strategy<Value = Verb> {
    prop::sample::select(Verb::ALL.to_vec())
}
fn class() -> impl Strategy<Value = Classification> {
    prop::sample::select(vec![Classification::Public, Classification::Internal, Classification::Confidential, Classification::Restricted])
}
fn kind() -> impl Strategy<Value = SubjectKind> {
    prop::sample::select(vec![SubjectKind::Human, SubjectKind::Service, SubjectKind::Agent, SubjectKind::Workload])
}
fn roles() -> impl Strategy<Value = BTreeSet<String>> {
    prop::collection::btree_set(
        prop::sample::select(vec!["axiom_admin", "ontology_admin", "analyst", "viewer", "editor", "auditor", "agent_runtime", "random"])
            .prop_map(str::to_string),
        0..4,
    )
}
fn rtype() -> impl Strategy<Value = String> {
    prop::sample::select(vec!["entity", "object_type", "audit", "document", "tool:search_entities"]).prop_map(str::to_string)
}
fn fields() -> impl Strategy<Value = BTreeSet<String>> {
    prop::collection::btree_set(prop::sample::select(vec!["name", "ssn", "arr", "bank_account", "region"]).prop_map(str::to_string), 0..4)
}

prop_compose! {
    fn subject()(k in kind(), r in roles(), c in class(), mfa in any::<bool>(), id in "[a-z]{1,6}") -> Subject {
        Subject {
            tenant_id: tenant(1), id, kind: k, roles: r, attributes: BTreeMap::new(), clearance: c, mfa,
            agent_id: if k == SubjectKind::Agent { Some("agent.any".into()) } else { None }, on_behalf_of: None,
        }
    }
}

prop_compose! {
    fn resource(t: u8)(rt in rtype(), c in class(), owner in proptest::option::of("[a-z]{1,6}"), f in fields()) -> Resource {
        Resource { tenant_id: tenant(t), resource_type: rt, id: Some("r1".into()), owner, classification: c, attributes: BTreeMap::new(), fields: f }
    }
}

fn policy() -> PolicySet {
    let mut p = default_policy(tenant(1));
    p.agents.insert(
        "agent.any".into(),
        AgentProfile {
            agent_id: "agent.any".into(),
            allowed_tools: ["search_entities".to_string()].into_iter().collect(),
            allowed_actions: Verb::ALL
                .iter()
                .flat_map(|v| ["entity", "object_type", "tool:search_entities"].map(|t| (t.to_string(), *v)))
                .collect(),
            max_classification: Classification::Internal,
            mode: ExecutionMode::ApprovalRequired,
            suspended: false,
        },
    );
    p
}

fn ctx() -> RequestContext {
    RequestContext { now: Utc::now(), channel: Channel::Rest, approval_ref: None }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: CASES, .. ProptestConfig::default() })]

    #[test]
    fn cross_tenant_is_always_denied_without_grant(s in subject(), r in resource(2), v in verb()) {
        let d = authorize(&policy(), &s, &Action::new(v, &r.resource_type.clone()), &r, &ctx());
        prop_assert!(!d.allowed);
        prop_assert_eq!(d.reason, Reason::CrossTenantDenied);
    }

    #[test]
    fn no_roles_and_no_delegation_means_deny(mut s in subject(), r in resource(1), v in verb()) {
        s.roles.clear();
        let d = authorize(&policy(), &s, &Action::new(v, &r.resource_type.clone()), &r, &ctx());
        prop_assert!(!d.allowed);
    }

    #[test]
    fn never_reads_above_clearance(s in subject(), r in resource(1), v in verb()) {
        let d = authorize(&policy(), &s, &Action::new(v, &r.resource_type.clone()), &r, &ctx());
        if d.allowed { prop_assert!(r.classification <= s.clearance); }
    }

    #[test]
    fn agents_never_mutate_without_approval_or_exceed_profile(mut s in subject(), r in resource(1), v in verb()) {
        s.kind = SubjectKind::Agent;
        s.agent_id = Some("agent.any".into());
        let d = authorize(&policy(), &s, &Action::new(v, &r.resource_type.clone()), &r, &ctx());
        if d.allowed {
            prop_assert!(!v.is_mutating(), "mutation allowed without approval_ref");
            prop_assert!(r.classification <= Classification::Internal);
            prop_assert!(v != Verb::Export && v != Verb::Administer);
        }
    }

    #[test]
    fn unknown_or_suspended_agents_always_denied(mut s in subject(), r in resource(1), v in verb(), suspended in any::<bool>()) {
        s.kind = SubjectKind::Agent;
        let mut p = policy();
        if suspended {
            s.agent_id = Some("agent.any".into());
            if let Some(a) = p.agents.get_mut("agent.any") { a.suspended = true; }
        } else {
            s.agent_id = Some("agent.unregistered".into());
        }
        prop_assert!(!authorize(&p, &s, &Action::new(v, &r.resource_type.clone()), &r, &ctx()).allowed);
    }

    #[test]
    fn visible_fields_are_subset_of_requested(s in subject(), r in resource(1), v in verb()) {
        let d = authorize(&policy(), &s, &Action::new(v, &r.resource_type.clone()), &r, &ctx());
        if let Some(vf) = d.obligations.visible_fields {
            prop_assert!(vf.is_subset(&r.fields));
        }
    }

    #[test]
    fn adding_a_deny_rule_never_grants(s in subject(), r in resource(1), v in verb()) {
        let base = authorize(&policy(), &s, &Action::new(v, &r.resource_type.clone()), &r, &ctx());
        let mut p = policy();
        p.denies.push(DenyRule { id: "d".into(), resource_type: "*".into(), verbs: [v].into_iter().collect(), roles: BTreeSet::new(), subject_kinds: BTreeSet::new() });
        let with_deny = authorize(&p, &s, &Action::new(v, &r.resource_type.clone()), &r, &ctx());
        prop_assert!(!with_deny.allowed);
        prop_assert!(base.allowed || !with_deny.allowed);
    }

    #[test]
    fn expired_delegations_never_allow(mut s in subject(), r in resource(1), v in verb(), mins in 1i64..10_000) {
        s.roles.clear();
        s.kind = SubjectKind::Human;
        let mut p = policy();
        let now = Utc::now();
        p.delegations.push(DelegatedGrant {
            id: "dg".into(), grantee: s.id.clone(), granted_by: "x".into(), resource_type: "*".into(), resource_id: None,
            verbs: Verb::ALL.into_iter().collect(), not_before: now - Duration::minutes(mins + 10), expires_at: now - Duration::minutes(mins), revoked: false,
        });
        prop_assert!(!authorize(&p, &s, &Action::new(v, &r.resource_type.clone()), &r, &ctx()).allowed);
    }
}

/// Evidence-recording runs of the two most security-critical properties: the recorded status
/// is the actual TestRunner result (pass only if every generated case held).
#[test]
fn recorded_properties() {
    use proptest::test_runner::{Config, TestRunner};
    let mut runner = TestRunner::new(Config { cases: CASES, ..Config::default() });
    let r1 = runner.run(&(subject(), resource(2), verb()), |(s, r, v)| {
        let d = authorize(&policy(), &s, &Action::new(v, &r.resource_type.clone()), &r, &ctx());
        prop_assert!(!d.allowed);
        Ok(())
    });
    Evidence::new("authorization-properties", "AZ-P01-cross-tenant-denied")
        .controls(CONTROLS)
        .expected(format!("{CASES} random subject/resource/verb cases: cross-tenant always denied"))
        .outcome(r1.is_ok(), format!("{r1:?}"));
    let mut runner = TestRunner::new(Config { cases: CASES, ..Config::default() });
    let r2 = runner.run(&(subject(), resource(1), verb()), |(mut s, r, v)| {
        s.kind = SubjectKind::Agent;
        s.agent_id = Some("agent.any".into());
        let d = authorize(&policy(), &s, &Action::new(v, &r.resource_type.clone()), &r, &ctx());
        if d.allowed {
            prop_assert!(!v.is_mutating());
            prop_assert!(r.classification <= Classification::Internal);
        }
        Ok(())
    });
    Evidence::new("authorization-properties", "AZ-P04-agent-bounds")
        .controls(CONTROLS)
        .expected(format!("{CASES} cases: agents never mutate without approval nor exceed profile classification"))
        .outcome(r2.is_ok(), format!("{r2:?}"));
    assert!(r1.is_ok() && r2.is_ok());
}
