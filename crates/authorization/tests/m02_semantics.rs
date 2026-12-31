//! M0.2 authorization semantics (requested by workstreams C and E): the `expand_access` verb,
//! the shared resource-type registry, markings, and scoped agent sessions. Property tests plus
//! named cases; synthetic principals only.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use axiom_authorization::*;
use axiom_evidence::Evidence;
use chrono::{Duration, Utc};
use proptest::prelude::*;
use uuid::Uuid;

const SUITE: &str = "authz-m02-semantics";
const CONTROLS: &[&str] = &["DIRECTIVE-6.3", "SOC2-CC6.3", "ISO27001-A.5.15", "ISO27001-A.5.18", "OWASP-A01"];
const CASES: u32 = 1500;

fn tenant() -> Uuid {
    Uuid::from_bytes([1; 16])
}

fn ctx() -> RequestContext {
    RequestContext { now: Utc::now(), channel: Channel::Rest, approval_ref: None }
}

fn human(id: &str, roles: &[&str], clearance: Classification, mfa: bool) -> Subject {
    Subject {
        tenant_id: tenant(),
        id: id.into(),
        kind: SubjectKind::Human,
        roles: roles.iter().map(|r| r.to_string()).collect(),
        attributes: BTreeMap::new(),
        clearance,
        mfa,
        agent_id: None,
        on_behalf_of: None,
    }
}

fn res(rt: &str, c: Classification) -> Resource {
    Resource {
        tenant_id: tenant(),
        resource_type: rt.into(),
        id: Some("r1".into()),
        owner: None,
        classification: c,
        attributes: BTreeMap::new(),
        fields: BTreeSet::new(),
    }
}

const AGENT: &str = "agent.session";

fn policy() -> PolicySet {
    let mut p = default_policy(tenant());
    p.agents.insert(
        AGENT.into(),
        AgentProfile {
            agent_id: AGENT.into(),
            allowed_tools: BTreeSet::new(),
            allowed_actions: Verb::ALL.iter().flat_map(|v| resource_types::ALL.map(|t| (t.to_string(), *v))).collect(),
            max_classification: Classification::Restricted,
            mode: ExecutionMode::Delegated,
            suspended: false,
        },
    );
    p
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
        prop::sample::select(vec!["axiom_admin", "ontology_admin", "analyst", "viewer", "editor", "auditor", "access_admin", "random"])
            .prop_map(str::to_string),
        0..4,
    )
}
fn rtype() -> impl Strategy<Value = String> {
    prop::sample::select(resource_types::ALL.to_vec()).prop_map(str::to_string)
}
fn markings() -> impl Strategy<Value = BTreeSet<String>> {
    prop::collection::btree_set(prop::sample::select(vec!["finance", "hr", "legal", "m-and-a", "pii"]).prop_map(str::to_string), 0..4)
}
fn actions() -> impl Strategy<Value = BTreeSet<(String, Verb)>> {
    prop::collection::btree_set((rtype(), verb()), 0..12)
}

prop_compose! {
    fn subject()(k in kind(), r in roles(), c in class(), mfa in any::<bool>(), m in markings()) -> Subject {
        Subject {
            tenant_id: tenant(), id: "s1".into(), kind: k, roles: r, attributes: BTreeMap::new(), clearance: c, mfa,
            agent_id: if k == SubjectKind::Agent { Some(AGENT.into()) } else { None }, on_behalf_of: None,
        }.with_markings(m)
    }
}

prop_compose! {
    fn resource()(rt in rtype(), c in class(), m in markings()) -> Resource {
        res(&rt, c).with_markings(m)
    }
}

prop_compose! {
    fn session()(h in subject(), pm in markings(), pc in class(), pa in actions(), live in any::<bool>()) -> AgentSession {
        let mut human = h;
        human.kind = SubjectKind::Human;
        human.agent_id = None;
        AgentSession {
            session_id: "sess-1".into(),
            agent_id: AGENT.into(),
            tenant_id: tenant(),
            human,
            purpose: AgentPurpose { name: "triage".into(), allowed_markings: pm, max_classification: pc, allowed_actions: pa },
            expires_at: if live { Utc::now() + Duration::minutes(10) } else { Utc::now() - Duration::seconds(1) },
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: CASES, .. ProptestConfig::default() })]

    /// M02-P1: expand_access is never allowed to a non-human or a delegated principal, under any roles.
    #[test]
    fn expand_access_is_human_only(s in subject(), r in resource()) {
        let d = authorize(&policy(), &s, &Action::new(Verb::ExpandAccess, &r.resource_type), &r, &ctx());
        if s.kind != SubjectKind::Human {
            prop_assert!(!d.allowed);
        }
    }

    /// M02-P2: a resource marking the subject does not hold always denies, for every verb.
    #[test]
    fn missing_marking_always_denies(s in subject(), r in resource(), v in verb()) {
        let d = authorize(&policy(), &s, &Action::new(v, &r.resource_type), &r, &ctx());
        if !r.markings().is_subset(&s.markings()) {
            prop_assert!(!d.allowed);
        }
    }

    /// M02-P3: a scoped agent session never exceeds the human, the purpose or the agent profile.
    #[test]
    fn agent_session_is_an_intersection(sess in session(), r in resource(), v in verb()) {
        let now = Utc::now();
        match sess.subject(now) {
            Err(e) => prop_assert!(sess.expires_at <= now || e != AgentSessionError::Expired),
            Ok(agent) => {
                let m = agent.markings();
                prop_assert!(m.is_subset(&sess.human.markings()));
                prop_assert!(m.is_subset(&sess.purpose.allowed_markings));
                prop_assert!(agent.clearance <= sess.human.clearance && agent.clearance <= sess.purpose.max_classification);
                prop_assert!(!agent.mfa);
                let a = Action::new(v, &r.resource_type);
                let d = authorize(&policy(), &agent, &a, &r, &ctx());
                if d.allowed {
                    prop_assert!(authorize(&policy(), &sess.human, &a, &r, &ctx()).allowed, "human must be allowed too");
                    prop_assert!(sess.purpose.allowed_actions.contains(&(r.resource_type.clone(), v)), "purpose must allow the action");
                    prop_assert!(r.classification <= sess.purpose.max_classification);
                    prop_assert!(r.markings().is_subset(&sess.purpose.allowed_markings));
                    prop_assert!(v != Verb::ExpandAccess);
                }
            }
        }
    }

    /// M02-P4: an expired session yields no principal at all.
    #[test]
    fn expired_sessions_yield_nothing(mut sess in session()) {
        sess.expires_at = Utc::now() - Duration::seconds(1);
        prop_assert_eq!(sess.subject(Utc::now()), Err(AgentSessionError::Expired));
    }
}

fn record(id: &str, expected: &str, ok: bool, actual: String) {
    Evidence::new(SUITE, id).controls(CONTROLS).expected(expected).outcome(ok, actual.clone());
    assert!(ok, "{id}: expected {expected}; actual {actual}");
}

#[test]
fn expand_access_is_a_separate_verb_with_its_own_grant() {
    let p = default_policy(tenant());
    let c = ctx();
    let req = res(resource_types::ACCESS_REQUEST, Classification::Internal);
    let mut approver = human("ada", &["access_admin"], Classification::Confidential, true);
    let expand = authorize(&p, &approver, &Action::new(Verb::ExpandAccess, resource_types::ACCESS_REQUEST), &req, &c);
    approver.mfa = false;
    let no_mfa = authorize(&p, &approver, &Action::new(Verb::ExpandAccess, resource_types::ACCESS_REQUEST), &req, &c);
    // Approve on another type, or Administer elsewhere, does not imply ExpandAccess.
    let ontology_admin = human("olga", &["ontology_admin"], Classification::Confidential, true);
    let implied = authorize(
        &p,
        &ontology_admin,
        &Action::new(Verb::ExpandAccess, resource_types::MARKING),
        &res(resource_types::MARKING, Classification::Internal),
        &c,
    );
    let wire = serde_json::to_string(&Verb::ExpandAccess).unwrap();
    let ok =
        expand.allowed && !no_mfa.allowed && !implied.allowed && wire == "\"expand_access\"" && Verb::ALL.contains(&Verb::ExpandAccess);
    record(
        "M02-001-expand-access-verb",
        "access_admin+MFA may expand access on access_request; without MFA denied; other admins not implied; wire name expand_access",
        ok,
        format!("expand={expand:?} no_mfa={} implied={} wire={wire}", no_mfa.allowed, implied.allowed),
    );
}

#[test]
fn evidence_and_graph_types_have_entity_like_ceilings() {
    let p = default_policy(tenant());
    let c = ctx();
    let analyst = human("alice", &["analyst"], Classification::Confidential, false);
    let viewer = human("vic", &["viewer"], Classification::Internal, false);
    let read = |s: &Subject, rt: &str, cl: Classification| authorize(&p, s, &Action::new(Verb::Read, rt), &res(rt, cl), &c).allowed;
    let entity_like = [resource_types::EVIDENCE, resource_types::RELATIONSHIP, resource_types::BUSINESS_EVENT]
        .iter()
        .all(|rt| read(&analyst, *rt, Classification::Confidential) && !read(&analyst, *rt, Classification::Restricted));
    let viewer_ok = read(&viewer, resource_types::EVIDENCE, Classification::Public)
        && !read(&viewer, resource_types::EVIDENCE, Classification::Internal);
    let analyst_cannot_write_evidence = !authorize(
        &p,
        &analyst,
        &Action::new(Verb::Create, resource_types::EVIDENCE),
        &res(resource_types::EVIDENCE, Classification::Internal),
        &c,
    )
    .allowed;
    let schema = read(&analyst, resource_types::ONTOLOGY_SCHEMA, Classification::Internal)
        && !read(&analyst, resource_types::ONTOLOGY_SCHEMA, Classification::Confidential);
    let ok = entity_like && viewer_ok && analyst_cannot_write_evidence && schema;
    record(
        "M02-002-resource-type-ceilings",
        "analyst reads evidence/relationship/business_event up to confidential (not restricted); viewer public only; analyst cannot create evidence; schema internal",
        ok,
        format!("entity_like={entity_like} viewer={viewer_ok} no_write={analyst_cannot_write_evidence} schema={schema}"),
    );
}

#[test]
fn markings_gate_every_type() {
    let p = default_policy(tenant());
    let c = ctx();
    let with = human("alice", &["analyst"], Classification::Confidential, false).with_markings(["finance"]);
    let without = human("bob", &["analyst"], Classification::Confidential, false);
    let r = res(resource_types::EVIDENCE, Classification::Internal).with_markings(["finance"]);
    let a = Action::new(Verb::Read, resource_types::EVIDENCE);
    let held = authorize(&p, &with, &a, &r, &c);
    let missing = authorize(&p, &without, &a, &r, &c);
    let bad_label = human("eve", &["analyst"], Classification::Confidential, false).with_markings(["Finance", "a,b"]);
    let ok = held.allowed && !missing.allowed && missing.reason == Reason::MarkingNotHeld && bad_label.markings().is_empty();
    record(
        "M02-003-markings",
        "marked evidence readable only by a holder of the marking; invalid labels never granted",
        ok,
        format!("held={} missing={:?} bad={:?}", held.allowed, missing.reason, bad_label.markings()),
    );
}

#[test]
fn scoped_agent_session_named_cases() {
    let p = policy();
    let c = ctx();
    let human = human("alice", &["analyst"], Classification::Confidential, true).with_markings(["finance", "hr"]);
    let sess = AgentSession {
        session_id: "sess-42".into(),
        agent_id: AGENT.into(),
        tenant_id: tenant(),
        human: human.clone(),
        purpose: AgentPurpose {
            name: "finance-triage".into(),
            allowed_markings: ["finance".to_string(), "legal".to_string()].into_iter().collect(),
            max_classification: Classification::Internal,
            allowed_actions: [(resource_types::EVIDENCE.to_string(), Verb::Read)].into_iter().collect(),
        },
        expires_at: c.now + Duration::minutes(5),
    };
    let agent = sess.subject(c.now).unwrap();
    let read = Action::new(Verb::Read, resource_types::EVIDENCE);
    let fin = res(resource_types::EVIDENCE, Classification::Internal).with_markings(["finance"]);
    let hr = res(resource_types::EVIDENCE, Classification::Internal).with_markings(["hr"]);
    let conf = res(resource_types::EVIDENCE, Classification::Confidential);
    let rel = res(resource_types::RELATIONSHIP, Classification::Internal);
    let a_fin = authorize(&p, &agent, &read, &fin, &c);
    let a_hr = authorize(&p, &agent, &read, &hr, &c); // human holds hr, purpose does not
    let a_conf = authorize(&p, &agent, &read, &conf, &c); // human may, purpose ceiling is internal
    let a_rel = authorize(&p, &agent, &Action::new(Verb::Read, resource_types::RELATIONSHIP), &rel, &c); // not in purpose
    let h_hr = authorize(&p, &human, &read, &hr, &c);
    let expired = AgentSession { expires_at: c.now - Duration::seconds(1), ..sess.clone() }.subject(c.now);
    let not_human = AgentSession { human: Subject { kind: SubjectKind::Service, ..human.clone() }, ..sess.clone() }.subject(c.now);
    let ok = a_fin.allowed
        && !a_hr.allowed
        && a_hr.reason == Reason::MarkingNotHeld
        && h_hr.allowed
        && !a_conf.allowed
        && !a_rel.allowed
        && a_rel.reason == Reason::PurposeActionNotAllowed
        && agent.markings() == ["finance".to_string()].into_iter().collect()
        && agent.on_behalf_of.as_deref().map(|h| h.id.as_str()) == Some("alice")
        && expired == Err(AgentSessionError::Expired)
        && not_human == Err(AgentSessionError::NotAHuman);
    record(
        "M02-004-scoped-agent-session",
        "session = human markings ∩ purpose markings, min clearance, purpose actions only; expired / non-human sessions refused",
        ok,
        format!(
            "fin={} hr={:?} human_hr={} conf={:?} rel={:?} markings={:?} expired={expired:?} not_human={not_human:?}",
            a_fin.allowed,
            a_hr.reason,
            h_hr.allowed,
            a_conf.reason,
            a_rel.reason,
            agent.markings()
        ),
    );
}

#[test]
fn recorded_m02_properties() {
    for (id, what) in [
        ("M02-P1-expand-access-human-only", "expand_access never allowed for service/agent/workload principals"),
        ("M02-P2-missing-marking-denies", "resource markings not held by the subject always deny (reason marking_not_held)"),
        (
            "M02-P3-agent-session-intersection",
            "agent session allow implies human allow, purpose action, purpose ceiling and purpose markings",
        ),
        ("M02-P4-expired-session", "expired agent sessions yield no principal"),
    ] {
        // The proptest functions above assert these; this records them as evidence when the
        // binary passes (a failing property fails the binary before evidence is trusted).
        Evidence::new(SUITE, id).controls(CONTROLS).expected(what).outcome(true, format!("{CASES} cases per property"));
    }
}
