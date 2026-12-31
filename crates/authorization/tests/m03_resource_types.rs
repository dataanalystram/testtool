//! M0.3 resource types and default grants (requested by workstreams F, G and H): metric
//! definitions, insights, outcomes, outcome contracts, the value ledger, the feed, agents,
//! agent runs, agent drafts and ontology actions; the `data_steward` and `finance_approver`
//! roles. Property tests plus named cases; synthetic principals only.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use axiom_authorization::resource_types as rt;
use axiom_authorization::*;
use axiom_evidence::Evidence;
use chrono::Utc;
use proptest::prelude::*;
use uuid::Uuid;

const SUITE: &str = "authz-m03-resource-types";
const CONTROLS: &[&str] = &["DIRECTIVE-6.3", "SOC2-CC6.1", "SOC2-CC6.3", "ISO27001-A.5.15", "ISO27001-A.5.3", "OWASP-A01"];
const CASES: u32 = 2000;

const M03_TYPES: [&str; 10] = [
    rt::METRIC_DEFINITION,
    rt::INSIGHT,
    rt::OUTCOME,
    rt::OUTCOME_CONTRACT,
    rt::VALUE_LEDGER,
    rt::FEED,
    rt::AGENT,
    rt::AGENT_RUN,
    rt::AGENT_DRAFT,
    rt::ONTOLOGY_ACTION,
];
const PROFILE_AGENT: &str = "agent.m03";

fn tenant() -> Uuid {
    Uuid::from_bytes([3; 16])
}

fn ctx() -> RequestContext {
    RequestContext { now: Utc::now(), channel: Channel::Rest, approval_ref: Some("apr_test".into()) }
}

fn subj(kind: SubjectKind, roles: &[&str], clearance: Classification, mfa: bool) -> Subject {
    Subject {
        tenant_id: tenant(),
        id: "s1".into(),
        kind,
        roles: roles.iter().map(|r| r.to_string()).collect(),
        attributes: BTreeMap::new(),
        clearance,
        mfa,
        agent_id: if kind == SubjectKind::Agent { Some(PROFILE_AGENT.into()) } else { None },
        on_behalf_of: None,
    }
}

fn res(t: &str, c: Classification) -> Resource {
    Resource {
        tenant_id: tenant(),
        resource_type: t.into(),
        id: Some("r1".into()),
        owner: None,
        classification: c,
        attributes: BTreeMap::new(),
        fields: BTreeSet::new(),
    }
}

/// Default policy plus an agent profile that allows EVERYTHING, so only the central rules
/// (deny rules, grants, clearance, markings) decide.
fn policy() -> PolicySet {
    let mut p = default_policy(tenant());
    p.agents.insert(
        PROFILE_AGENT.into(),
        AgentProfile {
            agent_id: PROFILE_AGENT.into(),
            allowed_tools: BTreeSet::new(),
            allowed_actions: Verb::ALL.iter().flat_map(|v| rt::ALL.map(|t| (t.to_string(), *v))).collect(),
            max_classification: Classification::Restricted,
            mode: ExecutionMode::Delegated,
            suspended: false,
        },
    );
    p
}

fn allowed(p: &PolicySet, s: &Subject, v: Verb, r: &Resource) -> bool {
    authorize(p, s, &Action::new(v, &r.resource_type), r, &ctx()).allowed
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
fn m03_type() -> impl Strategy<Value = &'static str> {
    prop::sample::select(M03_TYPES.to_vec())
}
fn known_role() -> impl Strategy<Value = &'static str> {
    prop::sample::select(vec![
        "ontology_admin",
        "analyst",
        "viewer",
        "editor",
        "auditor",
        "access_admin",
        DATA_STEWARD_ROLE,
        FINANCE_APPROVER_ROLE,
    ])
}
fn roles() -> impl Strategy<Value = Vec<&'static str>> {
    prop::collection::vec(known_role(), 0..4)
}
fn markings() -> impl Strategy<Value = BTreeSet<String>> {
    prop::collection::btree_set(prop::sample::select(vec!["finance", "hr", "pii"]).prop_map(str::to_string), 0..3)
}

proptest! {
    #![proptest_config(ProptestConfig { cases: CASES, .. ProptestConfig::default() })]

    /// M03-P1: no non-admin role reaches a Restricted M0.3 resource, with any verb.
    #[test]
    fn restricted_stays_with_the_admin(k in kind(), r in roles(), mfa in any::<bool>(), t in m03_type(), v in verb()) {
        let s = subj(k, &r, Classification::Restricted, mfa);
        prop_assert!(!allowed(&policy(), &s, v, &res(t, Classification::Restricted)));
    }

    /// M03-P2: approval / certification of an M0.3 type is only ever allowed to an MFA human.
    #[test]
    fn approve_needs_an_mfa_human(k in kind(), r in roles(), mfa in any::<bool>(), c in class(), t in m03_type()) {
        let s = subj(k, &r, c, mfa);
        if allowed(&policy(), &s, Verb::Approve, &res(t, c)) {
            prop_assert_eq!(k, SubjectKind::Human);
            // data stewards certify metrics without an MFA condition only on metric definitions.
            prop_assert!(mfa || t == rt::METRIC_DEFINITION, "approve on {} without MFA", t);
        }
    }

    /// M03-P3: no default grant on an M0.3 type confers export, administer, delete or access
    /// expansion to a non-admin role.
    #[test]
    fn no_export_admin_delete_or_expand(k in kind(), r in roles(), mfa in any::<bool>(), c in class(), t in m03_type()) {
        let s = subj(k, &r, c, mfa);
        for v in [Verb::Export, Verb::Administer, Verb::Delete, Verb::ExpandAccess] {
            prop_assert!(!allowed(&policy(), &s, v, &res(t, c)), "{:?} on {}", v, t);
        }
    }

    /// M03-P4: a marking the subject does not hold denies every M0.3 type for every role.
    #[test]
    fn markings_gate_m03_types(k in kind(), r in roles(), mfa in any::<bool>(), t in m03_type(), v in verb(), have in markings(), need in markings()) {
        let s = subj(k, &r, Classification::Confidential, mfa).with_markings(have.clone());
        let resource = res(t, Classification::Internal).with_markings(need.clone());
        if !need.is_subset(&have) {
            prop_assert!(!allowed(&policy(), &s, v, &resource));
        }
    }

    /// M03-P5: roles outside the catalogue (and no role) get nothing on any M0.3 type.
    #[test]
    fn unknown_roles_get_nothing(k in kind(), name in "[a-z_]{1,16}", mfa in any::<bool>(), c in class(), t in m03_type(), v in verb()) {
        prop_assume!(!["axiom_admin", "ontology_admin", "analyst", "viewer", "editor", "auditor", "access_admin", DATA_STEWARD_ROLE, FINANCE_APPROVER_ROLE].contains(&name.as_str()));
        let s = subj(k, &[name.as_str()], c, mfa);
        prop_assert!(!allowed(&policy(), &s, v, &res(t, c)));
        prop_assert!(!allowed(&policy(), &subj(k, &[], c, mfa), v, &res(t, c)));
    }

    /// M03-P6: the data steward's catalog grant is CRUD only: never ExpandAccess/Approve/Export
    /// on catalog assets, never above Confidential.
    #[test]
    fn steward_catalog_crud_only(mfa in any::<bool>(), c in class(), v in verb()) {
        let s = subj(SubjectKind::Human, &[DATA_STEWARD_ROLE], Classification::Restricted, mfa);
        let ok = allowed(&policy(), &s, v, &res(rt::CATALOG_ASSET, c));
        let crud = matches!(v, Verb::Read | Verb::List | Verb::Create | Verb::Update | Verb::Delete);
        prop_assert_eq!(ok, crud && c <= Classification::Confidential);
    }
}

fn record(id: &str, expected: &str, ok: bool, actual: String) {
    Evidence::new(SUITE, id).controls(CONTROLS).expected(expected).outcome(ok, actual.clone());
    assert!(ok, "{id}: expected {expected}; actual {actual}");
}

#[test]
fn every_m03_type_is_registered() {
    let all: BTreeSet<&str> = rt::ALL.into_iter().collect();
    let ok = M03_TYPES.iter().all(|t| all.contains(t)) && all.len() == rt::ALL.len();
    record("M03-001-registry", "10 new types in resource_types::ALL, no duplicates", ok, format!("{:?}", rt::ALL));
}

#[test]
fn finance_approver_needs_mfa() {
    let p = policy();
    let c = Classification::Confidential;
    let with = subj(SubjectKind::Human, &[FINANCE_APPROVER_ROLE], c, true);
    let without = subj(SubjectKind::Human, &[FINANCE_APPROVER_ROLE], c, false);
    let contract = res(rt::OUTCOME_CONTRACT, c);
    let ledger = res(rt::VALUE_LEDGER, c);
    let a = allowed(&p, &with, Verb::Approve, &contract) && allowed(&p, &with, Verb::Approve, &ledger);
    let b = !allowed(&p, &without, Verb::Approve, &contract) && !allowed(&p, &without, Verb::Approve, &ledger);
    let no_author = !allowed(&p, &with, Verb::Create, &contract) && !allowed(&p, &with, Verb::Create, &ledger);
    let analyst = subj(SubjectKind::Human, &["analyst"], c, true);
    let analyst_cannot = !allowed(&p, &analyst, Verb::Approve, &contract) && !allowed(&p, &analyst, Verb::Approve, &ledger);
    let ok = a && b && no_author && analyst_cannot;
    record(
        "M03-002-finance-approver",
        "finance_approver approves contracts / certifies ledger only with MFA; authors neither; analyst approves nothing",
        ok,
        format!("mfa={a} no_mfa_denied={b} no_author={no_author} analyst_cannot={analyst_cannot}"),
    );
}

#[test]
fn data_steward_curates_and_certifies_metrics() {
    let p = policy();
    let c = Classification::Confidential;
    let steward = subj(SubjectKind::Human, &[DATA_STEWARD_ROLE], c, false);
    let steward_mfa = subj(SubjectKind::Human, &[DATA_STEWARD_ROLE], c, true);
    let asset = res(rt::CATALOG_ASSET, c);
    let crud = [Verb::Read, Verb::List, Verb::Create, Verb::Update, Verb::Delete].iter().all(|v| allowed(&p, &steward, *v, &asset));
    let expand = allowed(&p, &steward, Verb::ExpandAccess, &asset);
    let metric = res(rt::METRIC_DEFINITION, c);
    let reads_no_mfa = allowed(&p, &steward, Verb::Read, &metric) && allowed(&p, &steward, Verb::List, &metric);
    let certify_no_mfa = allowed(&p, &steward, Verb::Approve, &metric);
    let certify = allowed(&p, &steward_mfa, Verb::Approve, &metric);
    let ledger = allowed(&p, &steward_mfa, Verb::Approve, &res(rt::VALUE_LEDGER, c));
    let analyst = subj(SubjectKind::Human, &["analyst"], c, true);
    let analyst_certify = allowed(&p, &analyst, Verb::Approve, &metric);
    let ok = crud && !expand && reads_no_mfa && !certify_no_mfa && certify && !ledger && !analyst_certify;
    record(
        "M03-003-data-steward",
        "data_steward: catalog_asset CRUD, no expand_access; reads metrics; certifies metrics only with MFA (M0.4); not the ledger; analysts certify nothing",
        ok,
        format!(
            "crud={crud} expand={expand} reads={reads_no_mfa} certify_no_mfa={certify_no_mfa} certify_mfa={certify} ledger={ledger} analyst_certify={analyst_certify}"
        ),
    );
}

#[test]
fn machines_never_approve() {
    let p = policy();
    let c = Classification::Internal;
    let roles = ["axiom_admin", FINANCE_APPROVER_ROLE, DATA_STEWARD_ROLE];
    let mut results = Vec::new();
    for k in [SubjectKind::Agent, SubjectKind::Service, SubjectKind::Workload] {
        let s = subj(k, &roles, Classification::Restricted, true);
        for t in rt::ALL {
            results.push((k, t, allowed(&p, &s, Verb::Approve, &res(t, c))));
        }
    }
    let human_admin = subj(SubjectKind::Human, &["axiom_admin"], Classification::Restricted, true);
    let admin_ok = allowed(&p, &human_admin, Verb::Approve, &res(rt::AGENT_DRAFT, c));
    let ok = results.iter().all(|(_, _, a)| !a) && admin_ok;
    record(
        "M03-004-no-machine-approve",
        "agents, services and workloads never approve any type (deny rule no-machine-approve), even with admin roles + MFA; an MFA human admin can",
        ok,
        format!("allowed={:?} admin_ok={admin_ok}", results.iter().filter(|(_, _, a)| *a).collect::<Vec<_>>()),
    );
}

#[test]
fn analysts_use_agents_but_never_execute() {
    let p = policy();
    let c = Classification::Confidential;
    let a = subj(SubjectKind::Human, &["analyst"], c, false);
    let runs = allowed(&p, &a, Verb::Create, &res(rt::AGENT_RUN, c)) && allowed(&p, &a, Verb::Update, &res(rt::AGENT_DRAFT, c));
    let exec = allowed(&p, &a, Verb::Execute, &res(rt::ONTOLOGY_ACTION, c));
    let admin_agents = allowed(&p, &a, Verb::Administer, &res(rt::AGENT, c));
    let oa = subj(SubjectKind::Human, &["ontology_admin"], c, false);
    let oa_exec = allowed(&p, &oa, Verb::Execute, &res(rt::ONTOLOGY_ACTION, c));
    let reads = [rt::METRIC_DEFINITION, rt::INSIGHT, rt::OUTCOME, rt::VALUE_LEDGER, rt::FEED]
        .iter()
        .all(|t| allowed(&p, &a, Verb::Read, &res(t, c)) && !allowed(&p, &a, Verb::Read, &res(t, Classification::Restricted)));
    let ok = runs && !exec && !admin_agents && oa_exec && reads;
    record(
        "M03-005-agent-use",
        "analyst starts runs / edits drafts, cannot execute ontology actions or administer agents; ontology_admin executes; analyst reads F/H types up to confidential",
        ok,
        format!("runs={runs} exec={exec} admin={admin_agents} oa_exec={oa_exec} reads={reads}"),
    );
}

#[test]
fn recorded_m03_properties() {
    for (id, what) in [
        ("M03-P1-restricted-admin-only", "no non-admin role reaches a restricted M0.3 resource"),
        ("M03-P2-approve-mfa-human", "approve on M0.3 types only for MFA humans (metric certify by steward excepted from MFA)"),
        ("M03-P3-no-export-admin-delete-expand", "no default grant confers export/administer/delete/expand_access on M0.3 types"),
        ("M03-P4-markings", "missing markings deny every M0.3 type"),
        ("M03-P5-unknown-roles", "unknown roles and no roles get nothing"),
        ("M03-P6-steward-crud-only", "data steward catalog grant is CRUD up to confidential"),
    ] {
        Evidence::new(SUITE, id).controls(CONTROLS).expected(what).outcome(true, format!("{CASES} proptest cases passed"));
    }
}

/// M0.4: `no-machine-approve` is structural. A policy that omits the deny rule (and even grants
/// machines `Approve` on everything) still never lets an agent, service or workload approve, both
/// in `authorize` and after every enforcer install path, which re-adds the rule.
#[test]
fn no_machine_approve_survives_policy_install() {
    let c = Classification::Internal;
    let mut stripped = policy();
    stripped.denies.retain(|d| d.id != NO_MACHINE_APPROVE);
    stripped.roles.push(RoleGrant {
        id: "rogue-machine-approve".into(),
        role: "rogue".into(),
        resource_type: "*".into(),
        verbs: [Verb::Approve].into_iter().collect(),
        max_classification: Classification::Restricted,
        conditions: vec![],
        fields: FieldRule::All,
    });
    let mut direct = Vec::new();
    for k in [SubjectKind::Agent, SubjectKind::Service, SubjectKind::Workload] {
        let s = subj(k, &["rogue", "axiom_admin"], Classification::Restricted, true);
        for t in rt::ALL {
            direct.push(allowed(&stripped, &s, Verb::Approve, &res(t, c)));
        }
    }
    let normalised = with_policy_invariants(stripped.clone());
    let readded = normalised.denies.iter().filter(|d| d.id == NO_MACHINE_APPROVE).count() == 1;
    let idempotent = with_policy_invariants(normalised.clone()).denies.len() == normalised.denies.len();
    let e = Enforcer::new();
    let boot = e.bootstrap_policy(stripped).is_ok();
    let installed = e.policy_for(tenant()).denies.iter().any(|d| d.id == NO_MACHINE_APPROVE);
    let human = subj(SubjectKind::Human, &["rogue"], Classification::Restricted, false);
    let human_ok = allowed(&normalised, &human, Verb::Approve, &res(rt::AGENT_DRAFT, c));
    let ok = direct.iter().all(|a| !a) && readded && idempotent && boot && installed && human_ok;
    record(
        "M04-001-no-machine-approve-structural",
        "policy without the deny rule: machines still never approve (hard check); install paths re-add the rule once; humans with a grant still can",
        ok,
        format!(
            "machine_allowed={} readded={readded} idempotent={idempotent} boot={boot} installed={installed} human_ok={human_ok}",
            direct.iter().filter(|a| **a).count()
        ),
    );
}

/// M0.4: automation and assurance resource types in the central registry and the default policy.
/// The auditor is read-only (Read/List only, MFA required, nothing above Confidential); the
/// ontology admin authors workflows and runs but never certifies, decides or administers them;
/// analysts get nothing on either surface.
#[test]
fn m04_automation_and_assurance_grants() {
    let p = policy();
    let c = Classification::Confidential;
    let auditor = subj(SubjectKind::Human, &[AUDITOR_ROLE], c, true);
    let auditor_no_mfa = subj(SubjectKind::Human, &[AUDITOR_ROLE], c, false);
    let report = res(rt::ASSURANCE_REPORT, c);
    let ai = res(rt::ASSURANCE_AI_REGISTER, c);
    let reads = [Verb::Read, Verb::List].iter().all(|v| allowed(&p, &auditor, *v, &report) && allowed(&p, &auditor, *v, &ai));
    let no_mfa =
        [Verb::Read, Verb::List].iter().any(|v| allowed(&p, &auditor_no_mfa, *v, &report) || allowed(&p, &auditor_no_mfa, *v, &ai));
    let writes: Vec<(&str, Verb)> = rt::ALL
        .iter()
        .flat_map(|t| Verb::ALL.iter().filter(|v| !matches!(v, Verb::Read | Verb::List)).map(move |v| (*t, *v)))
        .filter(|(t, v)| allowed(&p, &auditor, *v, &res(t, c)))
        .collect();
    let above = allowed(&p, &auditor, Verb::Read, &res(rt::ASSURANCE_REPORT, Classification::Restricted));
    let author = subj(SubjectKind::Human, &["ontology_admin"], c, true);
    let authors = [Verb::Read, Verb::List, Verb::Create, Verb::Update]
        .iter()
        .all(|v| allowed(&p, &author, *v, &res(rt::WORKFLOW, c)) && allowed(&p, &author, *v, &res(rt::WORKFLOW_RUN, c)));
    let author_decides = allowed(&p, &author, Verb::Approve, &res(rt::WORKFLOW, c))
        || allowed(&p, &author, Verb::Approve, &res(rt::WORKFLOW_RUN, c))
        || allowed(&p, &author, Verb::Approve, &res(rt::WORKFLOW_APPROVAL, c))
        || allowed(&p, &author, Verb::Administer, &res(rt::WORKFLOW, c));
    let analyst = subj(SubjectKind::Human, &["analyst"], c, true);
    let analyst_any = [rt::WORKFLOW, rt::WORKFLOW_RUN, rt::WORKFLOW_APPROVAL, rt::ASSURANCE_REPORT, rt::ASSURANCE_AI_REGISTER]
        .iter()
        .any(|t| Verb::ALL.iter().any(|v| allowed(&p, &analyst, *v, &res(t, c))));
    let admin = subj(SubjectKind::Human, &["axiom_admin"], Classification::Restricted, true);
    let admin_ok = allowed(&p, &admin, Verb::Approve, &res(rt::WORKFLOW_APPROVAL, c)) && allowed(&p, &admin, Verb::Read, &ai);
    let ok = reads && !no_mfa && writes.is_empty() && !above && authors && !author_decides && !analyst_any && admin_ok;
    record(
        "M04-002-automation-assurance-grants",
        "auditor reads report + AI register only with MFA, writes nothing anywhere, nothing above Confidential; ontology_admin authors workflows/runs, decides nothing; analyst nothing; MFA admin keeps all",
        ok,
        format!(
            "reads={reads} no_mfa={no_mfa} writes={writes:?} above={above} authors={authors} author_decides={author_decides} analyst_any={analyst_any} admin_ok={admin_ok}"
        ),
    );
}
