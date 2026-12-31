//! Resource types and role grants for the agent runtime. The central policy engine
//! (`axiom-authorization`, owner: security workstream) decides every request; this module only
//! supplies the grants a tenant installs for agents, as the catalog does for its resources.
//! Requested from the security owner: add these names to `axiom_authorization::resource_types`.

use std::collections::BTreeSet;

use axiom_authorization::{Classification, Condition, FieldRule, RoleGrant, Verb};

/// An agent definition (register, read, kill switch = Administer).
pub const AGENT: &str = "agent";
/// A run of an agent for a human (Create = start a run).
pub const AGENT_RUN: &str = "agent_run";
/// A draft (proposed action) awaiting human review.
pub const AGENT_DRAFT: &str = "agent_draft";
/// Execution of one typed ontology action. Execute = the agent session's write (with a recorded
/// human approval); Approve = the human decision.
pub const ONTOLOGY_ACTION: &str = "ontology_action";

fn verbs(v: &[Verb]) -> BTreeSet<Verb> {
    v.iter().copied().collect()
}

fn grant(id: &str, role: &str, rt: &str, v: &[Verb], max: Classification, conds: Vec<Condition>) -> RoleGrant {
    RoleGrant {
        id: id.into(),
        role: role.into(),
        resource_type: rt.into(),
        verbs: verbs(v),
        max_classification: max,
        conditions: conds,
        fields: FieldRule::All,
    }
}

/// Grants for people who use agents (`user_role`), people who review agent drafts
/// (`approver_role`, MFA required) and agent administrators (`admin_role`, MFA required).
/// `tools` are the tool names users' agents may call (each becomes `tool:<name>` Read).
pub fn agent_grants(user_role: &str, approver_role: &str, admin_role: &str, tools: &[&str]) -> Vec<RoleGrant> {
    let mut g = vec![
        grant(&format!("agents-{user_role}-read"), user_role, AGENT, &[Verb::Read, Verb::List], Classification::Confidential, vec![]),
        grant(
            &format!("agents-{user_role}-runs"),
            user_role,
            AGENT_RUN,
            &[Verb::Create, Verb::Read, Verb::List],
            Classification::Confidential,
            vec![],
        ),
        grant(
            &format!("agents-{user_role}-drafts"),
            user_role,
            AGENT_DRAFT,
            &[Verb::Read, Verb::List, Verb::Update],
            Classification::Confidential,
            vec![],
        ),
        // The human an agent acts for must also be allowed the write (intersection rule).
        grant(&format!("agents-{user_role}-execute"), user_role, ONTOLOGY_ACTION, &[Verb::Execute], Classification::Confidential, vec![]),
        grant(
            &format!("agents-{approver_role}-review"),
            approver_role,
            AGENT_DRAFT,
            &[Verb::Read, Verb::List, Verb::Approve],
            Classification::Restricted,
            vec![Condition::RequireMfa],
        ),
        grant(
            &format!("agents-{approver_role}-approve"),
            approver_role,
            ONTOLOGY_ACTION,
            &[Verb::Read, Verb::Approve],
            Classification::Restricted,
            vec![Condition::RequireMfa],
        ),
        grant(
            &format!("agents-{admin_role}-admin"),
            admin_role,
            AGENT,
            &[Verb::Read, Verb::List, Verb::Create, Verb::Update, Verb::Administer],
            Classification::Restricted,
            vec![Condition::RequireMfa],
        ),
    ];
    for t in tools {
        g.push(grant(
            &format!("agents-{user_role}-tool-{t}"),
            user_role,
            &format!("tool:{t}"),
            &[Verb::Read],
            Classification::Confidential,
            vec![],
        ));
    }
    g
}
