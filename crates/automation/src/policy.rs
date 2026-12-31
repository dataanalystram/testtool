//! Resource types and role grants for automation. The central policy engine
//! (`axiom-authorization`, owner: security workstream) decides every request; this module only
//! supplies the grants a tenant installs, as the agent runtime and the catalog do.
//! M0.4: the resource types live in `axiom_authorization::resource_types` and the default policy
//! carries the author grants (`m04_grants`); [`automation_grants`] remains for tenants that map
//! other roles onto authoring, certifying and administering workflows.

use std::collections::BTreeSet;

use axiom_authorization::{Classification, Condition, FieldRule, RoleGrant, Verb};

/// A workflow definition (Create/Update = author; Approve = certify/publish; Administer = kill switch).
pub const WORKFLOW: &str = axiom_authorization::resource_types::WORKFLOW;
/// A run (Create = start manually; Read; Update = cancel; Approve = compensate).
pub const WORKFLOW_RUN: &str = axiom_authorization::resource_types::WORKFLOW_RUN;
/// A human approval step (Approve = decide).
pub const WORKFLOW_APPROVAL: &str = axiom_authorization::resource_types::WORKFLOW_APPROVAL;

/// Capability bound (after an Approve decision on the workflow) to publish a version.
pub const CERTIFY_CAPABILITY: &str = "automation.certify";
/// Capability bound (after an Approve decision on the approval) to decide an approval step.
pub const APPROVE_CAPABILITY: &str = "automation.approve";
/// Capability bound (after an Administer decision) to release a kill switch.
pub const ADMINISTER_CAPABILITY: &str = "automation.administer";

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

/// Grants for workflow authors (`author_role`), reviewers who certify workflows and decide
/// approval steps (`approver_role`, MFA) and automation administrators (`admin_role`, MFA).
pub fn automation_grants(author_role: &str, approver_role: &str, admin_role: &str) -> Vec<RoleGrant> {
    vec![
        grant(
            &format!("automation-{author_role}-workflows"),
            author_role,
            WORKFLOW,
            &[Verb::Read, Verb::List, Verb::Create, Verb::Update],
            Classification::Confidential,
            vec![],
        ),
        grant(
            &format!("automation-{author_role}-runs"),
            author_role,
            WORKFLOW_RUN,
            &[Verb::Read, Verb::List, Verb::Create, Verb::Update],
            Classification::Confidential,
            vec![],
        ),
        grant(
            &format!("automation-{approver_role}-certify"),
            approver_role,
            WORKFLOW,
            &[Verb::Read, Verb::List, Verb::Approve],
            Classification::Restricted,
            vec![Condition::RequireMfa],
        ),
        grant(
            &format!("automation-{approver_role}-runs"),
            approver_role,
            WORKFLOW_RUN,
            &[Verb::Read, Verb::List, Verb::Approve],
            Classification::Restricted,
            vec![Condition::RequireMfa],
        ),
        grant(
            &format!("automation-{approver_role}-approvals"),
            approver_role,
            WORKFLOW_APPROVAL,
            &[Verb::Read, Verb::List, Verb::Approve],
            Classification::Restricted,
            vec![Condition::RequireMfa],
        ),
        grant(
            &format!("automation-{admin_role}-admin"),
            admin_role,
            WORKFLOW,
            &[Verb::Read, Verb::List, Verb::Administer],
            Classification::Restricted,
            vec![Condition::RequireMfa],
        ),
    ]
}
