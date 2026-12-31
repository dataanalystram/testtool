//! Resource types and role grants for M7b. The central policy engine (`axiom-authorization`,
//! owner: security workstream) decides every request; this module only supplies the grants a
//! tenant installs, as the automation runtime does. Requested from the security owner: add these
//! names to `axiom_authorization::resource_types`.

use std::collections::BTreeSet;

use axiom_authorization::{Classification, Condition, FieldRule, RoleGrant, Verb};

/// A reconciliation rule (Create = author; Read / List; Execute = run it).
pub const RECONCILE_RULE: &str = "reconcile_rule";
/// A stored reconciliation run and its findings (Read / List; Create = propose a fix draft).
pub const RECONCILE_RUN: &str = "reconcile_run";
/// A scheduled discovery source and its snapshots / drift (Create / Update = configure).
pub const DISCOVERY_SOURCE: &str = "discovery_source";
/// A dry-run migration plan (Create = plan; Read / List).
pub const MIGRATION_PLAN: &str = "migration_plan";

fn grant(id: String, role: &str, rt: &str, v: &[Verb], max: Classification, conds: Vec<Condition>) -> RoleGrant {
    RoleGrant {
        id,
        role: role.into(),
        resource_type: rt.into(),
        verbs: v.iter().copied().collect::<BTreeSet<Verb>>(),
        max_classification: max,
        conditions: conds,
        fields: FieldRule::All,
    }
}

/// Grants for authors who define rules, sources and plans and run them (`author_role`), and for
/// readers of results (`reader_role`). Markings on every resource are enforced by the engine.
pub fn reconcile_grants(author_role: &str, reader_role: &str) -> Vec<RoleGrant> {
    let c = Classification::Confidential;
    vec![
        grant(
            format!("reconcile-{author_role}-rules"),
            author_role,
            RECONCILE_RULE,
            &[Verb::Read, Verb::List, Verb::Create, Verb::Execute],
            c,
            vec![],
        ),
        grant(format!("reconcile-{author_role}-runs"), author_role, RECONCILE_RUN, &[Verb::Read, Verb::List, Verb::Create], c, vec![]),
        grant(
            format!("reconcile-{author_role}-discovery"),
            author_role,
            DISCOVERY_SOURCE,
            &[Verb::Read, Verb::List, Verb::Create, Verb::Update],
            c,
            vec![],
        ),
        grant(
            format!("reconcile-{author_role}-migrations"),
            author_role,
            MIGRATION_PLAN,
            &[Verb::Read, Verb::List, Verb::Create],
            c,
            vec![],
        ),
        grant(format!("reconcile-{reader_role}-rules"), reader_role, RECONCILE_RULE, &[Verb::Read, Verb::List], c, vec![]),
        grant(format!("reconcile-{reader_role}-runs"), reader_role, RECONCILE_RUN, &[Verb::Read, Verb::List], c, vec![]),
        grant(format!("reconcile-{reader_role}-discovery"), reader_role, DISCOVERY_SOURCE, &[Verb::Read, Verb::List], c, vec![]),
    ]
}
