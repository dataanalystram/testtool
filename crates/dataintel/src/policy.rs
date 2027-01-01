//! Resource types and role grants for M10. The central policy engine (`axiom-authorization`,
//! owner: security workstream) decides every request; this module only supplies the grants a
//! tenant installs, as the M7b reconcile crate does. Requested from the security owner: add these
//! names to `axiom_authorization::resource_types` and these grants to the default policy.
//!
//! * `data_schema` - discovery snapshots, drift events, relationship proposals, capabilities,
//!   health (Update = test / discover / rotate a credential reference; Approve = decide a
//!   relationship proposal);
//! * `data_mapping` - mapping specs and versions (Create / Update = author and submit; Approve =
//!   approve or reject, data steward with MFA);
//! * `identity_link` - identity links and the review queue (Approve = decide a review item);
//! * `data_quality` - DQ metrics, reconciliation reports, provenance reads and the feed.
//!
//! Every approval is human-only (the engine's `no-machine-approve` deny rule) and separation of
//! duties (author != approver) is enforced by the workflow and again by the database.

use std::collections::BTreeSet;

use axiom_authorization::{Classification, Condition, FieldRule, RoleGrant, Verb};

pub const DATA_SCHEMA: &str = "data_schema";
pub const DATA_MAPPING: &str = "data_mapping";
pub const IDENTITY_LINK: &str = "identity_link";
pub const DATA_QUALITY: &str = "data_quality";

/// Every M10 resource type.
pub const RESOURCE_TYPES: [&str; 4] = [DATA_SCHEMA, DATA_MAPPING, IDENTITY_LINK, DATA_QUALITY];

fn grant(id: String, role: &str, rt: &str, v: &[Verb], conds: Vec<Condition>) -> RoleGrant {
    RoleGrant {
        id,
        role: role.into(),
        resource_type: rt.into(),
        verbs: v.iter().copied().collect::<BTreeSet<Verb>>(),
        max_classification: Classification::Confidential,
        conditions: conds,
        fields: FieldRule::All,
    }
}

/// Grants: `author_role` maps and reads; `steward_role` reads and approves (MFA);
/// `reader_role` reads.
pub fn dataintel_grants(author_role: &str, steward_role: &str, reader_role: &str) -> Vec<RoleGrant> {
    use Verb::{Approve, Create, List, Read, Update};
    let mut g = Vec::new();
    for rt in RESOURCE_TYPES {
        g.push(grant(format!("dataintel-{author_role}-{rt}-read"), author_role, rt, &[Read, List], vec![]));
        g.push(grant(format!("dataintel-{steward_role}-{rt}-read"), steward_role, rt, &[Read, List], vec![]));
        g.push(grant(format!("dataintel-{reader_role}-{rt}-read"), reader_role, rt, &[Read, List], vec![]));
    }
    g.push(grant(format!("dataintel-{author_role}-mapping-write"), author_role, DATA_MAPPING, &[Create, Update], vec![]));
    // Operate connections (test, discover, rotate a credential reference - the database also
    // requires an MFA human for rotation), run DQ / reconciliation and identity matching.
    g.push(grant(format!("dataintel-{author_role}-schema-operate"), author_role, DATA_SCHEMA, &[Update], vec![]));
    g.push(grant(format!("dataintel-{author_role}-quality-run"), author_role, DATA_QUALITY, &[Create], vec![]));
    g.push(grant(format!("dataintel-{author_role}-identity-run"), author_role, IDENTITY_LINK, &[Create], vec![]));
    for rt in [DATA_SCHEMA, DATA_MAPPING, IDENTITY_LINK] {
        g.push(grant(format!("dataintel-{steward_role}-{rt}-approve"), steward_role, rt, &[Approve], vec![Condition::RequireMfa]));
    }
    g
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn least_privilege_grants() {
        let g = dataintel_grants("ontology_admin", "data_steward", "analyst");
        let has = |role: &str, rt: &str, v: Verb| g.iter().any(|x| x.role == role && x.resource_type == rt && x.verbs.contains(&v));
        assert!(has("ontology_admin", DATA_MAPPING, Verb::Create) && !has("ontology_admin", DATA_MAPPING, Verb::Approve));
        assert!(has("data_steward", DATA_MAPPING, Verb::Approve) && !has("data_steward", DATA_MAPPING, Verb::Create));
        assert!(!has("analyst", DATA_MAPPING, Verb::Create) && has("analyst", DATA_QUALITY, Verb::Read));
        assert!(g.iter().filter(|x| x.verbs.contains(&Verb::Approve)).all(|x| x.conditions.contains(&Condition::RequireMfa)));
        assert!(g.iter().all(|x| !x.verbs.contains(&Verb::Delete) && x.max_classification == Classification::Confidential));
        let ids: BTreeSet<&str> = g.iter().map(|x| x.id.as_str()).collect();
        assert_eq!(ids.len(), g.len(), "unique grant ids");
    }
}
