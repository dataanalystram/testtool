//! Resource types and role grants for M10. The central policy engine (`axiom-authorization`,
//! owner: security workstream) decides every request. The four M10 resource types live in the
//! central registry (`axiom_authorization::resource_types`) and their grants are part of the
//! tenant default policy (`axiom_authorization::m10_grants`, chained into `default_policy`), so no
//! tenant and no test installs them by hand.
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

pub use axiom_authorization::m10_grants;
pub use axiom_authorization::resource_types::{DATA_MAPPING, DATA_QUALITY, DATA_SCHEMA, IDENTITY_LINK};

/// Every M10 resource type.
pub const RESOURCE_TYPES: [&str; 4] = [DATA_SCHEMA, DATA_MAPPING, IDENTITY_LINK, DATA_QUALITY];

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use axiom_authorization::{
        Action, Channel, Classification, Condition, RequestContext, Resource, Subject, SubjectKind, Verb, authorize, default_policy,
        resource_types,
    };
    use chrono::Utc;
    use uuid::Uuid;

    use super::*;

    fn tenant() -> Uuid {
        Uuid::from_bytes([10; 16])
    }

    fn subj(kind: SubjectKind, roles: &[&str], mfa: bool) -> Subject {
        Subject {
            tenant_id: tenant(),
            id: "s1".into(),
            kind,
            roles: roles.iter().map(|r| r.to_string()).collect(),
            attributes: BTreeMap::new(),
            clearance: Classification::Confidential,
            mfa,
            agent_id: None,
            on_behalf_of: None,
        }
    }

    fn allowed(s: &Subject, v: Verb, t: &str) -> bool {
        let r = Resource {
            tenant_id: tenant(),
            resource_type: t.into(),
            id: Some("r1".into()),
            owner: None,
            classification: Classification::Internal,
            attributes: BTreeMap::new(),
            fields: BTreeSet::new(),
        };
        let ctx = RequestContext { now: Utc::now(), channel: Channel::Rest, approval_ref: None };
        authorize(&default_policy(tenant()), s, &Action::new(v, t), &r, &ctx).allowed
    }

    #[test]
    fn m10_types_registered_centrally() {
        assert!(RESOURCE_TYPES.iter().all(|t| resource_types::ALL.contains(t)));
        let p = default_policy(tenant());
        assert!(RESOURCE_TYPES.iter().all(|t| p.roles.iter().any(|g| g.resource_type == *t)), "grants are in the default policy");
    }

    #[test]
    fn least_privilege_grants() {
        let g = m10_grants();
        let has = |role: &str, rt: &str, v: Verb| g.iter().any(|x| x.role == role && x.resource_type == rt && x.verbs.contains(&v));
        assert!(has("ontology_admin", DATA_MAPPING, Verb::Create) && !has("ontology_admin", DATA_MAPPING, Verb::Approve));
        assert!(has("data_steward", DATA_MAPPING, Verb::Approve) && !has("data_steward", DATA_MAPPING, Verb::Create));
        assert!(!has("analyst", DATA_MAPPING, Verb::Create) && has("analyst", DATA_QUALITY, Verb::Read));
        assert!(g.iter().filter(|x| x.verbs.contains(&Verb::Approve)).all(|x| x.conditions.contains(&Condition::RequireMfa)));
        assert!(g.iter().all(|x| !x.verbs.contains(&Verb::Delete) && x.max_classification == Classification::Confidential));
        let ids: BTreeSet<&str> = g.iter().map(|x| x.id.as_str()).collect();
        assert_eq!(ids.len(), g.len(), "unique grant ids");
    }

    #[test]
    fn default_policy_decisions_stay_default_deny() {
        let human = |roles: &[&str], mfa| subj(SubjectKind::Human, roles, mfa);
        // Author: reads, authors, operates; never approves or deletes.
        let author = human(&["ontology_admin"], true);
        assert!(allowed(&author, Verb::Create, DATA_MAPPING) && allowed(&author, Verb::Update, DATA_SCHEMA));
        assert!(RESOURCE_TYPES.iter().all(|t| !allowed(&author, Verb::Approve, t) && !allowed(&author, Verb::Delete, t)));
        // Steward: approves only with MFA; never authors.
        assert!(allowed(&human(&["data_steward"], true), Verb::Approve, DATA_MAPPING));
        assert!(!allowed(&human(&["data_steward"], false), Verb::Approve, DATA_MAPPING));
        assert!(!allowed(&human(&["data_steward"], true), Verb::Create, DATA_MAPPING));
        // Reader: read/list only.
        let reader = human(&["analyst"], true);
        assert!(RESOURCE_TYPES.iter().all(|t| allowed(&reader, Verb::Read, t) && !allowed(&reader, Verb::Update, t)));
        // Roles without a grant, and no roles at all: nothing (default deny).
        for roles in [&["viewer"][..], &["auditor"][..], &["finance_approver"][..], &[][..]] {
            let s = human(roles, true);
            assert!(RESOURCE_TYPES.iter().all(|t| Verb::ALL.iter().all(|v| !allowed(&s, *v, t))), "{roles:?}");
        }
        // Machines never approve, even with the steward role and MFA.
        let svc = subj(SubjectKind::Service, &["data_steward"], true);
        assert!(RESOURCE_TYPES.iter().all(|t| !allowed(&svc, Verb::Approve, t)));
    }
}
