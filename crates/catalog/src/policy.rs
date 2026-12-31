//! The catalog role grants a tenant policy needs. The authorization crate (owned by the security
//! workstream) holds the default policy; these grants are proposed for inclusion there and are
//! installed explicitly by tests and provisioning until then.

use std::collections::BTreeSet;

use axiom_authorization::{Classification, Condition, FieldRule, RoleGrant, Verb};

use crate::security::{ACCESS_REQUEST_RESOURCE, ASSET_RESOURCE};

fn grant(id: &str, role: &str, rt: &str, verbs: &[Verb], max: Classification, fields: FieldRule) -> RoleGrant {
    RoleGrant {
        id: id.into(),
        role: role.into(),
        resource_type: rt.into(),
        verbs: verbs.iter().copied().collect(),
        max_classification: max,
        conditions: vec![],
        fields,
    }
}

/// Grants for a metadata reader role and a data steward role.
///
/// * reader: read/list assets up to Confidential (owner principals redacted); the central
///   default policy already lets analysts read the catalog and create/read their own access
///   requests;
/// * steward: curate assets (and with them the glossary, tag policies, lineage, quality,
///   sources and discovery) up to Confidential, and review access requests.
///
/// Restricted assets stay visible only to roles granted Restricted explicitly (the default
/// policy's MFA admin).
pub fn catalog_grants(reader_role: &str, steward_role: &str) -> Vec<RoleGrant> {
    use Verb::*;
    let c = Classification::Confidential;
    let read = [Read, List];
    let curate = [Read, List, Create, Update, Delete];
    let hide_owners: BTreeSet<String> = ["owners".to_string()].into_iter().collect();
    vec![
        grant("catalog-reader-assets", reader_role, ASSET_RESOURCE, &read, c, FieldRule::Except(hide_owners)),
        RoleGrant {
            conditions: vec![Condition::OwnerOnly],
            ..grant("catalog-reader-own-requests", reader_role, ACCESS_REQUEST_RESOURCE, &[Create, Read], c, FieldRule::All)
        },
        grant("catalog-steward-assets", steward_role, ASSET_RESOURCE, &curate, c, FieldRule::All),
        grant("catalog-steward-requests", steward_role, ACCESS_REQUEST_RESOURCE, &[Read, List, Create, Approve], c, FieldRule::All),
    ]
}
