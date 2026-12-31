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
/// * reader: read/list assets up to Confidential (owner principals redacted) and create/read
///   its own access requests. The central default policy also lets analysts read the catalog
///   (every field), so a redacted reader must be a role without that default grant;
/// * steward: curate assets (and with them the glossary, tag policies, lineage, quality,
///   sources and discovery) up to Confidential, and review access requests. Approving a
///   request grants access, so it needs `ExpandAccess` (human-only in the central policy).
///
/// Restricted assets stay visible only to roles granted Restricted explicitly (the default
/// policy's MFA admin).
pub fn catalog_grants(reader_role: &str, steward_role: &str) -> Vec<RoleGrant> {
    let mut g = reader_grants(reader_role);
    g.extend(steward_grants(steward_role));
    g
}

/// The reader half of [`catalog_grants`]: metadata read with owner principals redacted.
pub fn reader_grants(reader_role: &str) -> Vec<RoleGrant> {
    use Verb::*;
    let c = Classification::Confidential;
    let read = [Read, List];
    let hide_owners: BTreeSet<String> = ["owners".to_string()].into_iter().collect();
    let (assets, own_requests) = (format!("catalog-reader-assets-{reader_role}"), format!("catalog-reader-own-requests-{reader_role}"));
    vec![
        grant(&assets, reader_role, ASSET_RESOURCE, &read, c, FieldRule::Except(hide_owners)),
        RoleGrant {
            conditions: vec![Condition::OwnerOnly],
            ..grant(&own_requests, reader_role, ACCESS_REQUEST_RESOURCE, &[Create, Read], c, FieldRule::All)
        },
    ]
}

/// The steward half of [`catalog_grants`]: curation and access-request review.
pub fn steward_grants(steward_role: &str) -> Vec<RoleGrant> {
    use Verb::*;
    let c = Classification::Confidential;
    let curate = [Read, List, Create, Update, Delete];
    // Approving a request grants access: ExpandAccess as well as Approve.
    let review = [Read, List, Create, Approve, ExpandAccess];
    vec![
        grant("catalog-steward-assets", steward_role, ASSET_RESOURCE, &curate, c, FieldRule::All),
        grant("catalog-steward-requests", steward_role, ACCESS_REQUEST_RESOURCE, &review, c, FieldRule::All),
    ]
}
