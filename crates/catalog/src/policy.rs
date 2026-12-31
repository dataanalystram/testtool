//! The catalog role grants a tenant policy needs. The authorization crate (owned by the security
//! workstream) holds the default policy; these grants are proposed for inclusion there and are
//! installed explicitly by tests and provisioning until then.

use std::collections::BTreeSet;

use axiom_authorization::{Classification, FieldRule, RoleGrant, Verb};

use crate::security::{
    ACCESS_REQUEST_RESOURCE, ASSET_RESOURCE, DISCOVERY_RESOURCE, GLOSSARY_RESOURCE, LINEAGE_RESOURCE, QUALITY_RESOURCE, SOURCE_RESOURCE,
    TAG_POLICY_RESOURCE,
};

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
/// * reader: read/list assets up to Confidential (owner principals redacted), read the
///   glossary, tag policies, lineage and quality, and create access requests;
/// * steward: curate assets, glossary, tag policies, lineage, quality and sources up to
///   Confidential, ingest discovery events, and approve access requests.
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
        grant("catalog-reader-glossary", reader_role, GLOSSARY_RESOURCE, &read, c, FieldRule::All),
        grant("catalog-reader-tag-policies", reader_role, TAG_POLICY_RESOURCE, &read, c, FieldRule::All),
        grant("catalog-reader-lineage", reader_role, LINEAGE_RESOURCE, &read, c, FieldRule::All),
        grant("catalog-reader-quality", reader_role, QUALITY_RESOURCE, &read, c, FieldRule::All),
        grant("catalog-reader-sources", reader_role, SOURCE_RESOURCE, &read, c, FieldRule::All),
        grant("catalog-reader-requests", reader_role, ACCESS_REQUEST_RESOURCE, &[Read, List, Create], c, FieldRule::All),
        grant("catalog-steward-assets", steward_role, ASSET_RESOURCE, &curate, c, FieldRule::All),
        grant("catalog-steward-glossary", steward_role, GLOSSARY_RESOURCE, &curate, c, FieldRule::All),
        grant("catalog-steward-tag-policies", steward_role, TAG_POLICY_RESOURCE, &curate, c, FieldRule::All),
        grant("catalog-steward-lineage", steward_role, LINEAGE_RESOURCE, &curate, c, FieldRule::All),
        grant("catalog-steward-quality", steward_role, QUALITY_RESOURCE, &curate, c, FieldRule::All),
        grant("catalog-steward-sources", steward_role, SOURCE_RESOURCE, &curate, c, FieldRule::All),
        grant("catalog-steward-discovery", steward_role, DISCOVERY_RESOURCE, &[Create], c, FieldRule::All),
        grant("catalog-steward-requests", steward_role, ACCESS_REQUEST_RESOURCE, &[Read, List, Create, Approve], c, FieldRule::All),
    ]
}
