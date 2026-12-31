//! Asset visibility and field redaction, decided by the central authorization crate.
//!
//! Every catalog read asks [`axiom_authorization::authorize`] about the asset itself, with its
//! EFFECTIVE classification (declared level raised by every sensitivity label it carries,
//! including labels propagated through lineage). A hidden asset is treated exactly like a
//! missing one by every caller of this module: it is not returned, not expanded, not counted.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axiom_authorization::{Action, Channel, Classification, PolicySet, RequestContext, Resource, Subject, Verb, authorize};
use chrono::{DateTime, Utc};
use serde::Serialize;
use uuid::Uuid;

use crate::model::{AssetStatus, AssetType};

/// Authorization resource type of catalog assets (metadata, not the data itself). Shared
/// name of the central policy (`axiom_authorization::resource_types::CATALOG_ASSET`); every
/// catalog curation operation (glossary, tag policies, lineage, quality, sources, discovery)
/// is authorised as an operation on catalog assets.
pub const ASSET_RESOURCE: &str = axiom_authorization::resource_types::CATALOG_ASSET;
/// Shared name of access requests (`axiom_authorization::resource_types::ACCESS_REQUEST`).
pub const ACCESS_REQUEST_RESOURCE: &str = axiom_authorization::resource_types::ACCESS_REQUEST;
/// Resource attribute carrying the record's markings (the central reserved attribute).
pub const MARKINGS_ATTR: &str = axiom_authorization::MARKINGS_ATTR;

/// Audit subjects (resource_type of audit events) for catalog areas. These label audit
/// records only; authorisation always uses [`ASSET_RESOURCE`] / [`ACCESS_REQUEST_RESOURCE`].
pub const GLOSSARY_RESOURCE: &str = "catalog_glossary";
pub const TAG_POLICY_RESOURCE: &str = "catalog_tag_policy";
pub const LINEAGE_RESOURCE: &str = "catalog_lineage";
pub const QUALITY_RESOURCE: &str = "catalog_quality";
pub const SOURCE_RESOURCE: &str = "catalog_source";
pub const DISCOVERY_RESOURCE: &str = "catalog_discovery";

/// Valid marking label: lowercase `[a-z0-9_-]`, 1..=64 (same rule as the central policy).
pub fn valid_marking(m: &str) -> bool {
    (1..=64).contains(&m.len()) && m.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Metadata fields of an asset that a field rule may redact. Identity fields (id, type,
/// qualified name, name, certification, status) are always shown with a visible asset.
pub const REDACTABLE_FIELDS: [&str; 7] = ["description", "attributes", "tags", "classifications", "owners", "terms", "quality"];

/// What the security decision needs to know about an asset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AssetSec {
    pub id: Uuid,
    pub asset_type: AssetType,
    /// Technical owner principal (for owner-only conditions).
    pub owner: Option<String>,
    pub effective_classification: Classification,
    pub domain: Option<String>,
    pub status: AssetStatus,
    /// Effective markings: the asset's own plus every marking of the data it derives from.
    pub markings: BTreeSet<String>,
}

/// Decides visibility for one caller.
pub trait Visibility {
    /// May the caller see this asset at all?
    fn visible(&self, a: &AssetSec) -> bool;
}

/// A caller of the catalog: the authorization subject and its tenant's policy.
#[derive(Debug, Clone)]
pub struct Viewer {
    pub subject: Subject,
    pub policy: Arc<PolicySet>,
    pub now: DateTime<Utc>,
    pub channel: Channel,
}

impl Viewer {
    pub fn new(subject: Subject, policy: Arc<PolicySet>) -> Self {
        Self { subject, policy, now: Utc::now(), channel: Channel::Rest }
    }

    pub fn with_channel(mut self, c: Channel) -> Self {
        self.channel = c;
        self
    }

    pub fn ctx(&self) -> RequestContext {
        RequestContext { now: self.now, channel: self.channel, approval_ref: None }
    }

    /// The authorization resource for an asset. `fields` lists the metadata fields requested.
    pub fn resource(&self, a: &AssetSec, fields: &[&str]) -> Resource {
        let mut attributes = BTreeMap::new();
        attributes.insert("asset_type".to_string(), a.asset_type.as_str().to_string());
        if let Some(d) = &a.domain {
            attributes.insert("domain".to_string(), d.clone());
        }
        if !a.markings.is_empty() {
            attributes.insert(MARKINGS_ATTR.to_string(), a.markings.iter().cloned().collect::<Vec<_>>().join(","));
        }
        Resource {
            tenant_id: self.subject.tenant_id,
            resource_type: ASSET_RESOURCE.into(),
            id: Some(a.id.to_string()),
            owner: a.owner.clone(),
            classification: a.effective_classification,
            attributes,
            fields: fields.iter().map(|f| f.to_string()).collect(),
        }
    }

    /// Decision for `verb` on the asset.
    pub fn allowed(&self, verb: Verb, a: &AssetSec) -> bool {
        authorize(&self.policy, &self.subject, &Action::new(verb, ASSET_RESOURCE), &self.resource(a, &[]), &self.ctx()).allowed
    }

    /// `None` when the asset is hidden; otherwise the redactable fields the caller may see.
    pub fn visible_fields(&self, a: &AssetSec) -> Option<BTreeSet<String>> {
        let d = authorize(
            &self.policy,
            &self.subject,
            &Action::new(Verb::Read, ASSET_RESOURCE),
            &self.resource(a, &REDACTABLE_FIELDS),
            &self.ctx(),
        );
        if !d.allowed {
            return None;
        }
        Some(d.obligations.visible_fields.unwrap_or_else(|| REDACTABLE_FIELDS.iter().map(|f| f.to_string()).collect()))
    }

    /// Type-level decision on a non-asset catalog resource (glossary, tag policy, ...).
    pub fn may(&self, verb: Verb, resource_type: &str) -> bool {
        let r = Resource {
            tenant_id: self.subject.tenant_id,
            resource_type: resource_type.into(),
            id: None,
            owner: None,
            classification: Classification::Internal,
            attributes: BTreeMap::new(),
            fields: BTreeSet::new(),
        };
        authorize(&self.policy, &self.subject, &Action::new(verb, resource_type), &r, &self.ctx()).allowed
    }
}

impl Visibility for Viewer {
    fn visible(&self, a: &AssetSec) -> bool {
        a.status != AssetStatus::Removed && self.allowed(Verb::Read, a)
    }
}

/// Test/fixture visibility: an explicit allow-list of asset ids.
#[derive(Debug, Clone, Default)]
pub struct AllowList(pub BTreeSet<Uuid>);

impl Visibility for AllowList {
    fn visible(&self, a: &AssetSec) -> bool {
        self.0.contains(&a.id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{catalog_grants, reader_grants};
    use axiom_authorization::{SubjectKind, default_policy};

    fn viewer(roles: &[&str], clearance: Classification) -> Viewer {
        let t = Uuid::from_u128(7);
        let mut p = default_policy(t);
        p.roles.extend(catalog_grants("analyst", "data_steward"));
        p.roles.extend(reader_grants("catalog_reader"));
        Viewer::new(
            Subject {
                tenant_id: t,
                id: "u1".into(),
                kind: SubjectKind::Human,
                roles: roles.iter().map(|r| r.to_string()).collect(),
                attributes: BTreeMap::new(),
                clearance,
                mfa: false,
                agent_id: None,
                on_behalf_of: None,
            },
            Arc::new(p),
        )
    }

    fn asset(c: Classification) -> AssetSec {
        AssetSec {
            id: Uuid::from_u128(1),
            asset_type: AssetType::Table,
            owner: None,
            effective_classification: c,
            domain: None,
            status: AssetStatus::Active,
            markings: BTreeSet::new(),
        }
    }

    #[test]
    fn clearance_hides_restricted_assets() {
        let v = viewer(&["analyst"], Classification::Confidential);
        assert!(v.visible(&asset(Classification::Confidential)));
        assert!(!v.visible(&asset(Classification::Restricted)));
        assert!(v.visible_fields(&asset(Classification::Restricted)).is_none());
    }

    #[test]
    fn no_role_no_visibility_and_removed_is_hidden() {
        let v = viewer(&["viewer"], Classification::Internal);
        assert!(!v.visible(&asset(Classification::Public)));
        let a = viewer(&["analyst"], Classification::Confidential);
        let mut r = asset(Classification::Internal);
        r.status = AssetStatus::Removed;
        assert!(!a.visible(&r));
    }

    #[test]
    fn analysts_cannot_curate_but_stewards_can() {
        let a = viewer(&["analyst"], Classification::Confidential);
        let s = viewer(&["data_steward"], Classification::Confidential);
        assert!(!a.allowed(Verb::Update, &asset(Classification::Internal)));
        assert!(s.allowed(Verb::Update, &asset(Classification::Internal)));
        assert!(s.may(Verb::Create, ASSET_RESOURCE));
        assert!(!a.may(Verb::Create, ASSET_RESOURCE));
        assert!(s.may(Verb::Approve, ACCESS_REQUEST_RESOURCE));
        assert!(!a.may(Verb::Approve, ACCESS_REQUEST_RESOURCE));
        assert!(s.may(Verb::ExpandAccess, ACCESS_REQUEST_RESOURCE), "approving a request expands access");
        assert!(!a.may(Verb::ExpandAccess, ACCESS_REQUEST_RESOURCE));
    }

    #[test]
    fn markings_travel_as_the_reserved_attribute() {
        assert!(valid_marking("finance") && valid_marking("eu-pii_2") && !valid_marking("Finance") && !valid_marking("a,b"));
        let v = viewer(&["analyst"], Classification::Confidential);
        let mut a = asset(Classification::Internal);
        a.markings = ["finance".to_string(), "hr".to_string()].into_iter().collect();
        assert_eq!(v.resource(&a, &[]).attributes.get(MARKINGS_ATTR).map(String::as_str), Some("finance,hr"));
    }

    #[test]
    fn reader_field_rule_redacts_owners() {
        // A dedicated metadata-reader role (the central default lets analysts see every field).
        let r = viewer(&["catalog_reader"], Classification::Confidential);
        let f = r.visible_fields(&asset(Classification::Internal)).unwrap();
        assert!(f.contains("description"));
        assert!(!f.contains("owners"), "reader grant hides owner principals");
    }

    #[test]
    fn shared_names_come_from_the_central_policy() {
        assert_eq!(ASSET_RESOURCE, "catalog_asset");
        assert_eq!(ACCESS_REQUEST_RESOURCE, "access_request");
        assert_eq!(MARKINGS_ATTR, "axiom.markings");
    }
}
