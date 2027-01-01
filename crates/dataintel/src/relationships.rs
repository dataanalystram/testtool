//! Relationship discovery: turn what connectors describe into PROPOSED relationships between
//! source objects. Sources, all from the discovered snapshot:
//!
//! * reference / lookup fields (`FieldSchema::references`): Salesforce `reference` fields with
//!   `referenceTo`, Gainsight GSID lookups, PostgreSQL foreign keys (`pg_constraint` contype `f`);
//! * relationships the vendor declares (`ObjectSchema::relationships`): Salesforce child
//!   relationships, HubSpot association definitions between object types.
//!
//! Nothing is linked automatically: each proposal is stored as `proposed` and becomes usable only
//! when a data steward approves it (and names the ontology link type it maps to).

use std::collections::BTreeMap;

use axiom_connector_sdk::schema::{Cardinality, ObjectSchema};
use serde::{Deserialize, Serialize};

/// Where a proposal came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposalSource {
    /// A reference / lookup / foreign-key field.
    ReferenceField,
    /// A relationship or association the vendor declares.
    Declared,
}

impl ProposalSource {
    pub fn as_str(self) -> &'static str {
        match self {
            ProposalSource::ReferenceField => "reference_field",
            ProposalSource::Declared => "declared",
        }
    }
}

/// One proposed relationship between two source objects of a connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelationshipProposal {
    pub from_object: String,
    pub from_field: Option<String>,
    pub to_object: String,
    pub cardinality: Cardinality,
    pub source: ProposalSource,
    pub name: Option<String>,
    /// Whether the target object is in the same snapshot (a dangling target stays proposable
    /// but is flagged).
    pub target_discovered: bool,
}

impl RelationshipProposal {
    /// Stable identity of a proposal within a connection.
    pub fn key(&self) -> String {
        format!("{}|{}|{}", self.from_object, self.from_field.as_deref().unwrap_or(""), self.to_object)
    }
}

pub fn cardinality_str(c: Cardinality) -> &'static str {
    match c {
        Cardinality::ManyToOne => "many_to_one",
        Cardinality::OneToMany => "one_to_many",
        Cardinality::ManyToMany => "many_to_many",
        Cardinality::Unknown => "unknown",
    }
}

/// Proposals from a snapshot's objects, de-duplicated by (from object, from field, to object);
/// a reference field wins over a declared relationship for the same triple.
pub fn propose(objects: &[ObjectSchema]) -> Vec<RelationshipProposal> {
    let known = |n: &str| objects.iter().any(|o| o.name == n);
    let mut by_key: BTreeMap<String, RelationshipProposal> = BTreeMap::new();
    for o in objects {
        for f in &o.fields {
            for t in &f.references {
                let p = RelationshipProposal {
                    from_object: o.name.clone(),
                    from_field: Some(f.name.clone()),
                    to_object: t.clone(),
                    cardinality: Cardinality::ManyToOne,
                    source: ProposalSource::ReferenceField,
                    name: None,
                    target_discovered: known(t.as_str()),
                };
                by_key.insert(p.key(), p);
            }
        }
    }
    for o in objects {
        for r in &o.relationships {
            let p = RelationshipProposal {
                from_object: r.from_object.clone(),
                from_field: r.from_field.clone(),
                to_object: r.to_object.clone(),
                cardinality: r.cardinality,
                source: ProposalSource::Declared,
                name: r.name.clone(),
                target_discovered: known(r.to_object.as_str()),
            };
            by_key.entry(p.key()).or_insert(p);
        }
    }
    by_key.into_values().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures;

    #[test]
    fn lookups_foreign_keys_and_associations_become_proposals() {
        let sf = propose(&[fixtures::salesforce_account(), fixtures::salesforce_renewal()]);
        let keys: Vec<String> = sf.iter().map(RelationshipProposal::key).collect();
        assert!(keys.contains(&"Account|ParentId|Account".to_string()), "{keys:?}");
        assert!(keys.contains(&"Synthetic_Renewal__c|Account__c|Account".to_string()));
        assert!(keys.contains(&"Account||Contact".to_string()), "child relationship");
        let parent = sf.iter().find(|p| p.key() == "Account|ParentId|Account").unwrap();
        assert_eq!(parent.source, ProposalSource::ReferenceField, "the reference field wins over the declared duplicate");
        assert!(!sf.iter().find(|p| p.to_object == "Contact").unwrap().target_discovered);

        let pg = propose(&[fixtures::postgres_accounts(), fixtures::postgres_orders()]);
        assert!(pg.iter().any(|p| p.key() == "public.orders|account_id|public.accounts" && p.target_discovered));

        let hs = propose(&[fixtures::hubspot_companies(), fixtures::hubspot_project()]);
        let a = hs.iter().find(|p| p.from_object == "2-9000001").unwrap();
        assert_eq!(
            (a.to_object.as_str(), a.source, a.name.as_deref()),
            ("0-2", ProposalSource::Declared, Some("synthetic_project_to_company"))
        );

        let gs = propose(&[fixtures::gainsight_company(), fixtures::gainsight_health()]);
        assert!(gs.iter().any(|p| p.key() == "Synthetic_Health__gc|Company_ID__gc|Company"));
        assert!(gs.iter().any(|p| p.key() == "Company|Csm|gsuser" && !p.target_discovered));
    }
}
