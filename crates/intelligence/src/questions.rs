//! The five questions of the first business use case, answered from an [`Analysis`]:
//!
//! 1. Which customers have financial exposure?
//! 2. Which contracts are affected?
//! 3. Which projects or dependencies contribute to the risk?
//! 4. What source evidence supports the conclusion?
//! 5. Which information is the current user authorised to see?
//!
//! Answer 5 is stated WITHOUT revealing hidden data: it names object types the caller cannot
//! see at all (a definition-level fact from type markings) and the properties withheld on objects
//! the caller CAN see. It never counts hidden objects.

use std::collections::{BTreeMap, BTreeSet};

use axiom_ontology::{OntologyDefinition, SecurityContext};
use chrono::NaiveDate;
use serde::Serialize;
use uuid::Uuid;

use crate::calc::{Analysis, ContractRisk, MoneyByCurrency, ProjectContribution};
use crate::explain::EvidenceRef;
use crate::label::Label;
use crate::snapshot::Snapshot;

#[derive(Debug, Clone, Serialize)]
pub struct ExposedCustomer {
    pub customer_id: Uuid,
    pub customer: String,
    pub overdue_minor: MoneyByCurrency,
    pub overdue_label: Label,
    pub contract_value_at_risk_minor: MoneyByCurrency,
    pub contract_value_at_risk_label: Label,
    pub markings: BTreeSet<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VisibilityScope {
    /// Object types whose type-level markings the caller does not hold (definition-level).
    pub not_visible_types: Vec<String>,
    /// Properties withheld on objects the caller can see, per object type.
    pub redacted_properties: BTreeMap<String, BTreeSet<String>>,
    /// Markings the caller holds (from the identity provider).
    pub caller_markings: BTreeSet<String>,
    pub caller_clearance: String,
    /// Objects the answers were computed from (all visible to the caller).
    pub objects_considered: usize,
    pub statement: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Answers {
    pub as_of: NaiveDate,
    pub synthetic_data: bool,
    pub q1_customers_with_financial_exposure: Vec<ExposedCustomer>,
    pub q2_affected_contracts: Vec<ContractRisk>,
    pub q3_contributing_projects: Vec<ProjectContribution>,
    pub q4_evidence: Vec<EvidenceRef>,
    pub q5_visibility: VisibilityScope,
    /// Union of the markings of every input behind the answers.
    pub markings: BTreeSet<String>,
}

/// Answer the five questions. `snap` must be the snapshot `analysis` was computed from.
pub fn answer(analysis: &Analysis, snap: &Snapshot, sec: &SecurityContext, def: Option<&OntologyDefinition>) -> Answers {
    let q1 = analysis
        .exposure
        .iter()
        .map(|e| ExposedCustomer {
            customer_id: e.customer_id,
            customer: e.customer.clone(),
            overdue_minor: e.overdue.value.clone(),
            overdue_label: e.overdue.label,
            contract_value_at_risk_minor: e.contract_value_at_risk.value.clone(),
            contract_value_at_risk_label: e.contract_value_at_risk.label,
            markings: e.markings.clone(),
        })
        .collect();
    let q2: Vec<ContractRisk> = analysis.exposure.iter().flat_map(|e| e.affected_contracts.iter().cloned()).collect();
    let q3: Vec<ProjectContribution> = analysis.exposure.iter().flat_map(|e| e.contributing_projects.iter().cloned()).collect();
    let mut q4: Vec<EvidenceRef> = analysis.exposure.iter().flat_map(|e| e.evidence.iter().cloned()).collect();
    q4.sort();
    q4.dedup();
    let not_visible_types: Vec<String> = def
        .map(|d| {
            d.object_types
                .iter()
                .filter(|t| !t.markings.iter().all(|m| sec.markings.contains(m)))
                .map(|t| t.api_name.clone())
                .collect()
        })
        .unwrap_or_default();
    let mut redacted: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for o in snap.objects().filter(|o| !o.redacted_fields.is_empty()) {
        redacted.entry(o.object.object_type.clone()).or_default().extend(o.redacted_fields.iter().cloned());
    }
    let markings: BTreeSet<String> = analysis.exposure.iter().flat_map(|e| e.markings.iter().cloned()).collect();
    let statement = if not_visible_types.is_empty() && redacted.is_empty() {
        "every object type and property used by these answers is visible to you".to_string()
    } else {
        "answers are computed only from what you may see; object types you cannot see and withheld properties contribute nothing".to_string()
    };
    Answers {
        as_of: analysis.as_of,
        synthetic_data: analysis.synthetic_data,
        q1_customers_with_financial_exposure: q1,
        q2_affected_contracts: q2,
        q3_contributing_projects: q3,
        q4_evidence: q4,
        q5_visibility: VisibilityScope {
            not_visible_types,
            redacted_properties: redacted,
            caller_markings: sec.markings.clone(),
            caller_clearance: format!("{:?}", sec.subject.clearance).to_lowercase(),
            objects_considered: snap.len(),
            statement,
        },
        markings,
    }
}
