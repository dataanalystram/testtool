//! Mapping from the engine's definition model to the shared `axiom-contracts` ontology shapes
//! (contracts v0.1). The engine model is richer in places; the mapping is explicit about loss:
//!
//! * `Money` has no contract type yet: it maps to `Decimal` and the description says so
//!   (requested from INT as contracts v0.2).
//! * markings, assertion levels, source mappings and event types have no contract field yet;
//!   they are not carried (requested as contracts v0.2).
//! * `ObjectTypeDef::primary_key` is the title property when set, otherwise `id` (the stable
//!   Axiom entity id, which every object has).
//! * function contracts are unversioned in the engine and map to version `0.0.0`.
//! * an action that modifies properties (declared, or derived from its typed rules) maps to verb
//!   `update`, otherwise `execute`; a `function` rule maps to the contract's `function`; rules,
//!   submission criteria and notify / webhook effects have no contract field yet and are
//!   summarised in the description.
//! * `ObjectRef` maps to `EntityRef`, `Struct` to `Json`, and a multi-valued property to
//!   `Array` of its type (per-value provenance and reducers are not carried).
//! * unknown classification strings map to `restricted` (fail closed).

use axiom_contracts::authz::{Classification, Verb};
use axiom_contracts::ontology as c;

use crate::model::{ActionRule, ActionType, DataType, FunctionContract, Interface, LinkType, ObjectType, OntologyDefinition, PropertyDef};

pub fn classification(s: Option<&str>) -> Classification {
    match s {
        None => Classification::Internal,
        Some(s) => axiom_authorization::Classification::parse(s).map(Classification::from).unwrap_or(Classification::Restricted),
    }
}

pub fn data_type(t: &DataType) -> c::DataType {
    match t {
        DataType::String => c::DataType::String,
        DataType::Integer => c::DataType::Integer,
        DataType::Decimal | DataType::Money => c::DataType::Decimal,
        DataType::Boolean => c::DataType::Boolean,
        DataType::Date => c::DataType::Date,
        DataType::Timestamp => c::DataType::Timestamp,
        DataType::Enum { values } => c::DataType::Enum { values: values.clone() },
        DataType::ObjectRef { object_type } => c::DataType::EntityRef { object_type: object_type.clone() },
        DataType::Struct { .. } => c::DataType::Json,
    }
}

fn property_type(p: &PropertyDef) -> c::DataType {
    let t = data_type(&p.data_type);
    if p.multi_valued { c::DataType::Array { items: Box::new(t) } } else { t }
}

fn display(api: &str, display: &str) -> String {
    if display.is_empty() { api.to_string() } else { display.to_string() }
}

fn describe(p: &PropertyDef) -> Option<String> {
    let mut d = p.description.clone();
    if p.data_type == DataType::Money {
        if !d.is_empty() {
            d.push(' ');
        }
        d.push_str("(money: integer minor units; contracts v0.1 has no money type)");
    }
    (!d.is_empty()).then_some(d)
}

pub fn property(p: &PropertyDef, shared: Option<&str>) -> c::PropertyDef {
    c::PropertyDef {
        api_name: p.api_name.clone(),
        display_name: display(&p.api_name, &p.display_name),
        data_type: property_type(p),
        required: p.required,
        classification: classification(p.classification.as_deref()),
        shared_property: shared.map(str::to_string),
        description: describe(p),
    }
}

pub fn shared_property(p: &PropertyDef) -> c::SharedProperty {
    c::SharedProperty {
        api_name: p.api_name.clone(),
        display_name: display(&p.api_name, &p.display_name),
        data_type: data_type(&p.data_type),
        classification: classification(p.classification.as_deref()),
        description: describe(p),
    }
}

pub fn interface(i: &Interface) -> c::InterfaceDef {
    c::InterfaceDef {
        api_name: i.api_name.clone(),
        display_name: display(&i.api_name, &i.display_name),
        properties: i.properties.clone(),
        extends: Vec::new(),
        description: None,
    }
}

pub fn object_type(d: &OntologyDefinition, t: &ObjectType) -> c::ObjectTypeDef {
    let mut properties: Vec<c::PropertyDef> = t.properties.iter().map(|p| property(p, None)).collect();
    properties.extend(t.shared_properties.iter().filter_map(|s| d.shared_property(s)).map(|p| property(p, Some(&p.api_name))));
    c::ObjectTypeDef {
        api_name: t.api_name.clone(),
        display_name: display(&t.api_name, &t.display_name),
        primary_key: t.title_property.clone().unwrap_or_else(|| "id".into()),
        title_property: t.title_property.clone(),
        properties,
        implements: t.implements.clone(),
        classification: classification(Some(&t.classification)),
        description: None,
    }
}

pub fn cardinality(card: crate::model::Cardinality) -> c::Cardinality {
    use crate::model::Cardinality as M;
    match card {
        M::OneToOne => c::Cardinality::OneToOne,
        M::OneToMany => c::Cardinality::OneToMany,
        M::ManyToOne => c::Cardinality::ManyToOne,
        M::ManyToMany => c::Cardinality::ManyToMany,
    }
}

pub fn link_type(l: &LinkType) -> c::LinkTypeDef {
    c::LinkTypeDef {
        api_name: l.api_name.clone(),
        display_name: display(&l.api_name, &l.display_name),
        source_object_type: l.source.clone(),
        target_object_type: l.target.clone(),
        cardinality: cardinality(l.cardinality),
        inverse_api_name: None,
        description: None,
    }
}

fn parameter(p: &PropertyDef) -> c::ParameterDef {
    c::ParameterDef { name: p.api_name.clone(), data_type: data_type(&p.data_type), required: p.required, description: describe(p) }
}

pub fn action_type(a: &ActionType) -> c::ActionTypeDef {
    c::ActionTypeDef {
        api_name: a.api_name.clone(),
        display_name: display(&a.api_name, &a.display_name),
        object_type: a.target.clone(),
        verb: if a.effective_modifies().is_empty() { Verb::Execute } else { Verb::Update },
        parameters: a.parameters.iter().map(parameter).collect(),
        requires_approval: a.requires_approval,
        function: a.rules.iter().find_map(|r| if let ActionRule::Function { function } = r { Some(function.clone()) } else { None }),
        description: action_description(a),
    }
}

fn action_description(a: &ActionType) -> Option<String> {
    let mut effects: Vec<String> = a.side_effects.clone();
    for r in &a.rules {
        match r {
            ActionRule::Notify { template, .. } => effects.push(format!("notify:{template}")),
            ActionRule::Webhook { connector, .. } => effects.push(format!("webhook:{connector}")),
            _ => {}
        }
    }
    let mut parts = Vec::new();
    if !effects.is_empty() {
        parts.push(format!("side effects: {}", effects.join(", ")));
    }
    if !a.rules.is_empty() {
        parts.push(format!("{} typed rule(s)", a.rules.len()));
    }
    if !a.submission_criteria.is_empty() {
        parts.push(format!("{} submission criterion/criteria", a.submission_criteria.len()));
    }
    (!parts.is_empty()).then(|| parts.join("; "))
}

pub fn function(f: &FunctionContract) -> c::FunctionContract {
    c::FunctionContract {
        api_name: f.api_name.clone(),
        version: "0.0.0".into(),
        inputs: f.inputs.iter().map(parameter).collect(),
        output: data_type(&f.output),
        side_effects: false,
        deterministic: f.deterministic,
        description: (!f.description.is_empty()).then(|| f.description.clone()),
    }
}

/// The definition's element lists in contract form (the version envelope - id, tenant, number,
/// state, timestamps - is filled by the store that owns them).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ContractElements {
    pub shared_properties: Vec<c::SharedProperty>,
    pub interfaces: Vec<c::InterfaceDef>,
    pub object_types: Vec<c::ObjectTypeDef>,
    pub link_types: Vec<c::LinkTypeDef>,
    pub action_types: Vec<c::ActionTypeDef>,
    pub functions: Vec<c::FunctionContract>,
}

pub fn elements(d: &OntologyDefinition) -> ContractElements {
    ContractElements {
        shared_properties: d.shared_properties.iter().map(shared_property).collect(),
        interfaces: d.interfaces.iter().map(interface).collect(),
        object_types: d.object_types.iter().map(|t| object_type(d, t)).collect(),
        link_types: d.link_types.iter().map(link_type).collect(),
        action_types: d.action_types.iter().map(action_type).collect(),
        functions: d.functions.iter().map(function).collect(),
    }
}

/// A complete contract `OntologyVersion` for a stored version.
pub fn version(
    d: &OntologyDefinition,
    id: c::OntologyVersionId,
    tenant: axiom_contracts::ids::TenantId,
    number: u32,
    published: bool,
    created_at: chrono::DateTime<chrono::Utc>,
) -> c::OntologyVersion {
    let e = elements(d);
    c::OntologyVersion {
        id,
        tenant_id: tenant,
        number,
        state: if published { c::OntologyVersionState::Published } else { c::OntologyVersionState::Draft },
        created_at,
        published_at: None,
        published_by: None,
        shared_properties: e.shared_properties,
        interfaces: e.interfaces,
        object_types: e.object_types,
        link_types: e.link_types,
        action_types: e.action_types,
        functions: e.functions,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classification_fails_closed_and_money_is_described() {
        assert_eq!(classification(Some("bogus")), Classification::Restricted);
        assert_eq!(classification(Some("public")), Classification::Public);
        let p = PropertyDef {
            api_name: "amount".into(),
            display_name: String::new(),
            data_type: DataType::Money,
            required: true,
            classification: Some("confidential".into()),
            description: String::new(),
            ..Default::default()
        };
        let cp = property(&p, None);
        assert_eq!(cp.data_type, c::DataType::Decimal);
        assert!(cp.description.unwrap_or_default().contains("money"));
        assert_eq!(cp.classification, Classification::Confidential);
        assert!(axiom_contracts::ontology::is_valid_api_name(&cp.api_name));
    }
}
