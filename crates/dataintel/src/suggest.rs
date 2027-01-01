//! Mapping suggestions: propose a [`MappingSpec`] for a discovered source object and a target
//! ontology type by matching field names to property names (normalised, with a synonym table
//! for common CRM / customer-success / finance vocabulary) and checking type compatibility.
//!
//! Suggestions are drafts for a human: each field suggestion carries a score and a reason, the
//! result is validated with [`MappingSpec::validate`], and nothing is stored or approved here.

use axiom_connector_sdk::schema::{FieldSchema, ObjectSchema};
use axiom_ontology::model::{DataType, OntologyDefinition};
use serde::{Deserialize, Serialize};

use crate::identity::jaro_winkler;
use crate::mapping::{FieldMapping, MappingSpec, SpecIssue, Transform};

/// Minimum name score for a field suggestion.
pub const MIN_SCORE: f64 = 0.86;

/// Same-meaning words across vendors (all compared after normalisation).
const SYNONYMS: &[&[&str]] = &[
    &["name", "company name", "account name", "project name", "title"],
    &["annual revenue", "arr", "revenue", "annualrevenue"],
    &["domain", "website", "web site", "url"],
    &["industry", "sector", "vertical"],
    &["last modified", "systemmodstamp", "modified date", "hs lastmodifieddate", "lastmodifieddate", "updated at", "modifieddate"],
    &["tier", "synthetic tier", "segment"],
    &["renewal date", "renewaldate"],
    &["amount", "total", "value"],
];

/// `Synthetic_Tier__c` -> `synthetic tier`; `hs_lastmodifieddate` -> `hs lastmodifieddate`.
pub fn normalise_name(n: &str) -> String {
    let base = n.strip_suffix("__c").or_else(|| n.strip_suffix("__gc")).unwrap_or(n);
    let mut out = String::new();
    let mut prev_lower = false;
    for c in base.chars() {
        if c == '_' || c == '-' || c == '.' || c == ' ' {
            out.push(' ');
            prev_lower = false;
        } else if c.is_ascii_uppercase() && prev_lower {
            out.push(' ');
            out.push(c.to_ascii_lowercase());
            prev_lower = false;
        } else {
            out.push(c.to_ascii_lowercase());
            prev_lower = c.is_ascii_lowercase() || c.is_ascii_digit();
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn synonym_group(n: &str) -> Option<usize> {
    let squashed = n.replace(' ', "");
    SYNONYMS.iter().position(|g| g.iter().any(|s| *s == n || s.replace(' ', "") == squashed))
}

/// Name similarity 0..=1 (1.0 for equal or synonymous names).
pub fn name_score(source: &str, property: &str) -> f64 {
    let a = normalise_name(source);
    let b = normalise_name(property);
    if a == b || a.replace(' ', "") == b.replace(' ', "") {
        return 1.0;
    }
    match (synonym_group(&a), synonym_group(&b)) {
        (Some(x), Some(y)) if x == y => 0.97,
        _ => jaro_winkler(&a, &b),
    }
}

/// The transform that turns a vendor field of this data type into the property type, if any.
pub fn transform_for(f: &FieldSchema, t: &DataType) -> Option<Transform> {
    let v = f.data_type.to_ascii_lowercase();
    let numeric =
        ["currency", "double", "number", "numeric", "decimal", "percent", "int", "integer", "bigint", "long"].iter().any(|x| v.contains(x));
    let epoch_millis = matches!(v.as_str(), "datetime" | "date") && f.name == "ModifiedDate";
    match t {
        DataType::String => Some(if v.contains("string") || v.contains("text") || v.contains("picklist") || v.contains("enumeration") {
            Transform::Trim
        } else {
            Transform::Copy
        }),
        DataType::Enum { .. } => Some(Transform::Copy),
        DataType::Decimal if numeric => Some(Transform::Decimal),
        DataType::Integer | DataType::Money if numeric => Some(Transform::Integer),
        DataType::Boolean if v.contains("bool") => Some(Transform::Boolean),
        DataType::Timestamp if epoch_millis => Some(Transform::EpochMillisTimestamp),
        DataType::Timestamp if v.contains("date") || v.contains("time") => Some(Transform::Timestamp),
        DataType::Date if epoch_millis => Some(Transform::EpochMillisDate),
        DataType::Date if v.contains("date") => Some(Transform::Date),
        _ => None,
    }
}

/// One field-level suggestion with its reason.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FieldSuggestion {
    pub mapping: FieldMapping,
    pub score: f64,
    pub reason: String,
}

/// A suggested spec plus what it could not map and its validation result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Suggestion {
    pub spec: MappingSpec,
    pub fields: Vec<FieldSuggestion>,
    pub unmapped_properties: Vec<String>,
    pub issues: Vec<SpecIssue>,
}

/// Suggest a mapping of `source` (a discovered object) onto `target_type`.
pub fn suggest(
    connector: &str,
    connection: &str,
    source: &ObjectSchema,
    def: &OntologyDefinition,
    target_type: &str,
) -> Option<Suggestion> {
    let t = def.object_type(target_type)?;
    let props = def.effective_properties(t);
    let mut used = std::collections::BTreeSet::new();
    let mut fields = Vec::new();
    let mut unmapped = Vec::new();
    for p in props.iter().filter(|p| !p.multi_valued && !matches!(p.data_type, DataType::ObjectRef { .. })) {
        let best = source
            .fields
            .iter()
            .filter(|f| !used.contains(&f.name))
            .filter_map(|f| transform_for(f, &p.data_type).map(|tr| (name_score(&f.name, &p.api_name), f, tr)))
            .filter(|(s, _, _)| *s >= MIN_SCORE)
            .max_by(|a, b| a.0.total_cmp(&b.0).then_with(|| b.1.name.cmp(&a.1.name)));
        match best {
            Some((score, f, tr)) => {
                used.insert(f.name.clone());
                fields.push(FieldSuggestion {
                    mapping: FieldMapping { source: f.name.clone(), target: p.api_name.clone(), transform: tr },
                    score: (score * 10_000.0).round() / 10_000.0,
                    reason: format!("name {:.2}, vendor type {} -> {:?}", score, f.data_type, p.data_type),
                });
            }
            None => unmapped.push(p.api_name.clone()),
        }
    }
    let spec = MappingSpec {
        connector: connector.to_string(),
        connection: connection.to_string(),
        source_object: source.name.clone(),
        target_type: target_type.to_string(),
        key: source.primary_key.clone(),
        fields: fields.iter().map(|f| f.mapping.clone()).collect(),
    };
    let issues = spec.validate(Some(source), Some(def));
    Some(Suggestion { spec, fields, unmapped_properties: unmapped, issues })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures;
    use crate::mapping::tests::ontology;

    #[test]
    fn names_normalise_across_vendors() {
        assert_eq!(normalise_name("Synthetic_Tier__c"), "synthetic tier");
        assert_eq!(normalise_name("AnnualRevenue"), "annual revenue");
        assert_eq!(normalise_name("hs_lastmodifieddate"), "hs lastmodifieddate");
        assert_eq!(name_score("Arr", "annual_revenue"), 0.97);
        assert_eq!(name_score("SystemModstamp", "last_modified"), 0.97);
        assert!(name_score("ParentId", "industry") < MIN_SCORE);
    }

    #[test]
    fn three_systems_get_valid_suggestions_for_one_common_type() {
        let def = ontology();
        for (c, obj) in [
            ("salesforce", fixtures::salesforce_account()),
            ("hubspot", fixtures::hubspot_companies()),
            ("gainsight", fixtures::gainsight_company()),
        ] {
            let s = suggest(c, "prod", &obj, &def, "customer_account").unwrap();
            assert!(s.issues.is_empty(), "{c}: {:?} {:?}", s.issues, s.fields);
            assert!(s.spec.fields.iter().any(|f| f.target == "name"), "{c}");
            assert!(s.spec.fields.iter().any(|f| f.target == "industry"), "{c}");
            assert!(s.spec.fields.iter().any(|f| f.target == "last_modified"), "{c}: {:?}", s.fields);
        }
        let gs = suggest("gainsight", "prod", &fixtures::gainsight_company(), &def, "customer_account").unwrap();
        let lm = gs.spec.fields.iter().find(|f| f.target == "last_modified").unwrap();
        assert_eq!(lm.transform, Transform::EpochMillisTimestamp, "Gainsight ModifiedDate is epoch millis");
        assert!(suggest("x", "prod", &fixtures::gainsight_company(), &def, "no_such_type").is_none());
    }
}
