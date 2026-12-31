//! Tags. A tag is `key` or `key=value`. Keys without a policy are free tags; a key with a tag
//! policy is governed (Unity Catalog style): its values may be restricted to an allowed list and
//! only principals holding one of the policy's assigner roles may assign it.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::{CatalogError, invalid, is_ident};

pub const MAX_TAG_VALUE: usize = 128;
pub const MAX_ALLOWED_VALUES: usize = 256;

/// A governed tag key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TagPolicy {
    pub key: String,
    #[serde(default)]
    pub description: Option<String>,
    /// Empty = any value (still governed by `assign_roles`).
    #[serde(default)]
    pub allowed_values: BTreeSet<String>,
    /// Policy roles allowed to assign or remove this tag. Must not be empty.
    pub assign_roles: BTreeSet<String>,
}

impl TagPolicy {
    pub fn validate(&self) -> Result<(), CatalogError> {
        validate_key(&self.key)?;
        if self.assign_roles.is_empty() {
            return Err(invalid("a governed tag needs at least one assigner role"));
        }
        if self.assign_roles.iter().any(|r| !is_ident(r, 63)) {
            return Err(invalid("assigner roles must match ^[a-z][a-z0-9_]{0,62}$"));
        }
        if self.allowed_values.len() > MAX_ALLOWED_VALUES {
            return Err(CatalogError::TooLarge(format!("at most {MAX_ALLOWED_VALUES} allowed values")));
        }
        self.allowed_values.iter().try_for_each(|v| validate_value(v))
    }
}

pub fn validate_key(k: &str) -> Result<(), CatalogError> {
    if !is_ident(k, 63) {
        return Err(invalid("tag key must match ^[a-z][a-z0-9_]{0,62}$"));
    }
    Ok(())
}

pub fn validate_value(v: &str) -> Result<(), CatalogError> {
    if v.len() > MAX_TAG_VALUE || v.trim() != v || v.chars().any(char::is_control) {
        return Err(invalid("tag value must be at most 128 bytes, trimmed, without control characters"));
    }
    Ok(())
}

/// May a principal holding `roles` assign `key=value` given the key's policy (if any)?
/// The caller has already been authorised to update the asset itself.
pub fn check_assignment(policy: Option<&TagPolicy>, key: &str, value: &str, roles: &BTreeSet<String>) -> Result<(), CatalogError> {
    validate_key(key)?;
    validate_value(value)?;
    let Some(p) = policy else { return Ok(()) };
    if !p.assign_roles.iter().any(|r| roles.contains(r)) {
        return Err(CatalogError::Forbidden(format!("tag {key} is governed; assigning it needs an assigner role")));
    }
    if !p.allowed_values.is_empty() && !p.allowed_values.contains(value) {
        return Err(invalid(format!("value is not allowed for governed tag {key}")));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(xs: &[&str]) -> BTreeSet<String> {
        xs.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn free_tags_need_only_valid_syntax() {
        assert!(check_assignment(None, "team", "growth", &set(&[])).is_ok());
        assert!(check_assignment(None, "Team", "x", &set(&[])).is_err());
        assert!(check_assignment(None, "team", " padded", &set(&[])).is_err());
    }

    #[test]
    fn governed_tags_check_roles_and_values() {
        let p = TagPolicy {
            key: "cost_center".into(),
            description: None,
            allowed_values: set(&["cc_100", "cc_200"]),
            assign_roles: set(&["data_steward"]),
        };
        p.validate().unwrap();
        assert!(matches!(check_assignment(Some(&p), "cost_center", "cc_100", &set(&["analyst"])), Err(CatalogError::Forbidden(_))));
        assert!(matches!(check_assignment(Some(&p), "cost_center", "cc_999", &set(&["data_steward"])), Err(CatalogError::Invalid(_))));
        assert!(check_assignment(Some(&p), "cost_center", "cc_200", &set(&["data_steward"])).is_ok());
        let none = TagPolicy { assign_roles: set(&[]), ..p };
        assert!(none.validate().is_err());
    }
}
