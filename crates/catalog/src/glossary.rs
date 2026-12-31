//! Business glossary: glossary -> category (nested, at most [`MAX_CATEGORY_DEPTH`] levels) ->
//! term, typed term-to-term relations and term-to-asset links.

use serde::{Deserialize, Serialize};

use crate::{CatalogError, invalid, is_text};

pub const MAX_CATEGORY_DEPTH: i32 = 5;
pub const MAX_DEFINITION: usize = 8_000;

/// Typed relations between terms (vocabulary follows common catalog practice).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TermRelation {
    Synonym,
    Antonym,
    Related,
    IsA,
    HasA,
    PreferredTerm,
    ReplacedBy,
    SeeAlso,
    Translation,
    ValidValue,
    Classifies,
}

impl TermRelation {
    pub const ALL: [TermRelation; 11] = [
        TermRelation::Synonym,
        TermRelation::Antonym,
        TermRelation::Related,
        TermRelation::IsA,
        TermRelation::HasA,
        TermRelation::PreferredTerm,
        TermRelation::ReplacedBy,
        TermRelation::SeeAlso,
        TermRelation::Translation,
        TermRelation::ValidValue,
        TermRelation::Classifies,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            TermRelation::Synonym => "synonym",
            TermRelation::Antonym => "antonym",
            TermRelation::Related => "related",
            TermRelation::IsA => "is_a",
            TermRelation::HasA => "has_a",
            TermRelation::PreferredTerm => "preferred_term",
            TermRelation::ReplacedBy => "replaced_by",
            TermRelation::SeeAlso => "see_also",
            TermRelation::Translation => "translation",
            TermRelation::ValidValue => "valid_value",
            TermRelation::Classifies => "classifies",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|r| r.as_str() == s)
    }

    /// Symmetric relations are stored once and read in both directions.
    pub fn is_symmetric(self) -> bool {
        matches!(
            self,
            TermRelation::Synonym | TermRelation::Antonym | TermRelation::Related | TermRelation::SeeAlso | TermRelation::Translation
        )
    }
}

/// Term lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TermStatus {
    #[default]
    Draft,
    Approved,
    Deprecated,
}

impl TermStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            TermStatus::Draft => "draft",
            TermStatus::Approved => "approved",
            TermStatus::Deprecated => "deprecated",
        }
    }
}

pub fn validate_name(n: &str) -> Result<(), CatalogError> {
    if !is_text(n, 200) || n.contains('\n') || n.trim() != n {
        return Err(invalid("name must be 1..=200 bytes of trimmed single-line text"));
    }
    Ok(())
}

pub fn validate_definition(d: &str) -> Result<(), CatalogError> {
    if !is_text(d, MAX_DEFINITION) {
        return Err(invalid("definition must be 1..=8000 bytes without control characters"));
    }
    Ok(())
}

/// Depth of a new category under `parent_depth` (None = top level of the glossary).
pub fn child_depth(parent_depth: Option<i32>) -> Result<i32, CatalogError> {
    let d = parent_depth.map_or(1, |p| p + 1);
    if d > MAX_CATEGORY_DEPTH {
        return Err(invalid(format!("categories nest at most {MAX_CATEGORY_DEPTH} levels")));
    }
    Ok(d)
}

/// Canonical endpoint order for a relation (symmetric relations are stored with the smaller
/// id first so the pair is unique). Self-relations are refused.
pub fn canonical_pair(rel: TermRelation, a: uuid::Uuid, b: uuid::Uuid) -> Result<(uuid::Uuid, uuid::Uuid), CatalogError> {
    if a == b {
        return Err(invalid("a term cannot relate to itself"));
    }
    Ok(if rel.is_symmetric() && b < a { (b, a) } else { (a, b) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn relations_round_trip() {
        for r in TermRelation::ALL {
            assert_eq!(TermRelation::parse(r.as_str()), Some(r));
        }
        assert!(TermRelation::Synonym.is_symmetric());
        assert!(!TermRelation::IsA.is_symmetric());
    }

    #[test]
    fn depth_is_capped() {
        assert_eq!(child_depth(None).unwrap(), 1);
        assert_eq!(child_depth(Some(4)).unwrap(), 5);
        assert!(child_depth(Some(5)).is_err());
    }

    #[test]
    fn pairs() {
        let (a, b) = (Uuid::from_u128(2), Uuid::from_u128(1));
        assert_eq!(canonical_pair(TermRelation::Synonym, a, b).unwrap(), (b, a));
        assert_eq!(canonical_pair(TermRelation::IsA, a, b).unwrap(), (a, b));
        assert!(canonical_pair(TermRelation::Related, a, a).is_err());
    }
}
