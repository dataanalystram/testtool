//! What kind of statement a result is. Every number and finding the engine returns carries one.

use serde::{Deserialize, Serialize};

/// The epistemic label of a result.
///
/// * `Fact` - a value stated by a source system of record, passed through unchanged.
/// * `Derived` - computed deterministically from facts by a versioned formula (a sum, a ratio);
///   the same inputs always give the same result.
/// * `Inferred` - concluded by a deterministic, versioned RULE whose premise is a judgement (for
///   example "a delayed project puts the contract value at risk"), or built on an inferred link.
/// * `Predicted` - produced by a statistical / ML model. Predictions are reported separately and
///   are never added to amounts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Label {
    Fact,
    Derived,
    Inferred,
    Predicted,
}

impl Label {
    /// The weakest of two labels (FACT < DERIVED < INFERRED < PREDICTED): a result computed from
    /// an inferred input is at best inferred.
    pub fn weakest(self, other: Label) -> Label {
        self.max(other)
    }

    /// The label of a value read across a link with the given M1 assertion level.
    pub fn of_assertion(assertion: &str) -> Label {
        match assertion {
            "fact" => Label::Fact,
            "inferred" => Label::Inferred,
            // Unknown assertion levels are treated as the weakest (fail towards caution).
            _ => Label::Predicted,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Label::Fact => "FACT",
            Label::Derived => "DERIVED",
            Label::Inferred => "INFERRED",
            Label::Predicted => "PREDICTED",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weakest_label_wins() {
        assert_eq!(Label::Fact.weakest(Label::Derived), Label::Derived);
        assert_eq!(Label::Inferred.weakest(Label::Derived), Label::Inferred);
        assert_eq!(Label::Predicted.weakest(Label::Fact), Label::Predicted);
        assert_eq!(Label::of_assertion("fact"), Label::Fact);
        assert_eq!(Label::of_assertion("inferred"), Label::Inferred);
        assert_eq!(Label::of_assertion("predicted"), Label::Predicted);
        assert_eq!(Label::of_assertion("bogus"), Label::Predicted);
        assert_eq!(serde_json::to_value(Label::Derived).ok(), Some(serde_json::json!("DERIVED")));
    }
}
