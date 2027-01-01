//! Cross-system identity mapping: which records in two systems are the same real-world thing.
//!
//! * Deterministic keys (exact after normalisation: e-mail, web domain, a shared external id)
//!   give score 1.000000. A key value that matches more than one record on either side is ambiguous
//!   and goes to review instead of being accepted.
//! * The optional fuzzy rule scores normalised names with Jaro-Winkler. Scores at or above
//!   `auto_accept` are accepted, scores in `[review, auto_accept)` go to the review queue a data
//!   steward decides, lower scores produce no link. A best candidate whose runner-up is within
//!   [`AMBIGUITY_MARGIN`] always goes to review.
//!
//! Every link carries its evidence (attribute and score only, never the compared values). Scores
//! and thresholds are exact [`Decimal`]s; the Jaro-Winkler similarity is quantised once to six
//! places before any comparison. Matching never merges
//! or rewrites ontology objects; accepted links are recorded as `IdentityLink`s.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::contract_shim::{Decimal, IdentityLink, LinkStatus, MatchEvidence, MatchMethod, RecordRef, unit_score};

/// Runner-up closer than this to the best fuzzy score => review, never auto-accept.
pub const AMBIGUITY_MARGIN: Decimal = Decimal::from_raw(20_000);
/// Largest left x right comparison the fuzzy rule performs in one call.
pub const MAX_FUZZY_PAIRS: usize = 4_000_000;

/// How an attribute is normalised before comparing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Normalizer {
    /// Trimmed, case-sensitive.
    Exact,
    /// Trimmed, lower-case.
    Email,
    /// Host of a URL or e-mail, lower-case, without scheme, `www.`, path or port.
    Domain,
    /// Lower-case words without punctuation and common legal-form suffixes.
    Name,
}

const LEGAL_FORMS: &[&str] = &[
    "inc",
    "incorporated",
    "ltd",
    "limited",
    "llc",
    "plc",
    "gmbh",
    "ag",
    "sa",
    "bv",
    "nv",
    "corp",
    "corporation",
    "co",
    "company",
    "oy",
    "ab",
];

pub fn normalize(n: Normalizer, v: &str) -> String {
    let t = v.trim();
    match n {
        Normalizer::Exact => t.to_string(),
        Normalizer::Email => t.to_lowercase(),
        Normalizer::Domain => {
            let s = t.to_lowercase();
            let s = s.rsplit('@').next().unwrap_or("").to_string();
            let s = s.strip_prefix("https://").or_else(|| s.strip_prefix("http://")).unwrap_or(&s).to_string();
            let host = s.split(['/', '?', '#']).next().unwrap_or("");
            let host = host.split(':').next().unwrap_or("");
            host.strip_prefix("www.").unwrap_or(host).trim_end_matches('.').to_string()
        }
        Normalizer::Name => t
            .to_lowercase()
            .chars()
            .map(|c| if c.is_alphanumeric() { c } else { ' ' })
            .collect::<String>()
            .split_whitespace()
            .filter(|w| !LEGAL_FORMS.contains(w))
            .collect::<Vec<_>>()
            .join(" "),
    }
}

/// Jaro similarity in 0..=1.
pub fn jaro(a: &str, b: &str) -> f64 {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let window = (a.len().max(b.len()) / 2).saturating_sub(1);
    let mut a_m = vec![false; a.len()];
    let mut b_m = vec![false; b.len()];
    let mut matches = 0usize;
    for (i, ca) in a.iter().enumerate() {
        let lo = i.saturating_sub(window);
        let hi = (i + window + 1).min(b.len());
        for (bm, cb) in b_m.iter_mut().zip(b.iter()).take(hi).skip(lo) {
            if !*bm && cb == ca {
                *bm = true;
                a_m[i] = true;
                matches += 1;
                break;
            }
        }
    }
    if matches == 0 {
        return 0.0;
    }
    let am: Vec<char> = a.iter().zip(a_m.iter()).filter(|(_, m)| **m).map(|(c, _)| *c).collect();
    let bm: Vec<char> = b.iter().zip(b_m.iter()).filter(|(_, m)| **m).map(|(c, _)| *c).collect();
    let transpositions = am.iter().zip(bm.iter()).filter(|(x, y)| x != y).count() as f64 / 2.0;
    let m = matches as f64;
    (m / a.len() as f64 + m / b.len() as f64 + (m - transpositions) / m) / 3.0
}

/// Jaro-Winkler similarity (prefix scale 0.1, prefix up to 4).
pub fn jaro_winkler(a: &str, b: &str) -> f64 {
    let j = jaro(a, b);
    let prefix = a.chars().zip(b.chars()).take(4).take_while(|(x, y)| x == y).count() as f64;
    j + prefix * 0.1 * (1.0 - j)
}

/// One record offered for matching.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Candidate {
    pub record: RecordRef,
    /// Attribute name -> raw value.
    pub attrs: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeterministicKey {
    pub attribute: String,
    pub normalizer: Normalizer,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FuzzyRule {
    pub attribute: String,
    #[serde(default = "name_norm")]
    pub normalizer: Normalizer,
    /// Exact decimal (string or integer on the wire).
    pub auto_accept: Decimal,
    /// Exact decimal (string or integer on the wire).
    pub review: Decimal,
}

fn name_norm() -> Normalizer {
    Normalizer::Name
}

/// Matching configuration (stored with each identity run).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatchConfig {
    #[serde(default)]
    pub deterministic: Vec<DeterministicKey>,
    #[serde(default)]
    pub fuzzy: Option<FuzzyRule>,
}

impl MatchConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.deterministic.is_empty() && self.fuzzy.is_none() {
            return Err("at least one deterministic key or a fuzzy rule is required".into());
        }
        if self.deterministic.len() > 8 {
            return Err("at most 8 deterministic keys".into());
        }
        let names = self.deterministic.iter().map(|k| k.attribute.as_str()).chain(self.fuzzy.iter().map(|f| f.attribute.as_str()));
        for n in names {
            if !crate::ident::ontology_name_ok(n) {
                return Err(format!("attribute {} is not a property name", crate::discovery::shown(n)));
            }
        }
        if let Some(f) = &self.fuzzy {
            let ok = Decimal::from_raw(500_000) <= f.review && f.review <= f.auto_accept && f.auto_accept <= Decimal::ONE;
            if !ok {
                return Err("fuzzy thresholds must satisfy 0.5 <= review <= auto_accept <= 1.0".into());
            }
        }
        Ok(())
    }
}

/// Evidence names the attribute and its score only: the compared values (often personal data
/// such as names or e-mail addresses) are never copied into evidence, links or the database.
fn ev(attribute: &str, score: Decimal) -> MatchEvidence {
    MatchEvidence { attribute: attribute.to_string(), score }
}

/// Match `left` against `right`. Each left record yields at most one link (or one review item).
pub fn match_candidates(left: &[Candidate], right: &[Candidate], cfg: &MatchConfig) -> Result<Vec<IdentityLink>, String> {
    cfg.validate()?;
    let mut out = Vec::new();
    let mut linked_left: BTreeSet<usize> = BTreeSet::new();
    // Deterministic keys, in order.
    for k in &cfg.deterministic {
        let index = |side: &[Candidate]| {
            let mut m: BTreeMap<String, Vec<usize>> = BTreeMap::new();
            for (i, c) in side.iter().enumerate() {
                if let Some(v) = c.attrs.get(&k.attribute) {
                    let n = normalize(k.normalizer, v);
                    if !n.is_empty() {
                        m.entry(n).or_default().push(i);
                    }
                }
            }
            m
        };
        let li = index(left);
        let ri = index(right);
        for (value, ls) in &li {
            let Some(rs) = ri.get(value) else { continue };
            let ambiguous = ls.len() > 1 || rs.len() > 1;
            for &l in ls {
                if linked_left.contains(&l) {
                    continue;
                }
                linked_left.insert(l);
                let r = rs[0];
                out.push(IdentityLink {
                    left: left[l].record.clone(),
                    right: right[r].record.clone(),
                    method: MatchMethod::Deterministic,
                    score: Decimal::ONE,
                    status: if ambiguous { LinkStatus::Review } else { LinkStatus::Accepted },
                    evidence: vec![ev(&k.attribute, Decimal::ONE)],
                    note: ambiguous.then(|| format!("key value shared by {} left and {} right records", ls.len(), rs.len())),
                });
            }
        }
    }
    // Fuzzy rule for the rest.
    if let Some(f) = &cfg.fuzzy {
        let rest: Vec<usize> = (0..left.len()).filter(|i| !linked_left.contains(i)).collect();
        if rest.len().saturating_mul(right.len()) > MAX_FUZZY_PAIRS {
            return Err(format!("fuzzy matching limited to {MAX_FUZZY_PAIRS} comparisons per run; narrow the candidates"));
        }
        let rn: Vec<Option<String>> =
            right.iter().map(|c| c.attrs.get(&f.attribute).map(|v| normalize(f.normalizer, v)).filter(|s| !s.is_empty())).collect();
        for l in rest {
            let Some(ln) = left[l].attrs.get(&f.attribute).map(|v| normalize(f.normalizer, v)).filter(|s| !s.is_empty()) else { continue };
            let mut scored: Vec<(Decimal, usize)> =
                rn.iter().enumerate().filter_map(|(r, n)| n.as_ref().map(|n| (unit_score(jaro_winkler(&ln, n)), r))).collect();
            scored.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
            let Some(&(best, r)) = scored.first() else { continue };
            if best < f.review {
                continue;
            }
            let runner_up = scored.get(1).map(|s| s.0).unwrap_or(Decimal::ZERO);
            let ambiguous = best.raw() - runner_up.raw() < AMBIGUITY_MARGIN.raw();
            let status = if best >= f.auto_accept && !ambiguous { LinkStatus::Accepted } else { LinkStatus::Review };
            out.push(IdentityLink {
                left: left[l].record.clone(),
                right: right[r].record.clone(),
                method: MatchMethod::Fuzzy,
                score: best,
                status,
                evidence: vec![ev(&f.attribute, best)],
                note: ambiguous.then(|| format!("runner-up scored {runner_up}")),
            });
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn cand(system: &str, id: &str, attrs: &[(&str, &str)]) -> Candidate {
        Candidate {
            record: RecordRef { entity_id: Uuid::now_v7(), system: system.into(), record_id: id.into() },
            attrs: attrs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
        }
    }

    #[test]
    fn jaro_winkler_reference_values() {
        assert!((jaro("martha", "marhta") - 0.9444).abs() < 1e-3);
        assert!((jaro_winkler("martha", "marhta") - 0.9611).abs() < 1e-3);
        assert!((jaro_winkler("dwayne", "duane") - 0.84).abs() < 1e-2);
        assert_eq!(jaro_winkler("", ""), 1.0);
        assert_eq!(jaro_winkler("abc", ""), 0.0);
        assert_eq!(jaro_winkler("same", "same"), 1.0);
    }

    #[test]
    fn normalisers() {
        assert_eq!(normalize(Normalizer::Domain, "https://WWW.Example-Alpha.test/about?x=1"), "example-alpha.test");
        assert_eq!(normalize(Normalizer::Domain, "ops@Example-Alpha.test"), "example-alpha.test");
        assert_eq!(normalize(Normalizer::Domain, "example-alpha.test:443"), "example-alpha.test");
        assert_eq!(normalize(Normalizer::Name, "Example Alpha, Ltd."), "example alpha");
        assert_eq!(normalize(Normalizer::Email, " A@B.Test "), "a@b.test");
    }

    #[test]
    fn deterministic_fuzzy_and_review_queue() {
        let crm = vec![
            cand("salesforce", "001A", &[("domain", "https://www.example-alpha.test"), ("name", "Example Alpha Ltd")]),
            cand("salesforce", "001B", &[("name", "Example Beta Industries")]),
            cand("salesforce", "001C", &[("name", "Exampel Gamma")]),
            cand("salesforce", "001D", &[("name", "Totally Different")]),
        ];
        let cs = vec![
            cand("gainsight", "1P01", &[("domain", "example-alpha.test"), ("name", "Example Alpha")]),
            cand("gainsight", "1P02", &[("name", "Example Beta Industries Inc")]),
            cand("gainsight", "1P03", &[("name", "Example Gamma")]),
        ];
        let cfg = MatchConfig {
            deterministic: vec![DeterministicKey { attribute: "domain".into(), normalizer: Normalizer::Domain }],
            fuzzy: Some(FuzzyRule {
                attribute: "name".into(),
                normalizer: Normalizer::Name,
                auto_accept: Decimal::from_raw(990_000),
                review: Decimal::from_raw(850_000),
            }),
        };
        let links = match_candidates(&crm, &cs, &cfg).unwrap();
        let by: BTreeMap<&str, &IdentityLink> = links.iter().map(|l| (l.left.record_id.as_str(), l)).collect();
        assert_eq!(by["001A"].method, MatchMethod::Deterministic);
        assert_eq!(by["001A"].status, LinkStatus::Accepted);
        assert_eq!(by["001A"].right.record_id, "1P01");
        assert_eq!(by["001B"].method, MatchMethod::Fuzzy);
        assert_eq!(by["001B"].status, LinkStatus::Accepted, "legal suffix ignored: exact after normalisation");
        assert_eq!(by["001C"].status, LinkStatus::Review, "typo => low confidence => review queue");
        assert!(by["001C"].score >= Decimal::from_raw(850_000) && by["001C"].score < Decimal::from_raw(990_000));
        assert!(!by.contains_key("001D"), "below review threshold: no link");
        assert!(links.iter().all(|l| !l.evidence.is_empty()));
        // Evidence carries attribute + score only, never the compared values.
        let ev_json = serde_json::to_string(&links.iter().map(|l| &l.evidence).collect::<Vec<_>>()).unwrap();
        assert!(!ev_json.contains("_value") && ev_json.contains("attribute") && ev_json.contains("score"), "{ev_json}");
    }

    #[test]
    fn ambiguous_keys_go_to_review_and_config_is_validated() {
        let l = vec![cand("hubspot", "1", &[("email", "ops@x.test")])];
        let r = vec![cand("salesforce", "a", &[("email", "OPS@x.test")]), cand("salesforce", "b", &[("email", "ops@x.test ")])];
        let cfg =
            MatchConfig { deterministic: vec![DeterministicKey { attribute: "email".into(), normalizer: Normalizer::Email }], fuzzy: None };
        let links = match_candidates(&l, &r, &cfg).unwrap();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].status, LinkStatus::Review);
        assert!(MatchConfig { deterministic: vec![], fuzzy: None }.validate().is_err());
        let bad = MatchConfig {
            deterministic: vec![],
            fuzzy: Some(FuzzyRule {
                attribute: "name".into(),
                normalizer: Normalizer::Name,
                auto_accept: Decimal::from_raw(800_000),
                review: Decimal::from_raw(900_000),
            }),
        };
        assert!(bad.validate().is_err());
        let inj = MatchConfig {
            deterministic: vec![DeterministicKey { attribute: "x'; drop".into(), normalizer: Normalizer::Exact }],
            fuzzy: None,
        };
        assert!(inj.validate().is_err());
    }
}
