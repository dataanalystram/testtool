//! The deterministic reconciliation engine.
//!
//! Input: the records of each side AS ONE READER MAY SEE THEM (hidden records already removed,
//! redacted properties already absent). Output: findings and counts that are a function of that
//! input only, independent of input order:
//!
//! * records are grouped by their normalised matching key (BTreeMap; records inside a group are
//!   ordered by entity id);
//! * a record without a complete key is a `missing_key` finding; a key held by more than one
//!   record on a side is one `duplicate_key` finding (never compared: matching is ambiguous);
//! * a key on one side only is `missing_in_left` / `missing_in_right`;
//! * a key on both sides is compared field by field; any difference outside the tolerance is a
//!   `field_mismatch` with both values.
//!
//! Every finding is a FACT (a comparison of stored values), carries evidence from the records it
//! names, the UNION of both sides' markings and of the records' markings, and the highest
//! classification involved. Finding ids are a hash of (rule, key, kind, entities), so re-running
//! over the same data yields the same ids.

use std::collections::{BTreeMap, BTreeSet};

use axiom_authorization::Classification;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::rule::{Comparison, How, Normalize, ReconcileRule};

/// Assertion label of every finding (stored values compared; nothing inferred).
pub const FACT: &str = "FACT";

/// One record of one side, as the reader sees it.
#[derive(Debug, Clone, PartialEq)]
pub struct SourceRecord {
    pub entity_id: Uuid,
    /// The source system's own id (`entity_sources` / `external_id`), when known.
    pub source_id: Option<String>,
    pub properties: BTreeMap<String, Value>,
    pub classification: Classification,
    pub markings: BTreeSet<String>,
}

/// The ONE visibility function every store path uses: the reader's view of one stored record
/// (`None` = hidden, retired or not current), with the properties the reader may see and the
/// names of redacted properties. Reconciliation inputs, run coverage and the RC-P1 property test
/// all go through it, so "hidden == missing" is the same rule everywhere.
pub fn reader_view(
    sec: &axiom_ontology::security::SecurityContext,
    def: Option<&axiom_ontology::model::OntologyDefinition>,
    o: &axiom_ontology::security::ObjectRecord,
    source_id: Option<String>,
) -> Option<(SourceRecord, Vec<String>)> {
    if !sec.is_current(o.valid_from, o.valid_to, sec.now) {
        return None;
    }
    let v = sec.present(o, def)?;
    Some((
        SourceRecord {
            entity_id: o.id,
            source_id,
            properties: v.object.properties,
            classification: Classification::parse(&o.classification).unwrap_or(Classification::Restricted),
            markings: o.markings.iter().cloned().collect(),
        },
        v.redacted_fields,
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    FieldMismatch,
    MissingInLeft,
    MissingInRight,
    DuplicateKey,
    MissingKey,
}

impl FindingKind {
    pub fn as_str(self) -> &'static str {
        match self {
            FindingKind::FieldMismatch => "field_mismatch",
            FindingKind::MissingInLeft => "missing_in_left",
            FindingKind::MissingInRight => "missing_in_right",
            FindingKind::DuplicateKey => "duplicate_key",
            FindingKind::MissingKey => "missing_key",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "field_mismatch" => FindingKind::FieldMismatch,
            "missing_in_left" => FindingKind::MissingInLeft,
            "missing_in_right" => FindingKind::MissingInRight,
            "duplicate_key" => FindingKind::DuplicateKey,
            "missing_key" => FindingKind::MissingKey,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SideName {
    Left,
    Right,
}

/// What one record contributed to a finding: its identity and the values the finding cites.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvidenceItem {
    pub side: SideName,
    pub source_system: String,
    pub entity_id: Uuid,
    pub source_id: Option<String>,
    pub values: BTreeMap<String, Value>,
}

/// One differing comparison.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FieldDiff {
    pub name: String,
    pub left_field: String,
    pub right_field: String,
    pub left: Value,
    pub right: Value,
    /// `right - left` for numeric comparisons.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delta: Option<f64>,
}

/// One reconciliation finding.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Finding {
    /// Deterministic id (hex): hash of (rule id, match key, kind, entity ids).
    pub finding_key: String,
    pub kind: FindingKind,
    /// The normalised matching key (empty for `missing_key`).
    pub match_key: String,
    pub label: &'static str,
    pub diffs: Vec<FieldDiff>,
    pub evidence: Vec<EvidenceItem>,
    pub classification: Classification,
    pub markings: BTreeSet<String>,
}

impl Finding {
    /// Every entity the finding names.
    pub fn entities(&self) -> BTreeSet<Uuid> {
        self.evidence.iter().map(|e| e.entity_id).collect()
    }
}

/// Counts over the findings of one evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Counts {
    pub left_records: u64,
    pub right_records: u64,
    pub matched: u64,
    pub field_mismatch: u64,
    pub missing_in_left: u64,
    pub missing_in_right: u64,
    pub duplicate_key: u64,
    pub missing_key: u64,
}

/// The result of one evaluation.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Outcome {
    pub counts: Counts,
    pub findings: Vec<Finding>,
}

fn key_part(v: Option<&Value>, n: Normalize) -> Option<String> {
    let raw = match v? {
        Value::String(s) => s.clone(),
        Value::Number(x) => x.to_string(),
        Value::Bool(b) => b.to_string(),
        _ => return None,
    };
    let s = match n {
        Normalize::Exact => raw,
        Normalize::Trim => raw.trim().to_string(),
        Normalize::TrimLower => raw.trim().to_lowercase(),
    };
    (!s.is_empty()).then_some(s)
}

/// The normalised matching key of a record for one side (`None` = incomplete key).
pub fn match_key(rule: &ReconcileRule, side: SideName, r: &SourceRecord) -> Option<String> {
    let mut parts = Vec::with_capacity(rule.keys.len());
    for k in &rule.keys {
        let f = if side == SideName::Left { &k.left } else { &k.right };
        parts.push(key_part(r.properties.get(f), k.normalize)?);
    }
    Some(parts.join("\u{1f}"))
}

fn number(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse::<f64>().ok().filter(|f| f.is_finite()),
        _ => None,
    }
}

/// Compare one pair of values. Returns `None` when equal, else the delta (numeric only).
fn differs(how: &How, l: &Value, r: &Value) -> Option<Option<f64>> {
    match how {
        How::Number { abs_tolerance, rel_tolerance } => match (number(l), number(r)) {
            (Some(a), Some(b)) => {
                let d = (b - a).abs();
                let tol = abs_tolerance.max(rel_tolerance * a.abs().max(b.abs()));
                if d <= tol { None } else { Some(Some(b - a)) }
            }
            _ if l.is_null() && r.is_null() => None,
            _ => Some(None),
        },
        How::Text { case_insensitive, trim } => {
            let norm = |v: &Value| -> Option<String> {
                let s = v.as_str()?;
                let s = if *trim { s.trim() } else { s };
                Some(if *case_insensitive { s.to_lowercase() } else { s.to_string() })
            };
            match (norm(l), norm(r)) {
                (Some(a), Some(b)) if a == b => None,
                (None, None) if l == r => None,
                _ => Some(None),
            }
        }
        How::Exact => (l != r).then_some(None),
    }
}

fn get(r: &SourceRecord, f: &str) -> Value {
    r.properties.get(f).cloned().unwrap_or(Value::Null)
}

fn finding_key(rule: &ReconcileRule, match_key: &str, kind: FindingKind, entities: &BTreeSet<Uuid>) -> String {
    let mut s = format!("{}\u{0}{}\u{0}{}", rule.id, match_key, kind.as_str());
    for e in entities {
        s.push('\u{0}');
        s.push_str(&e.to_string());
    }
    crate::sha256_hex(s.as_bytes())[..32].to_string()
}

struct Ctx<'a> {
    rule: &'a ReconcileRule,
}

impl Ctx<'_> {
    fn evidence(&self, side: SideName, r: &SourceRecord, fields: &BTreeSet<String>) -> EvidenceItem {
        let source_system = if side == SideName::Left { &self.rule.left.source_system } else { &self.rule.right.source_system };
        EvidenceItem {
            side,
            source_system: source_system.clone(),
            entity_id: r.entity_id,
            source_id: r.source_id.clone(),
            values: fields.iter().filter_map(|f| r.properties.get(f).map(|v| (f.clone(), v.clone()))).collect(),
        }
    }

    fn finding(
        &self,
        kind: FindingKind,
        match_key: &str,
        diffs: Vec<FieldDiff>,
        evidence: Vec<EvidenceItem>,
        recs: &[&SourceRecord],
    ) -> Finding {
        let mut markings = self.rule.markings();
        let mut classification = self.rule.classification();
        for r in recs {
            markings.extend(r.markings.iter().cloned());
            classification = classification.max(r.classification);
        }
        let entities: BTreeSet<Uuid> = evidence.iter().map(|e| e.entity_id).collect();
        Finding {
            finding_key: finding_key(self.rule, match_key, kind, &entities),
            kind,
            match_key: match_key.to_string(),
            label: FACT,
            diffs,
            evidence,
            classification,
            markings,
        }
    }

    fn compare(&self, l: &SourceRecord, r: &SourceRecord) -> Vec<FieldDiff> {
        self.rule
            .compare
            .iter()
            .filter_map(|c: &Comparison| {
                let (lv, rv) = (get(l, &c.left), get(r, &c.right));
                differs(&c.how, &lv, &rv).map(|delta| FieldDiff {
                    name: c.name(),
                    left_field: c.left.clone(),
                    right_field: c.right.clone(),
                    left: lv,
                    right: rv,
                    delta,
                })
            })
            .collect()
    }
}

/// Reconcile the visible records of both sides.
pub fn reconcile(rule: &ReconcileRule, left: &[SourceRecord], right: &[SourceRecord]) -> Outcome {
    let cx = Ctx { rule };
    let lkeys: BTreeSet<String> = rule.keys.iter().map(|k| k.left.clone()).collect();
    let rkeys: BTreeSet<String> = rule.keys.iter().map(|k| k.right.clone()).collect();
    let mut counts = Counts { left_records: left.len() as u64, right_records: right.len() as u64, ..Counts::default() };
    let mut findings = Vec::new();
    let mut groups: BTreeMap<String, (Vec<&SourceRecord>, Vec<&SourceRecord>)> = BTreeMap::new();
    let mut keyless: Vec<(SideName, &SourceRecord)> = Vec::new();
    for (side, recs) in [(SideName::Left, left), (SideName::Right, right)] {
        for r in recs {
            match match_key(rule, side, r) {
                Some(k) => {
                    let g = groups.entry(k).or_default();
                    if side == SideName::Left { g.0.push(r) } else { g.1.push(r) }
                }
                None => keyless.push((side, r)),
            }
        }
    }
    keyless.sort_by_key(|(s, r)| (*s, r.entity_id));
    for (side, r) in keyless {
        let fields = if side == SideName::Left { &lkeys } else { &rkeys };
        let ev = vec![cx.evidence(side, r, fields)];
        findings.push(cx.finding(FindingKind::MissingKey, "", vec![], ev, &[r]));
        counts.missing_key += 1;
    }
    for (key, (mut ls, mut rs)) in groups {
        ls.sort_by_key(|r| r.entity_id);
        rs.sort_by_key(|r| r.entity_id);
        match (ls.as_slice(), rs.as_slice()) {
            ([l], [r]) => {
                let diffs = cx.compare(l, r);
                if diffs.is_empty() {
                    counts.matched += 1;
                } else {
                    let lf: BTreeSet<String> = lkeys.iter().cloned().chain(diffs.iter().map(|d| d.left_field.clone())).collect();
                    let rf: BTreeSet<String> = rkeys.iter().cloned().chain(diffs.iter().map(|d| d.right_field.clone())).collect();
                    let ev = vec![cx.evidence(SideName::Left, l, &lf), cx.evidence(SideName::Right, r, &rf)];
                    findings.push(cx.finding(FindingKind::FieldMismatch, &key, diffs, ev, &[*l, *r]));
                    counts.field_mismatch += 1;
                }
            }
            ([l], []) => {
                let ev = vec![cx.evidence(SideName::Left, l, &lkeys)];
                findings.push(cx.finding(FindingKind::MissingInRight, &key, vec![], ev, &[*l]));
                counts.missing_in_right += 1;
            }
            ([], [r]) => {
                let ev = vec![cx.evidence(SideName::Right, r, &rkeys)];
                findings.push(cx.finding(FindingKind::MissingInLeft, &key, vec![], ev, &[*r]));
                counts.missing_in_left += 1;
            }
            (ls, rs) => {
                let mut ev: Vec<EvidenceItem> = ls.iter().map(|l| cx.evidence(SideName::Left, l, &lkeys)).collect();
                ev.extend(rs.iter().map(|r| cx.evidence(SideName::Right, r, &rkeys)));
                let all: Vec<&SourceRecord> = ls.iter().chain(rs.iter()).copied().collect();
                findings.push(cx.finding(FindingKind::DuplicateKey, &key, vec![], ev, &all));
                counts.duplicate_key += 1;
            }
        }
    }
    findings.sort_by(|a, b| (&a.match_key, a.kind, &a.finding_key).cmp(&(&b.match_key, b.kind, &b.finding_key)));
    Outcome { counts, findings }
}

/// Resolve a fix template's parameters for one finding (`{"$ref": path}` values replaced by the
/// cited evidence; an unresolvable reference is an error, never a guess).
pub fn fix_parameters(params: &serde_json::Map<String, Value>, finding: &Finding) -> Result<serde_json::Map<String, Value>, String> {
    let side = |s: SideName| finding.evidence.iter().find(|e| e.side == s);
    let mut out = serde_json::Map::new();
    for (k, v) in params {
        let resolved = match v.as_object().and_then(|o| o.get("$ref")).and_then(Value::as_str) {
            None => v.clone(),
            Some("key") => Value::String(finding.match_key.clone()),
            Some(path) => {
                let (s, rest) = match path.split_once('.') {
                    Some(("left", rest)) => (SideName::Left, rest),
                    Some(("right", rest)) => (SideName::Right, rest),
                    _ => return Err(format!("parameter {k}: unsupported reference")),
                };
                let e = side(s).ok_or_else(|| {
                    format!("parameter {k}: the finding has no {} record", if s == SideName::Left { "left" } else { "right" })
                })?;
                if rest == "id" {
                    Value::String(e.entity_id.to_string())
                } else {
                    let p = rest.strip_prefix("properties.").ok_or_else(|| format!("parameter {k}: unsupported reference"))?;
                    e.values.get(p).cloned().ok_or_else(|| format!("parameter {k}: {path} is not cited by the finding"))?
                }
            }
        };
        out.insert(k.clone(), resolved);
    }
    Ok(out)
}
