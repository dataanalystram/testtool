//! Home feed items (`GET /api/v1/feed`): deterministic Signal / Noise classification of M4
//! insights and outcome breaches, in the shape the web app's triage feed reads
//! (`apps/web/src/api/views.ts` `FeedItem`).
//!
//! Rules `axiom.feed_rules/v1` (first match wins):
//! | Rule | Source | Condition | Signal |
//! |---|---|---|---|
//! | `outcome_breached` | outcome | status `breached` | yes |
//! | `outcome_at_risk` | outcome | status `at_risk` | yes |
//! | `risk_high` | insight | kind risk, severity high | yes |
//! | `risk_medium_fact_based` | insight | kind risk, severity medium, label FACT / DERIVED | yes |
//! | `risk_medium_inferred` | insight | kind risk, severity medium, label INFERRED / PREDICTED | no |
//! | `risk_low` | insight | kind risk, severity low | no |
//! | `opportunity` | insight | kind opportunity | no |
//!
//! Items are computed per caller from what that caller may see; the item ids are the stable
//! insight ids (`ins_...`) and `out_` + a hash of (outcome, version, status) for outcomes.
//! Per-user state (done / reminded until) is applied afterwards.

use std::collections::{BTreeMap, BTreeSet};

use axiom_intelligence::Label;
use axiom_intelligence::insight::{Insight, InsightKind, Severity};
use chrono::{DateTime, NaiveDate, Utc};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::progress::{OutcomeStatus, Progress};

pub const FEED_RULES_VERSION: &str = "axiom.feed_rules/v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedKind {
    Risk,
    Approval,
    Task,
    AgentDraft,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedStatus {
    Open,
    Reminded,
    Done,
}

impl FeedStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            FeedStatus::Open => "open",
            FeedStatus::Done => "done",
            FeedStatus::Reminded => "reminded",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "open" => Some(FeedStatus::Open),
            "done" => Some(FeedStatus::Done),
            "reminded" => Some(FeedStatus::Reminded),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LinkRef {
    /// `entity`, `document`, `evidence` or `outcome`.
    pub kind: &'static str,
    pub id: String,
    pub label: String,
    pub preview: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FeedItem {
    pub id: String,
    pub kind: FeedKind,
    pub title: String,
    pub summary: String,
    pub signal: bool,
    /// The rule that decided `signal`.
    pub rule: &'static str,
    pub rules_version: &'static str,
    pub tags: Vec<String>,
    pub source: String,
    pub created_at: String,
    pub status: FeedStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remind_at: Option<DateTime<Utc>>,
    pub links: Vec<LinkRef>,
    pub label: Label,
    pub markings: BTreeSet<String>,
}

fn severity_str(s: Severity) -> &'static str {
    match s {
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
    }
}

/// The Signal / Noise decision for an insight.
pub fn classify_insight(i: &Insight) -> (bool, &'static str) {
    match (i.kind, i.severity, i.label) {
        (InsightKind::Opportunity, _, _) => (false, "opportunity"),
        (InsightKind::Risk, Severity::High, _) => (true, "risk_high"),
        (InsightKind::Risk, Severity::Medium, Label::Fact | Label::Derived) => (true, "risk_medium_fact_based"),
        (InsightKind::Risk, Severity::Medium, _) => (false, "risk_medium_inferred"),
        (InsightKind::Risk, Severity::Low, _) => (false, "risk_low"),
    }
}

fn day_start(d: NaiveDate) -> String {
    d.and_hms_opt(0, 0, 0).map(|t| t.and_utc().to_rfc3339()).unwrap_or_default()
}

/// A feed item from an insight the caller can see.
pub fn from_insight(i: &Insight) -> FeedItem {
    let (signal, rule) = classify_insight(i);
    let mut links = vec![LinkRef {
        kind: "entity",
        id: i.subject.object_id.to_string(),
        label: i.subject.name.clone(),
        preview: format!("{} · {}", i.subject.object_type, i.category),
    }];
    let evidence: BTreeSet<String> = i.evidence.iter().map(|e| e.evidence_id.to_string()).collect();
    links.extend(evidence.into_iter().take(8).map(|id| LinkRef {
        kind: "evidence",
        id,
        label: "Evidence".into(),
        preview: format!("Evidence cited by {} v{}", i.formula_id, i.formula_version),
    }));
    let mut tags = vec![i.category.to_string(), severity_str(i.severity).to_string(), i.label.as_str().to_ascii_lowercase()];
    if i.synthetic {
        tags.push("synthetic".into());
    }
    FeedItem {
        id: i.id.clone(),
        kind: match i.kind {
            InsightKind::Risk => FeedKind::Risk,
            InsightKind::Opportunity => FeedKind::Task,
        },
        title: i.title.clone(),
        summary: format!("{} [{}]", i.summary, i.label.as_str()),
        signal,
        rule,
        rules_version: FEED_RULES_VERSION,
        tags,
        source: format!("Intelligence: {} v{}", i.formula_id, i.formula_version),
        created_at: day_start(i.as_of),
        status: FeedStatus::Open,
        remind_at: None,
        links,
        label: i.label,
        markings: i.markings.clone(),
    }
}

/// Stable id of an outcome alert.
pub fn outcome_item_id(name: &str, version: i32, status: OutcomeStatus) -> String {
    let h = Sha256::digest(format!("{FEED_RULES_VERSION}|{name}|{version}|{status:?}").as_bytes());
    format!("out_{}", &hex::encode(h)[..32])
}

/// A feed item for an outcome that needs attention (`at_risk` / `breached`); `None` otherwise.
pub fn from_outcome(name: &str, version: i32, title: &str, p: &Progress, today: NaiveDate) -> Option<FeedItem> {
    let rule = match p.status {
        OutcomeStatus::Breached => "outcome_breached",
        OutcomeStatus::AtRisk => "outcome_at_risk",
        _ => return None,
    };
    let latest = p.latest.as_ref().map_or_else(|| "no observation".to_string(), |l| format!("latest {} ({})", l.value, l.label.as_str()));
    let label = p.latest.as_ref().map_or(Label::Inferred, |l| l.label.weakest(Label::Derived));
    Some(FeedItem {
        id: outcome_item_id(name, version, p.status),
        kind: FeedKind::Risk,
        title: format!("Outcome {}: {title}", if p.status == OutcomeStatus::Breached { "breached" } else { "at risk" }),
        summary: format!("{latest}; target {} by {}; {}", p.target, p.target_by, p.reasons.join("; ")),
        signal: true,
        rule,
        rules_version: FEED_RULES_VERSION,
        tags: vec!["outcome".into(), rule.to_string()],
        source: format!("Outcomes: {name} v{version}"),
        created_at: day_start(today),
        status: FeedStatus::Open,
        remind_at: None,
        links: vec![LinkRef {
            kind: "outcome",
            id: name.to_string(),
            label: title.to_string(),
            preview: format!("Outcome {name} v{version}"),
        }],
        label,
        markings: p.markings.clone(),
    })
}

/// Apply per-user state. A reminder whose time has passed re-opens the item.
pub fn apply_state(items: &mut [FeedItem], states: &BTreeMap<String, (FeedStatus, Option<DateTime<Utc>>)>, now: DateTime<Utc>) {
    for it in items.iter_mut() {
        if let Some((status, remind_at)) = states.get(&it.id) {
            match status {
                FeedStatus::Reminded if remind_at.is_some_and(|t| t <= now) => {}
                s => {
                    it.status = *s;
                    it.remind_at = *remind_at;
                }
            }
        }
    }
}

/// Order: Signal first, then open before reminded before done, then newest, then id.
pub fn sort(items: &mut [FeedItem]) {
    items.sort_by(|a, b| b.signal.cmp(&a.signal).then(a.status.cmp(&b.status)).then(b.created_at.cmp(&a.created_at)).then(a.id.cmp(&b.id)));
}
