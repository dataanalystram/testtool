//! Security-aware reads. Every object, link, evidence item, count and search hit leaves the engine
//! only through a [`SecurityContext`]: the same default-deny decision function the API uses
//! (`axiom_authorization::authorize`), plus markings, plus property-level classification.
//! Graph traversal applies the filter at EVERY hop (a hidden object is never expanded, so it can
//! neither appear nor reveal what lies behind it), and aggregates count only visible objects.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axiom_authorization::{Action, Channel, Classification, PolicySet, RequestContext, Resource, Subject, Verb, authorize};
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use uuid::Uuid;

use crate::model::OntologyDefinition;

/// An instance as stored (never returned to callers directly).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ObjectRecord {
    pub id: Uuid,
    pub object_type: String,
    pub classification: String,
    pub markings: Vec<String>,
    pub owner: Option<String>,
    pub properties: BTreeMap<String, Value>,
    pub provenance: Value,
    pub valid_from: DateTime<Utc>,
    pub valid_to: Option<DateTime<Utc>>,
    pub synthetic: bool,
    pub version: i32,
}

/// What a caller may see of an object.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct VisibleObject {
    #[serde(flatten)]
    pub object: ObjectRecord,
    pub redacted_fields: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct LinkRecord {
    pub id: Uuid,
    pub link_type: String,
    pub source: Uuid,
    pub target: Uuid,
    pub assertion: String,
    pub confidence: Option<f64>,
    pub evidence_ids: Vec<Uuid>,
    pub provenance: Value,
    pub synthetic: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct EvidenceRecord {
    pub id: Uuid,
    pub source_system: String,
    pub source_object: String,
    pub source_id: String,
    pub excerpt: Value,
    pub content_sha256: String,
    pub classification: String,
    pub markings: Vec<String>,
    pub synthetic: bool,
    pub captured_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct SecurityContext {
    pub subject: Subject,
    pub policy: Arc<PolicySet>,
    /// Markings the subject holds (e.g. "finance").
    pub markings: BTreeSet<String>,
    pub now: DateTime<Utc>,
}

impl SecurityContext {
    pub fn new(subject: Subject, policy: Arc<PolicySet>, markings: BTreeSet<String>) -> Self {
        Self { subject, policy, markings, now: Utc::now() }
    }

    fn ctx(&self) -> RequestContext {
        RequestContext { now: self.now, channel: Channel::Graph, approval_ref: None }
    }

    fn decide(
        &self,
        id: Uuid,
        class: &str,
        markings: &[String],
        owner: Option<&String>,
        fields: BTreeSet<String>,
    ) -> Option<Option<BTreeSet<String>>> {
        if !markings.iter().all(|m| self.markings.contains(m)) {
            return None;
        }
        let r = Resource {
            tenant_id: self.subject.tenant_id,
            resource_type: "entity".into(),
            id: Some(id.to_string()),
            owner: owner.cloned(),
            classification: Classification::parse(class).unwrap_or(Classification::Restricted),
            attributes: BTreeMap::new(),
            fields,
        };
        let d = authorize(&self.policy, &self.subject, &Action::new(Verb::Read, "entity"), &r, &self.ctx());
        d.allowed.then_some(d.obligations.visible_fields)
    }

    pub fn can_see(&self, o: &ObjectRecord) -> bool {
        self.decide(o.id, &o.classification, &o.markings, o.owner.as_ref(), BTreeSet::new()).is_some()
    }

    /// Redacted view, or None when the object is not visible.
    pub fn present(&self, o: &ObjectRecord, def: Option<&OntologyDefinition>) -> Option<VisibleObject> {
        let fields: BTreeSet<String> = o.properties.keys().cloned().collect();
        let visible = self.decide(o.id, &o.classification, &o.markings, o.owner.as_ref(), fields.clone())?;
        let prop_class = |k: &str| -> Option<Classification> {
            let t = def?.object_type(&o.object_type)?;
            let p = def?.effective_properties(t).into_iter().find(|p| p.api_name == k)?;
            p.classification.as_deref().and_then(Classification::parse)
        };
        let mut out = o.clone();
        let mut redacted = Vec::new();
        out.properties.retain(|k, _| {
            let rule_ok = visible.as_ref().is_none_or(|v| v.contains(k));
            let class_ok = prop_class(k).is_none_or(|c| c <= self.subject.clearance);
            if !(rule_ok && class_ok) {
                redacted.push(k.clone());
            }
            rule_ok && class_ok
        });
        Some(VisibleObject { object: out, redacted_fields: redacted })
    }

    pub fn can_see_evidence(&self, e: &EvidenceRecord) -> bool {
        self.decide(e.id, &e.classification, &e.markings, None, BTreeSet::new()).is_some()
    }

    pub fn is_current(&self, from: DateTime<Utc>, to: Option<DateTime<Utc>>, as_of: DateTime<Utc>) -> bool {
        from <= as_of && to.is_none_or(|t| as_of < t)
    }
}
