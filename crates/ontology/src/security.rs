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

use crate::model::{OntologyDefinition, PropertyDef};

/// An audited request to drop a marking from derived data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MarkingRemoval {
    pub marking: String,
    pub approved_by: String,
    pub reason: String,
}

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
    ///
    /// Markings use AND semantics at every level: the reader must hold all of the object's
    /// markings (else the object is hidden), all of a property's markings (else the property is
    /// redacted), and, for multi-valued properties, all of a value's markings (else that value is
    /// dropped; a property left with no visible value is redacted).
    pub fn present(&self, o: &ObjectRecord, def: Option<&OntologyDefinition>) -> Option<VisibleObject> {
        let fields: BTreeSet<String> = o.properties.keys().cloned().collect();
        let visible = self.decide(o.id, &o.classification, &o.markings, o.owner.as_ref(), fields.clone())?;
        let prop_def = |k: &str| -> Option<PropertyDef> {
            let t = def?.object_type(&o.object_type)?;
            def?.effective_properties(t).into_iter().find(|p| p.api_name == k)
        };
        let mut out = o.clone();
        let mut redacted = Vec::new();
        let mut kept = BTreeMap::new();
        for (k, v) in std::mem::take(&mut out.properties) {
            let pd = prop_def(&k);
            let rule_ok = visible.as_ref().is_none_or(|vis| vis.contains(&k));
            let class_ok = pd
                .as_ref()
                .and_then(|p| p.classification.as_deref())
                .and_then(Classification::parse)
                .is_none_or(|c| c <= self.subject.clearance);
            let marks_ok = pd.as_ref().is_none_or(|p| self.holds_all(&p.markings));
            let value = match (&pd, rule_ok && class_ok && marks_ok) {
                (_, false) => None,
                (Some(p), true) if p.multi_valued => self.visible_values(&v),
                (_, true) => Some(v),
            };
            match value {
                Some(v) => {
                    kept.insert(k, v);
                }
                None => redacted.push(k),
            }
        }
        out.properties = kept;
        Some(VisibleObject { object: out, redacted_fields: redacted })
    }

    fn holds_all(&self, markings: &[String]) -> bool {
        markings.iter().all(|m| self.markings.contains(m))
    }

    /// The values of a multi-valued property the reader may see (None when none remain or the
    /// stored shape is invalid: fail closed).
    fn visible_values(&self, v: &Value) -> Option<Value> {
        let vals = crate::values::parse(v).ok()?;
        let shown: Vec<Value> =
            vals.into_iter().filter(|sv| self.holds_all(&sv.markings)).filter_map(|sv| serde_json::to_value(sv).ok()).collect();
        (!shown.is_empty()).then_some(Value::Array(shown))
    }

    /// Markings a DERIVED output (function result, metric, export, embedding) must carry: the
    /// union of the markings of every input object, of every visible property's declared
    /// markings, and of every visible value's markings. Derived data never drops a marking
    /// except through [`SecurityContext::remove_markings`].
    pub fn derived_markings<'a>(
        &self,
        inputs: impl IntoIterator<Item = &'a VisibleObject>,
        def: Option<&OntologyDefinition>,
    ) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for v in inputs {
            out.extend(v.object.markings.iter().cloned());
            let t = def.and_then(|d| d.object_type(&v.object.object_type));
            for (k, val) in &v.object.properties {
                let pd = t.zip(def).and_then(|(t, d)| d.effective_properties(t).into_iter().find(|p| &p.api_name == k));
                if let Some(p) = &pd {
                    out.extend(p.markings.iter().cloned());
                    if p.multi_valued
                        && let Ok(vals) = crate::values::parse(val)
                    {
                        out.extend(vals.into_iter().flat_map(|sv| sv.markings));
                    }
                }
            }
        }
        out
    }

    /// Whether the caller may remove `marking` from derived data ("expand access"). Removal is
    /// never implied by ownership: it needs the marking itself AND an explicit grant. Until the
    /// authorization crate has a first-class `expand_access` verb (requested from WS A), the
    /// grant is evaluated as verb `approve` on resource type `marking` with the marking as id.
    pub fn can_expand_access(&self, marking: &str) -> bool {
        if !self.markings.contains(marking) {
            return false;
        }
        let r = Resource {
            tenant_id: self.subject.tenant_id,
            resource_type: "marking".into(),
            id: Some(marking.to_string()),
            owner: None,
            classification: Classification::Restricted,
            attributes: BTreeMap::new(),
            fields: BTreeSet::new(),
        };
        authorize(&self.policy, &self.subject, &Action::new(Verb::Approve, "marking"), &r, &self.ctx()).allowed
    }

    /// Remove markings from a derived output. Every removal needs [`Self::can_expand_access`]
    /// and a named approver other than the caller (two-person rule); otherwise nothing is removed.
    pub fn remove_markings(&self, derived: &BTreeSet<String>, removals: &[MarkingRemoval]) -> Result<BTreeSet<String>, String> {
        let mut out = derived.clone();
        for r in removals {
            if !derived.contains(&r.marking) {
                continue;
            }
            if r.reason.trim().is_empty() {
                return Err(format!("removing marking {} needs a reason", r.marking));
            }
            if r.approved_by.trim().is_empty() || r.approved_by == self.subject.id {
                return Err(format!("removing marking {} needs an approver other than the caller", r.marking));
            }
            if !self.can_expand_access(&r.marking) {
                return Err(format!("not allowed to expand access on marking {}", r.marking));
            }
            out.remove(&r.marking);
        }
        Ok(out)
    }

    /// A scoped session (e.g. an agent acting for this user): it sees with the INTERSECTION of
    /// the user's markings and the markings its purpose declares, never more than the user.
    pub fn scoped(&self, purpose_markings: &BTreeSet<String>) -> SecurityContext {
        SecurityContext {
            subject: self.subject.clone(),
            policy: self.policy.clone(),
            markings: self.markings.intersection(purpose_markings).cloned().collect(),
            now: self.now,
        }
    }

    pub fn can_see_evidence(&self, e: &EvidenceRecord) -> bool {
        self.decide(e.id, &e.classification, &e.markings, None, BTreeSet::new()).is_some()
    }

    pub fn is_current(&self, from: DateTime<Utc>, to: Option<DateTime<Utc>>, as_of: DateTime<Utc>) -> bool {
        from <= as_of && to.is_none_or(|t| as_of < t)
    }
}
