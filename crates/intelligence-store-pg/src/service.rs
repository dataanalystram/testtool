//! Compose snapshot loading, the deterministic engine and evidence filtering for the API.
//!
//! Every function computes for ONE caller from that caller's secure snapshot; nothing is cached
//! or stored across callers, so a result can never reach someone with less access than its
//! inputs. Evidence references are filtered through the M1 evidence decision
//! (`store::secure_evidence`), so a cited evidence record the caller may not read is dropped
//! exactly as if it did not exist.

use std::collections::BTreeSet;

use axiom_intelligence::calc::{self, Analysis, Ctx, CustomerExposure, ExpansionSignal, MarginRisk, RenewalRisk};
use axiom_intelligence::formulas::bind;
use axiom_intelligence::insight::{self, Insight};
use axiom_intelligence::metric::{self, eval::MetricResult};
use axiom_intelligence::model::PredictionModel;
use axiom_intelligence::questions::{self, Answers};
use axiom_intelligence::{IntelError, Snapshot};
use axiom_ontology::{OntologyDefinition, SecurityContext};
use axiom_ontology_store_pg::store;
use chrono::NaiveDate;
use serde::Serialize;
use sqlx::PgConnection;
use uuid::Uuid;

use crate::{Error, metrics, snapshot};

/// The action type exposure insights suggest when the published ontology defines it.
pub const EXPOSURE_REVIEW_ACTION: &str = "open_exposure_review";

/// One caller's analysis with the snapshot and definition it was computed from.
#[derive(Debug)]
pub struct Computed {
    pub analysis: Analysis,
    pub snapshot: Snapshot,
    pub def: Option<OntologyDefinition>,
    pub ontology_version: Option<i32>,
}

async fn visible_evidence(conn: &mut PgConnection, sec: &SecurityContext, ids: BTreeSet<Uuid>) -> Result<BTreeSet<Uuid>, Error> {
    let ids: Vec<Uuid> = ids.into_iter().collect();
    Ok(store::secure_evidence(conn, sec, &ids).await?.into_iter().map(|e| e.id).collect())
}

/// Run every deterministic calculation for the caller.
pub async fn compute(
    conn: &mut PgConnection,
    sec: &SecurityContext,
    as_of: NaiveDate,
    model: &dyn PredictionModel,
) -> Result<Computed, Error> {
    let (ontology_version, def) = match store::published(conn).await? {
        Some((v, d)) => (Some(v), Some(d)),
        None => (None, None),
    };
    let types: Vec<String> = bind::TYPES.iter().map(|s| s.to_string()).collect();
    let links: Vec<String> = bind::LINKS.iter().map(|s| s.to_string()).collect();
    let snap = snapshot::load(conn, sec, def.as_ref(), &types, &links).await?;
    let ctx = Ctx { snap: &snap, sec, def: def.as_ref(), as_of };
    let mut analysis = calc::analyse(&ctx, model)?;
    let visible = visible_evidence(conn, sec, analysis.evidence_ids()).await?;
    analysis.retain_evidence(&visible);
    Ok(Computed { analysis, snapshot: snap, def, ontology_version })
}

/// The five questions.
pub async fn answers(
    conn: &mut PgConnection,
    sec: &SecurityContext,
    as_of: NaiveDate,
    model: &dyn PredictionModel,
) -> Result<Answers, Error> {
    let c = compute(conn, sec, as_of, model).await?;
    Ok(questions::answer(&c.analysis, &c.snapshot, sec, c.def.as_ref()))
}

fn suggested_action(def: Option<&OntologyDefinition>) -> Option<&'static str> {
    def.and_then(|d| d.action_types.iter().find(|a| a.api_name == EXPOSURE_REVIEW_ACTION && a.target == bind::CUSTOMER))
        .map(|_| EXPOSURE_REVIEW_ACTION)
}

/// Insight feed items.
pub async fn feed(
    conn: &mut PgConnection,
    sec: &SecurityContext,
    as_of: NaiveDate,
    model: &dyn PredictionModel,
) -> Result<Vec<Insight>, Error> {
    let c = compute(conn, sec, as_of, model).await?;
    Ok(insight::insights(&c.analysis, suggested_action(c.def.as_ref())))
}

/// Everything the engine knows about one customer.
#[derive(Debug, Clone, Serialize)]
pub struct CustomerIntel {
    pub customer_id: Uuid,
    pub customer: String,
    pub as_of: NaiveDate,
    pub exposure: Option<CustomerExposure>,
    pub renewal: Option<RenewalRisk>,
    pub margin: Vec<MarginRisk>,
    pub expansion: Option<ExpansionSignal>,
    pub insights: Vec<Insight>,
}

/// One customer. `None` when the id is missing, not a customer, or not visible to the caller
/// (indistinguishable).
pub async fn customer(
    conn: &mut PgConnection,
    sec: &SecurityContext,
    id: Uuid,
    as_of: NaiveDate,
    model: &dyn PredictionModel,
) -> Result<Option<CustomerIntel>, Error> {
    let c = compute(conn, sec, as_of, model).await?;
    let Some(o) = c.snapshot.get(id).filter(|o| o.object.object_type == bind::CUSTOMER) else { return Ok(None) };
    let name = o.object.properties.get("name").and_then(serde_json::Value::as_str).map_or_else(|| id.to_string(), str::to_string);
    let feed = insight::insights(&c.analysis, suggested_action(c.def.as_ref()));
    let a = c.analysis;
    Ok(Some(CustomerIntel {
        customer_id: id,
        customer: name,
        as_of,
        exposure: a.exposure.into_iter().find(|e| e.customer_id == id),
        renewal: a.renewal.into_iter().find(|r| r.customer_id == id),
        margin: a.margin.into_iter().filter(|m| m.customer_id == id).collect(),
        expansion: a.expansion.into_iter().find(|x| x.customer_id == id),
        insights: feed.into_iter().filter(|i| i.subject.object_id == id || i.related_objects.contains(&id)).collect(),
    }))
}

/// Evaluate a stored metric (newest version when `version` is `None`) for the caller.
/// `Ok(None)` when no such metric / version exists in the tenant.
pub async fn evaluate_metric(
    conn: &mut PgConnection,
    sec: &SecurityContext,
    name: &str,
    version: Option<i32>,
) -> Result<Option<MetricResult>, Error> {
    let Some(mv) = metrics::get(conn, name, version).await? else { return Ok(None) };
    let Some((_, def)) = store::published(conn).await? else {
        return Err(IntelError::invalid("ontology", "no published ontology; publish one before evaluating metrics").into());
    };
    // Re-validated against the CURRENT published ontology: a definition whose paths no longer
    // resolve fails (422) instead of silently computing something else.
    let compiled = metric::compile(&mv.spec, &def)?;
    let types: Vec<String> = compiled.object_types.iter().cloned().collect();
    let links: Vec<String> = compiled.link_types.iter().cloned().collect();
    let snap = snapshot::load(conn, sec, Some(&def), &types, &links).await?;
    let ctx = Ctx { snap: &snap, sec, def: Some(&def), as_of: sec.now.date_naive() };
    let mut r = metric::eval::evaluate(&compiled, &ctx, mv.version, mv.certified)?;
    let visible = visible_evidence(conn, sec, r.explanation.evidence.iter().map(|e| e.evidence_id).collect()).await?;
    r.explanation.retain_evidence(&visible);
    Ok(Some(r))
}
