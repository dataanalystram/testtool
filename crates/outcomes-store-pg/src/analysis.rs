//! Progress and attribution of one outcome for one reader, computed only from the observations,
//! actions and recommendations that reader may see (so hidden records cannot move what they
//! see). Nothing is cached across callers.

use axiom_ontology::SecurityContext;
use axiom_outcomes::actions::{ActionTaken, Recommendation};
use axiom_outcomes::attribution::{self, Attribution};
use axiom_outcomes::observe::Observation;
use axiom_outcomes::progress::{self, Progress};
use axiom_outcomes::spec::Window;
use chrono::NaiveDate;
use serde::Serialize;
use sqlx::PgConnection;

use crate::definitions::{self, OutcomeVersion};
use crate::{Error, actions, observations, reader, recommendations};

/// Everything the engine says about one outcome version for one reader.
#[derive(Debug, Clone, Serialize)]
pub struct OutcomeReport {
    pub outcome: OutcomeVersion,
    pub progress: Progress,
    pub attribution: Attribution,
    pub observations: Vec<Observation>,
    pub actions: Vec<ActionTaken>,
    pub recommendations: Vec<Recommendation>,
}

/// Report for `name` (newest version when `version` is `None`); `None` when missing or hidden.
pub async fn report(
    conn: &mut PgConnection,
    sec: &SecurityContext,
    name: &str,
    version: Option<i32>,
    today: NaiveDate,
) -> Result<Option<OutcomeReport>, Error> {
    let Some(ov) = definitions::get(conn, sec, name, version).await? else { return Ok(None) };
    Ok(Some(report_for(conn, sec, ov, today).await?))
}

/// Report for a version the caller already holds (visible by construction).
pub async fn report_for(
    conn: &mut PgConnection,
    sec: &SecurityContext,
    ov: OutcomeVersion,
    today: NaiveDate,
) -> Result<OutcomeReport, Error> {
    let r = reader(sec);
    let obs = observations::visible_for(conn, &r, &ov.name, ov.version).await?;
    let acts = actions::visible_for(conn, &r, &ov.name).await?;
    let recs = recommendations::visible_for(conn, &r, &ov.name).await?;
    let o: Vec<&Observation> = obs.iter().collect();
    let a: Vec<&ActionTaken> = acts.iter().collect();
    let rc: Vec<&Recommendation> = recs.iter().collect();
    let progress = progress::evaluate(&ov.spec, &o, &a, today);
    let attribution = attribution::attribute(&ov.spec, &o, &a, &rc);
    Ok(OutcomeReport { outcome: ov, progress, attribution, observations: obs, actions: acts, recommendations: recs })
}

/// The contracted basis of one billing period for one reader: the attribution computed from
/// the reader-visible observations and actions dated inside `period` only (an action or a
/// measurement outside the period never moves the period's fee).
pub async fn contract_basis(
    conn: &mut PgConnection,
    sec: &SecurityContext,
    ov: &OutcomeVersion,
    period: Window,
) -> Result<Attribution, Error> {
    let r = reader(sec);
    let obs = observations::visible_for(conn, &r, &ov.name, ov.version).await?;
    let acts = actions::visible_for(conn, &r, &ov.name).await?;
    let recs = recommendations::visible_for(conn, &r, &ov.name).await?;
    let o: Vec<&Observation> = obs.iter().filter(|o| period.contains(o.observed_at.date_naive())).collect();
    let a: Vec<&ActionTaken> = acts.iter().filter(|a| period.contains(a.event.occurred_at.date_naive())).collect();
    let rc: Vec<&Recommendation> = recs.iter().collect();
    Ok(attribution::attribute(&ov.spec, &o, &a, &rc))
}
