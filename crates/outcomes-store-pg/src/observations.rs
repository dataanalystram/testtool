//! KPI measurement (`axiom.outcome_observations`).
//!
//! `measure` evaluates the outcome's PINNED metric version for the caller through the M4
//! service (`service::evaluate_metric`, the caller's secure snapshot: hidden objects never reach
//! the value), reads the bound row / measure (`observe::read_kpi`) and stores one observation
//! per series that produced a value. The observation carries the union of the metric result's
//! markings and the outcome's markings, and the measurer's clearance, so it is shown only to
//! readers entitled to everything it was computed from. The time is the database's.

use std::collections::BTreeSet;

use axiom_authorization::Classification;
use axiom_intelligence_store_pg::service;
use axiom_ontology::SecurityContext;
use axiom_outcomes::observe::{KpiReading, Observation, Reader, Series, classification_str, read_kpi};
use serde::Serialize;
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use crate::{Error, MAX_ROWS, bounded, class_of, dec, definitions, label_of, set_of, vec_of, visibility};

const COLS: &str = "id, outcome_name, outcome_version, series, value::text AS value, label, complete, exact, observed_at, metric_name,
    metric_version, metric_sha256, markings, clearance, evidence, measured_by";

fn from_row(r: &PgRow) -> Result<Observation, Error> {
    let series: String = r.try_get("series")?;
    let value: String = r.try_get("value")?;
    let label: String = r.try_get("label")?;
    let clearance: String = r.try_get("clearance")?;
    let markings: Vec<String> = r.try_get("markings")?;
    Ok(Observation {
        id: r.try_get("id")?,
        outcome: r.try_get("outcome_name")?,
        outcome_version: r.try_get("outcome_version")?,
        series: Series::parse(&series).ok_or_else(|| Error::Corrupt(format!("series {series}")))?,
        value: dec(&value)?,
        label: label_of(&label)?,
        complete: r.try_get("complete")?,
        exact: r.try_get("exact")?,
        observed_at: r.try_get("observed_at")?,
        metric: r.try_get("metric_name")?,
        metric_version: r.try_get("metric_version")?,
        metric_sha256: r.try_get("metric_sha256")?,
        markings: set_of(markings),
        clearance: class_of(&clearance)?,
        evidence: r.try_get("evidence")?,
        measured_by: r.try_get("measured_by")?,
    })
}

/// What one series read.
#[derive(Debug, Clone, Serialize)]
pub struct SeriesReading {
    pub series: Series,
    pub metric: String,
    pub metric_version: i32,
    pub reading: KpiReading,
    /// The stored observation (absent when the series produced no value).
    pub observation: Option<Observation>,
}

/// The result of one measurement run.
#[derive(Debug, Clone, Serialize)]
pub struct Measured {
    pub outcome: String,
    pub outcome_version: i32,
    pub series: Vec<SeriesReading>,
}

/// Measure the outcome (newest version when `version` is `None`) for the caller. `NotFound`
/// when the outcome is missing or hidden.
pub async fn measure(conn: &mut PgConnection, sec: &SecurityContext, name: &str, version: Option<i32>) -> Result<Measured, Error> {
    let ov = definitions::get(conn, sec, name, version).await?.ok_or(Error::NotFound)?;
    let mut bindings = vec![(Series::Kpi, ov.spec.kpi.clone())];
    if let Some(c) = &ov.spec.control {
        bindings.push((Series::Control, c.clone()));
    }
    let mut out = Vec::new();
    for (series, k) in bindings {
        let res = service::evaluate_metric(conn, sec, &k.metric, Some(k.metric_version))
            .await?
            .ok_or_else(|| Error::Unprocessable("the pinned metric version no longer exists".into()))?;
        let reading = read_kpi(&res, &k);
        let mut stored = None;
        if let Some(v) = reading.value {
            let mut markings: BTreeSet<String> = reading.markings.clone();
            markings.extend(ov.spec.markings.iter().cloned());
            if markings.len() > 64 {
                return Err(Error::Unprocessable("the measurement carries more than 64 markings".into()));
            }
            let evidence: Vec<Uuid> = reading.evidence.iter().copied().take(256).collect();
            let row = sqlx::query(sql!(
                "INSERT INTO axiom.outcome_observations (outcome_name, outcome_version, series, value, label, complete, metric_name,
                     metric_version, metric_sha256, markings, clearance, evidence, measured_by, exact)
                 VALUES ($1, $2, $3, $4::numeric, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14) RETURNING {COLS}"
            ))
            .bind(&ov.name)
            .bind(ov.version)
            .bind(series.as_str())
            .bind(v.to_string())
            .bind(reading.label.as_str())
            .bind(reading.complete)
            .bind(&k.metric)
            .bind(k.metric_version)
            .bind(&res.spec_sha256)
            .bind(vec_of(&markings))
            .bind(classification_str(sec.subject.clearance))
            .bind(evidence)
            .bind(&sec.subject.id)
            .bind(reading.exact)
            .fetch_one(&mut *conn)
            .await?;
            stored = Some(from_row(&row)?);
        }
        out.push(SeriesReading { series, metric: k.metric.clone(), metric_version: k.metric_version, reading, observation: stored });
    }
    Ok(Measured { outcome: ov.name, outcome_version: ov.version, series: out })
}

/// Observations of one outcome version the reader may see, oldest first.
pub async fn visible_for(conn: &mut PgConnection, r: &Reader, name: &str, version: i32) -> Result<Vec<Observation>, Error> {
    let (held, levels) = visibility(r);
    let rows = sqlx::query(sql!(
        "SELECT {COLS} FROM axiom.outcome_observations WHERE outcome_name = $1 AND outcome_version = $2
             AND markings <@ $4::text[] AND clearance = ANY($5::text[]) ORDER BY observed_at, id LIMIT $3"
    ))
    .bind(name)
    .bind(version)
    .bind(MAX_ROWS + 1)
    .bind(held)
    .bind(levels)
    .fetch_all(&mut *conn)
    .await?;
    let rows = bounded(rows, "observations")?;
    let mut out = Vec::new();
    for row in &rows {
        let o = from_row(row)?;
        if o.visible_to(r) {
            out.push(o);
        }
    }
    Ok(out)
}

/// The clearance a measurement by this caller is stored with.
pub fn measurer_clearance(sec: &SecurityContext) -> Classification {
    sec.subject.clearance
}
