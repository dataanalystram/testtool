//! Outcome definitions (`axiom.outcome_definitions`): each save is a new immutable version.
//!
//! * The document is validated structurally (`OutcomeSpec::parse_json`) and its KPI (and
//!   control) binding is checked against the PINNED metric version: the version must exist,
//!   the measure must be one of its measures, every metric dimension must be given a value (so
//!   the KPI is one row) and `empty_as_zero` is allowed only on SUM / COUNT measures. The
//!   database foreign key enforces the pin again.
//! * Markings: an author may apply only markings they hold (no write-up into something they
//!   cannot read). A reader sees a version only when they hold all of its markings; otherwise
//!   it is missing. A name whose newest version is hidden from the caller cannot be extended
//!   (answered with a generic conflict; the name space is definition-level, like M1 type names).

use axiom_intelligence_store_pg::metrics;
use axiom_ontology::SecurityContext;
use axiom_outcomes::spec::KpiBinding;
use axiom_outcomes::{Issue, OutcomeSpec};
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use crate::{Error, reader, set_of, to_json, vec_of};

/// One stored version.
#[derive(Debug, Clone, Serialize)]
pub struct OutcomeVersion {
    pub id: Uuid,
    pub name: String,
    pub version: i32,
    pub spec: OutcomeSpec,
    pub spec_sha256: String,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
}

const COLS: &str = "id, name, version, spec, markings, spec_sha256, created_by, created_at";

fn from_row(r: &PgRow) -> Result<(OutcomeVersion, Vec<String>), Error> {
    let spec: Value = r.try_get("spec")?;
    let spec: OutcomeSpec = serde_json::from_value(spec).map_err(|e| Error::Corrupt(format!("stored outcome spec: {e}")))?;
    let markings: Vec<String> = r.try_get("markings")?;
    Ok((
        OutcomeVersion {
            id: r.try_get("id")?,
            name: r.try_get("name")?,
            version: r.try_get("version")?,
            spec,
            spec_sha256: r.try_get("spec_sha256")?,
            created_by: r.try_get("created_by")?,
            created_at: r.try_get("created_at")?,
        },
        markings,
    ))
}

fn visible(sec: &SecurityContext, markings: Vec<String>) -> bool {
    set_of(markings).is_subset(&sec.markings)
}

async fn check_binding(conn: &mut PgConnection, path: &str, k: &KpiBinding, issues: &mut Vec<Issue>) -> Result<(), Error> {
    let Some(mv) = metrics::get(conn, &k.metric, Some(k.metric_version)).await? else {
        issues.push(Issue::new(format!("{path}.metric_version"), "the pinned metric version does not exist"));
        return Ok(());
    };
    let Some(m) = mv.spec.measures.iter().find(|m| m.name == k.measure) else {
        issues.push(Issue::new(format!("{path}.measure"), "not a measure of the pinned metric version"));
        return Ok(());
    };
    for d in k.dimensions.keys() {
        if !mv.spec.dimensions.iter().any(|x| &x.name == d) {
            issues.push(Issue::new(format!("{path}.dimensions.{d}"), "not a dimension of the pinned metric version"));
        }
    }
    for x in &mv.spec.dimensions {
        if !k.dimensions.contains_key(&x.name) {
            issues.push(Issue::new(
                format!("{path}.dimensions.{}", x.name),
                "every dimension of the metric needs a value so the KPI reads exactly one row",
            ));
        }
    }
    let expr = m.expr.trim().to_ascii_uppercase();
    if k.empty_as_zero && !(expr.starts_with("SUM") || expr.starts_with("COUNT")) {
        issues.push(Issue::new(format!("{path}.empty_as_zero"), "only SUM and COUNT measures read an empty result as zero"));
    }
    Ok(())
}

/// Validate and save a new version of the outcome the document names, authored by the caller.
pub async fn save(conn: &mut PgConnection, sec: &SecurityContext, body: &[u8]) -> Result<OutcomeVersion, Error> {
    let spec = OutcomeSpec::parse_json(body).map_err(Error::Invalid)?;
    let r = reader(sec);
    if !spec.markings.is_subset(&r.markings) {
        return Err(Error::Invalid(vec![Issue::new("markings", "an author can apply only markings they hold")]));
    }
    let mut issues = Vec::new();
    check_binding(conn, "kpi", &spec.kpi, &mut issues).await?;
    if let Some(c) = &spec.control {
        check_binding(conn, "control", c, &mut issues).await?;
    }
    if !issues.is_empty() {
        return Err(Error::Invalid(issues));
    }
    let latest: Option<Vec<String>> =
        sqlx::query_scalar("SELECT markings FROM axiom.outcome_definitions WHERE name = $1 ORDER BY version DESC LIMIT 1")
            .bind(&spec.name)
            .fetch_optional(&mut *conn)
            .await?;
    if latest.is_some_and(|m| !visible(sec, m)) {
        return Err(Error::Conflict("this outcome name is not available".into()));
    }
    let next: i32 = sqlx::query_scalar("SELECT coalesce(max(version), 0) + 1 FROM axiom.outcome_definitions WHERE name = $1")
        .bind(&spec.name)
        .fetch_one(&mut *conn)
        .await?;
    let row = sqlx::query(&format!(
        "INSERT INTO axiom.outcome_definitions (name, version, spec, spec_sha256, markings, metric_name, metric_version, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING {COLS}"
    ))
    .bind(&spec.name)
    .bind(next)
    .bind(to_json(&spec)?)
    .bind(spec.sha256())
    .bind(vec_of(&spec.markings))
    .bind(&spec.kpi.metric)
    .bind(spec.kpi.metric_version)
    .bind(&sec.subject.id)
    .fetch_one(&mut *conn)
    .await?;
    Ok(from_row(&row)?.0)
}

/// One version (`None` = newest). `None` when missing or hidden (indistinguishable).
pub async fn get(
    conn: &mut PgConnection,
    sec: &SecurityContext,
    name: &str,
    version: Option<i32>,
) -> Result<Option<OutcomeVersion>, Error> {
    let row = sqlx::query(&format!(
        "SELECT {COLS} FROM axiom.outcome_definitions WHERE name = $1 AND ($2::integer IS NULL OR version = $2) ORDER BY version DESC LIMIT 1"
    ))
    .bind(name)
    .bind(version)
    .fetch_optional(&mut *conn)
    .await?;
    let Some(row) = row else { return Ok(None) };
    let (v, markings) = from_row(&row)?;
    Ok(visible(sec, markings).then_some(v))
}

/// The newest version of every outcome whose newest version the caller may see.
pub async fn list(conn: &mut PgConnection, sec: &SecurityContext) -> Result<Vec<OutcomeVersion>, Error> {
    let rows =
        sqlx::query(&format!("SELECT DISTINCT ON (name) {COLS} FROM axiom.outcome_definitions ORDER BY name, version DESC LIMIT 1000"))
            .fetch_all(&mut *conn)
            .await?;
    let mut out = Vec::new();
    for r in &rows {
        let (v, markings) = from_row(r)?;
        if visible(sec, markings) {
            out.push(v);
        }
    }
    Ok(out)
}
