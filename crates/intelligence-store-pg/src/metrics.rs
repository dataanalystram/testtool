//! Per-tenant metric definitions (`axiom.metric_definitions`, block F migration).
//!
//! * Saving validates the YAML against the PUBLISHED ontology (`metric::compile`) and stores a
//!   new immutable version (1, 2, ...); two concurrent saves of one name cannot both win the
//!   same version (unique key -> 409 conflict).
//! * Certification marks one version certified, once, by someone other than its author; the
//!   database enforces the same rules (CHECK + trigger), so the application cannot bypass them.

use axiom_intelligence::metric::{self, MetricSpec};
use axiom_ontology::{OntologyDefinition, OntologyError};
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use crate::Error;

/// One stored version.
#[derive(Debug, Clone, Serialize)]
pub struct MetricVersion {
    pub id: Uuid,
    pub name: String,
    pub version: i32,
    pub spec: MetricSpec,
    pub source_yaml: String,
    pub spec_sha256: String,
    pub ontology_version: Option<i32>,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub certified: bool,
    pub certified_by: Option<String>,
    pub certified_at: Option<DateTime<Utc>>,
}

/// The newest version of each metric, plus its newest certified version.
#[derive(Debug, Clone, Serialize)]
pub struct MetricSummary {
    pub name: String,
    pub display_name: String,
    pub latest_version: i32,
    pub latest_certified_version: Option<i32>,
    pub source: String,
}

const COLS: &str = "id, name, version, spec, source_yaml, spec_sha256, ontology_version, created_by, created_at, certified, certified_by, certified_at";

fn version_from(r: &sqlx::postgres::PgRow) -> Result<MetricVersion, Error> {
    let spec: Value = r.try_get("spec")?;
    let spec: MetricSpec = serde_json::from_value(spec).map_err(|e| OntologyError::Corrupt(format!("stored metric spec: {e}")))?;
    Ok(MetricVersion {
        id: r.try_get("id")?,
        name: r.try_get("name")?,
        version: r.try_get("version")?,
        spec,
        source_yaml: r.try_get("source_yaml")?,
        spec_sha256: r.try_get("spec_sha256")?,
        ontology_version: r.try_get("ontology_version")?,
        created_by: r.try_get("created_by")?,
        created_at: r.try_get("created_at")?,
        certified: r.try_get("certified")?,
        certified_by: r.try_get("certified_by")?,
        certified_at: r.try_get("certified_at")?,
    })
}

/// Validate and save a new version of the metric the document names.
pub async fn save(
    conn: &mut PgConnection,
    def: &OntologyDefinition,
    ontology_version: i32,
    yaml: &str,
    actor: &str,
) -> Result<MetricVersion, Error> {
    let spec = metric::parse_yaml(yaml)?;
    let compiled = metric::compile(&spec, def)?;
    let spec_json = serde_json::to_value(&spec).map_err(|e| OntologyError::Corrupt(e.to_string()))?;
    let next: i32 = sqlx::query_scalar("SELECT coalesce(max(version), 0) + 1 FROM axiom.metric_definitions WHERE name = $1")
        .bind(&spec.name)
        .fetch_one(&mut *conn)
        .await?;
    let row = sqlx::query(
        "INSERT INTO axiom.metric_definitions (name, version, spec, source_yaml, spec_sha256, ontology_version, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         RETURNING id, name, version, spec, source_yaml, spec_sha256, ontology_version, created_by, created_at, certified, certified_by, certified_at",
    )
    .bind(&spec.name)
    .bind(next)
    .bind(&spec_json)
    .bind(yaml)
    .bind(&compiled.spec_sha256)
    .bind(ontology_version)
    .bind(actor)
    .fetch_one(&mut *conn)
    .await?;
    version_from(&row)
}

/// One version (`None` = newest).
pub async fn get(conn: &mut PgConnection, name: &str, version: Option<i32>) -> Result<Option<MetricVersion>, Error> {
    let row = sqlx::query(
        "SELECT id, name, version, spec, source_yaml, spec_sha256, ontology_version, created_by, created_at, certified, certified_by, certified_at
         FROM axiom.metric_definitions WHERE name = $1 AND ($2::integer IS NULL OR version = $2) ORDER BY version DESC LIMIT 1",
    )
    .bind(name)
    .bind(version)
    .fetch_optional(&mut *conn)
    .await?;
    row.as_ref().map(version_from).transpose()
}

/// Every version of one metric, newest first.
pub async fn history(conn: &mut PgConnection, name: &str) -> Result<Vec<MetricVersion>, Error> {
    let rows = sqlx::query(
        "SELECT id, name, version, spec, source_yaml, spec_sha256, ontology_version, created_by, created_at, certified, certified_by, certified_at
         FROM axiom.metric_definitions WHERE name = $1 ORDER BY version DESC LIMIT 1000",
    )
    .bind(name)
    .fetch_all(&mut *conn)
    .await?;
    rows.iter().map(version_from).collect()
}

/// Newest version of every metric.
pub async fn list(conn: &mut PgConnection) -> Result<Vec<MetricSummary>, Error> {
    let rows = sqlx::query(
        "SELECT DISTINCT ON (name) name, version, spec,
                (SELECT max(c.version) FROM axiom.metric_definitions c WHERE c.tenant_id = m.tenant_id AND c.name = m.name AND c.certified) AS certified_version
         FROM axiom.metric_definitions m ORDER BY name, version DESC LIMIT 1000",
    )
    .fetch_all(&mut *conn)
    .await?;
    let mut out = Vec::new();
    for r in &rows {
        let spec: Value = r.try_get("spec")?;
        out.push(MetricSummary {
            name: r.try_get("name")?,
            display_name: spec.get("display_name").and_then(Value::as_str).unwrap_or_default().to_string(),
            latest_version: r.try_get("version")?,
            latest_certified_version: r.try_get("certified_version")?,
            source: spec.get("source").and_then(Value::as_str).unwrap_or_default().to_string(),
        });
    }
    Ok(out)
}

/// Certify `name`@`version`. `NotFound` when it does not exist; `Forbidden` when the certifier
/// is its author; `Conflict` when already certified.
pub async fn certify(conn: &mut PgConnection, name: &str, version: i32, actor: &str) -> Result<MetricVersion, Error> {
    let row = sqlx::query("SELECT created_by, certified FROM axiom.metric_definitions WHERE name = $1 AND version = $2 FOR UPDATE")
        .bind(name)
        .bind(version)
        .fetch_optional(&mut *conn)
        .await?;
    let Some(row) = row else { return Err(OntologyError::NotFound.into()) };
    let created_by: String = row.try_get("created_by")?;
    let certified: bool = row.try_get("certified")?;
    if created_by == actor {
        return Err(OntologyError::Forbidden("separation of duties: the author cannot certify their own metric".into()).into());
    }
    if certified {
        return Err(OntologyError::Conflict("this metric version is already certified".into()).into());
    }
    let row = sqlx::query(
        "UPDATE axiom.metric_definitions SET certified = true, certified_by = $3, certified_at = now()
         WHERE name = $1 AND version = $2
         RETURNING id, name, version, spec, source_yaml, spec_sha256, ontology_version, created_by, created_at, certified, certified_by, certified_at",
    )
    .bind(name)
    .bind(version)
    .bind(actor)
    .fetch_one(&mut *conn)
    .await?;
    version_from(&row)
}

#[doc(hidden)]
pub const _COLUMNS: &str = COLS;
