//! Recommendations (`axiom.outcome_recommendations`): an M4 insight the caller can SEE, turned
//! into a proposed action for an outcome the caller can see. The insight is looked up in the
//! caller's own insight feed (computed from their secure snapshot), so a hidden insight and a
//! made-up id give the same `NotFound`; so does a hidden outcome. The action type must be an
//! action type of the published ontology. Markings = insight markings + outcome markings.

use axiom_intelligence::model::NoModel;
use axiom_intelligence_store_pg::service;
use axiom_ontology::SecurityContext;
use axiom_ontology_store_pg::store;
use axiom_outcomes::Issue;
use axiom_outcomes::actions::{Recommendation, valid_insight_id};
use axiom_outcomes::observe::{Reader, classification_str};
use axiom_outcomes::spec::valid_name;
use chrono::NaiveDate;
use serde::Deserialize;
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row};

use crate::{Error, MAX_ROWS, bounded, class_of, definitions, label_of, printable, set_of, vec_of, visibility};

/// The request body of a new recommendation.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewRecommendation {
    pub insight_id: String,
    pub action_type: String,
    pub rationale: String,
}

const COLS: &str = "id, outcome_name, insight_id, action_type, rationale, insight_label, markings, clearance, created_by, created_at";

fn from_row(r: &PgRow) -> Result<Recommendation, Error> {
    let label: String = r.try_get("insight_label")?;
    let clearance: String = r.try_get("clearance")?;
    let markings: Vec<String> = r.try_get("markings")?;
    Ok(Recommendation {
        id: r.try_get("id")?,
        outcome: r.try_get("outcome_name")?,
        insight_id: r.try_get("insight_id")?,
        action_type: r.try_get("action_type")?,
        rationale: r.try_get("rationale")?,
        insight_label: label_of(&label)?,
        markings: set_of(markings),
        clearance: class_of(&clearance)?,
        created_by: r.try_get("created_by")?,
        created_at: r.try_get("created_at")?,
    })
}

/// Record a recommendation for `outcome` (newest version must be visible) as the caller.
pub async fn create(
    conn: &mut PgConnection,
    sec: &SecurityContext,
    outcome: &str,
    req: &NewRecommendation,
    as_of: NaiveDate,
) -> Result<Recommendation, Error> {
    let mut issues = Vec::new();
    if !valid_insight_id(&req.insight_id) {
        issues.push(Issue::new("insight_id", "must be an axiom.insight/v1 id"));
    }
    if !valid_name(&req.action_type) {
        issues.push(Issue::new("action_type", "must be an action type name"));
    }
    if !printable(&req.rationale, 1, 2000) {
        issues.push(Issue::new("rationale", "1..=2000 printable characters"));
    }
    if !issues.is_empty() {
        return Err(Error::Invalid(issues));
    }
    let ov = definitions::get(conn, sec, outcome, None).await?.ok_or(Error::NotFound)?;
    let insight = service::feed(conn, sec, as_of, &NoModel).await?.into_iter().find(|i| i.id == req.insight_id).ok_or(Error::NotFound)?;
    let published = store::published(conn).await?;
    if !published.is_some_and(|(_, def)| def.action_types.iter().any(|a| a.api_name == req.action_type)) {
        return Err(Error::Invalid(vec![Issue::new("action_type", "not an action type of the published ontology")]));
    }
    let mut markings = insight.markings.clone();
    markings.extend(ov.spec.markings.iter().cloned());
    if markings.len() > 64 {
        return Err(Error::Unprocessable("the recommendation carries more than 64 markings".into()));
    }
    let row = sqlx::query(sql!(
        "INSERT INTO axiom.outcome_recommendations (outcome_name, insight_id, action_type, rationale, insight_label, markings, clearance, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING {COLS}"
    ))
    .bind(&ov.name)
    .bind(&req.insight_id)
    .bind(&req.action_type)
    .bind(&req.rationale)
    .bind(insight.label.as_str())
    .bind(vec_of(&markings))
    .bind(classification_str(sec.subject.clearance))
    .bind(&sec.subject.id)
    .fetch_one(&mut *conn)
    .await?;
    from_row(&row)
}

/// Recommendations of an outcome the reader may see, oldest first.
pub async fn visible_for(conn: &mut PgConnection, r: &Reader, outcome: &str) -> Result<Vec<Recommendation>, Error> {
    let (held, levels) = visibility(r);
    let rows =
        sqlx::query(sql!(
            "SELECT {COLS} FROM axiom.outcome_recommendations WHERE outcome_name = $1
                 AND markings <@ $3::text[] AND clearance = ANY($4::text[]) ORDER BY created_at, id LIMIT $2"
        ))
            .bind(outcome)
            .bind(MAX_ROWS + 1)
            .bind(held)
            .bind(levels)
            .fetch_all(&mut *conn)
            .await?;
    let rows = bounded(rows, "recommendations")?;
    let mut out = Vec::new();
    for row in &rows {
        let rec = from_row(row)?;
        if r.may_see(&rec.markings, rec.clearance) {
            out.push(rec);
        }
    }
    Ok(out)
}
