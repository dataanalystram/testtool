//! Actions taken (`axiom.outcome_actions`): ingestion of `axiom.action_taken/v1` events from
//! agents (M5), automation (M7) or people, over HTTP or from an outbox envelope.
//!
//! * Validated (`ActionTakenEvent::validate`), recorded with the AUTHENTICATED reporter (the
//!   caller), never the producer-supplied `executed_by`.
//! * Idempotent: a replay of the identical event by the same reporter returns the stored record
//!   (`created = false`); a different event reusing the `event_id` or `idempotency_key` is a
//!   conflict (also when the stored one is hidden from the caller: no content is revealed).
//! * The event holds references only, so it is stored at clearance `internal`; its markings
//!   (which the reporter must hold) decide who sees it.
//! * An event that names an `outcome` must name one the reporter can see (newest version;
//!   hidden == missing, the same 422 as a name that does not exist), must carry every marking
//!   of that outcome (so it is attested, see `axiom_outcomes::actions::attested`), and its
//!   `occurred_at` must lie no earlier than the outcome's measurement window start and no more
//!   than 7 days before now (back-dating bound; the database checks the 7 days again against
//!   the server-set `recorded_at`). `recommendation_id` is not resolved.
//! * Recording an action never changes an outcome's status (an activity is not an outcome).

use axiom_authorization::Classification;
use axiom_ontology::SecurityContext;
use axiom_outcomes::Issue;
use axiom_outcomes::actions::{ActionTaken, ActionTakenEvent};
use axiom_outcomes::observe::{Reader, classification_str};
use chrono::{DateTime, NaiveTime, Utc};
use serde::Serialize;
use serde_json::Value;
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row};

use crate::{Error, MAX_ROWS, bounded, class_of, definitions, reader, to_json, vec_of, visibility};

/// Clearance every action record is stored with (references only).
pub const ACTION_CLEARANCE: Classification = Classification::Internal;

const COLS: &str = "id, event, reported_by, recorded_at, clearance";

fn from_row(r: &PgRow) -> Result<ActionTaken, Error> {
    let event: Value = r.try_get("event")?;
    let clearance: String = r.try_get("clearance")?;
    Ok(ActionTaken {
        id: r.try_get("id")?,
        event: serde_json::from_value(event).map_err(|e| Error::Corrupt(format!("stored action event: {e}")))?,
        reported_by: r.try_get("reported_by")?,
        recorded_at: r.try_get("recorded_at")?,
        clearance: class_of(&clearance)?,
    })
}

/// The stored record and whether this call created it.
#[derive(Debug, Clone, Serialize)]
pub struct Ingested {
    pub action: ActionTaken,
    pub created: bool,
}

/// Record an action-taken event reported by the caller.
pub async fn ingest(conn: &mut PgConnection, sec: &SecurityContext, ev: &ActionTakenEvent, now: DateTime<Utc>) -> Result<Ingested, Error> {
    ev.validate(now).map_err(Error::Invalid)?;
    let r = reader(sec);
    if !ev.markings.is_subset(&r.markings) {
        return Err(Error::Invalid(vec![Issue::new("markings", "a reporter can apply only markings they hold")]));
    }
    if let Some(name) = ev.outcome.as_deref() {
        let Some(ov) = definitions::get(conn, sec, name, None).await? else {
            return Err(Error::Invalid(vec![Issue::new("outcome", "no such outcome")]));
        };
        if !ov.spec.markings.is_subset(&ev.markings) {
            return Err(Error::Invalid(vec![Issue::new("markings", "an action on an outcome must carry every marking of the outcome")]));
        }
        if ev.occurred_at < ov.spec.measurement.start.and_time(NaiveTime::MIN).and_utc() {
            return Err(Error::Invalid(vec![Issue::new("occurred_at", "must not be before the outcome's measurement window")]));
        }
    }
    let existing = sqlx::query(sql!("SELECT {COLS} FROM axiom.outcome_actions WHERE event_id = $1 OR idempotency_key = $2 LIMIT 2"))
        .bind(ev.event_id)
        .bind(&ev.idempotency_key)
        .fetch_all(&mut *conn)
        .await?;
    if let [row] = existing.as_slice() {
        let a = from_row(row)?;
        if a.event == *ev && a.reported_by == sec.subject.id && r.may_see(&a.event.markings, a.clearance) {
            return Ok(Ingested { action: a, created: false });
        }
    }
    if !existing.is_empty() {
        return Err(Error::Conflict("event_id or idempotency_key was already used by a different event".into()));
    }
    let row = sqlx::query(sql!(
        "INSERT INTO axiom.outcome_actions (event_id, idempotency_key, event, action_type, source, status, occurred_at, outcome_name,
             recommendation_id, markings, clearance, reported_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) RETURNING {COLS}"
    ))
    .bind(ev.event_id)
    .bind(&ev.idempotency_key)
    .bind(to_json(ev)?)
    .bind(&ev.action_type)
    .bind(ev.source.as_str())
    .bind(ev.status.as_str())
    .bind(ev.occurred_at)
    .bind(ev.outcome.clone())
    .bind(ev.recommendation_id)
    .bind(vec_of(&ev.markings))
    .bind(classification_str(ACTION_CLEARANCE))
    .bind(&sec.subject.id)
    .fetch_one(&mut *conn)
    .await?;
    Ok(Ingested { action: from_row(&row)?, created: true })
}

/// Actions linked to `outcome` the reader may see, in occurrence order.
pub async fn visible_for(conn: &mut PgConnection, r: &Reader, outcome: &str) -> Result<Vec<ActionTaken>, Error> {
    let (held, levels) = visibility(r);
    let rows = sqlx::query(sql!(
        "SELECT {COLS} FROM axiom.outcome_actions WHERE outcome_name = $1
             AND markings <@ $3::text[] AND clearance = ANY($4::text[]) ORDER BY occurred_at, id LIMIT $2"
    ))
    .bind(outcome)
    .bind(MAX_ROWS + 1)
    .bind(held)
    .bind(levels)
    .fetch_all(&mut *conn)
    .await?;
    let rows = bounded(rows, "actions")?;
    let mut out = Vec::new();
    for row in &rows {
        let a = from_row(row)?;
        if r.may_see(&a.event.markings, a.clearance) {
            out.push(a);
        }
    }
    Ok(out)
}
