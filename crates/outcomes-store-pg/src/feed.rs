//! Home feed (`GET /api/v1/feed`): the caller's visible M4 insights plus their visible outcomes
//! that are at risk or breached, classified by `axiom.feed_rules/v1`, with the caller's own
//! done / reminded state (rows readable and writable only by that principal: restrictive RLS
//! policy + owner trigger). Changing the state of an item the caller cannot currently see is
//! `NotFound` (hidden == missing).

use std::collections::BTreeMap;

use axiom_intelligence::model::NoModel;
use axiom_intelligence_store_pg::service;
use axiom_ontology::SecurityContext;
use axiom_outcomes::Issue;
use axiom_outcomes::feed::{self as rules, FeedItem, FeedStatus};
use chrono::{DateTime, Duration, NaiveDate, Utc};
use sqlx::{PgConnection, Row};

use crate::{Error, analysis, definitions};

type States = BTreeMap<String, (FeedStatus, Option<DateTime<Utc>>)>;

/// Longest a reminder may be deferred.
pub const MAX_REMIND_DAYS: i64 = 366;

async fn states(conn: &mut PgConnection, sec: &SecurityContext) -> Result<States, Error> {
    let rows = sqlx::query("SELECT item_id, status, remind_at FROM axiom.feed_item_states WHERE principal_id = $1 LIMIT 10000")
        .bind(&sec.subject.id)
        .fetch_all(&mut *conn)
        .await?;
    let mut out = States::new();
    for r in &rows {
        let status: String = r.try_get("status")?;
        let status = FeedStatus::parse(&status).ok_or_else(|| Error::Corrupt(format!("feed status {status}")))?;
        out.insert(r.try_get("item_id")?, (status, r.try_get("remind_at")?));
    }
    Ok(out)
}

/// The caller's feed: Signal first, then open / reminded / done, newest, id.
pub async fn items(conn: &mut PgConnection, sec: &SecurityContext, today: NaiveDate, now: DateTime<Utc>) -> Result<Vec<FeedItem>, Error> {
    let mut items: Vec<FeedItem> = service::feed(conn, sec, today, &NoModel).await?.iter().map(rules::from_insight).collect();
    for ov in definitions::list(conn, sec).await? {
        let (name, version, title) = (ov.name.clone(), ov.version, ov.spec.title.clone());
        let rep = analysis::report_for(conn, sec, ov, today).await?;
        if let Some(it) = rules::from_outcome(&name, version, &title, &rep.progress, today) {
            items.push(it);
        }
    }
    let st = states(conn, sec).await?;
    rules::apply_state(&mut items, &st, now);
    rules::sort(&mut items);
    Ok(items)
}

/// Mark an item done, or remind the caller at `remind_at` (re-opens then).
pub async fn set_state(
    conn: &mut PgConnection,
    sec: &SecurityContext,
    item_id: &str,
    status: FeedStatus,
    remind_at: Option<DateTime<Utc>>,
    today: NaiveDate,
) -> Result<FeedItem, Error> {
    let now = sec.now;
    match (status, remind_at) {
        (FeedStatus::Done, None) => {}
        (FeedStatus::Reminded, Some(t)) if t > now && t <= now + Duration::days(MAX_REMIND_DAYS) => {}
        (FeedStatus::Reminded, _) => {
            return Err(Error::Invalid(vec![Issue::new("remind_at", "must be in the future and at most 366 days ahead")]));
        }
        _ => return Err(Error::Invalid(vec![Issue::new("status", "must be done (no remind_at) or reminded (with remind_at)")])),
    }
    let mut it = items(conn, sec, today, now).await?.into_iter().find(|i| i.id == item_id).ok_or(Error::NotFound)?;
    sqlx::query(
        "INSERT INTO axiom.feed_item_states (principal_id, item_id, status, remind_at) VALUES ($1, $2, $3, $4)
         ON CONFLICT (tenant_id, principal_id, item_id) DO UPDATE SET status = EXCLUDED.status, remind_at = EXCLUDED.remind_at, updated_at = now()",
    )
    .bind(&sec.subject.id)
    .bind(item_id)
    .bind(status.as_str())
    .bind(remind_at)
    .execute(&mut *conn)
    .await?;
    it.status = status;
    it.remind_at = remind_at;
    Ok(it)
}
