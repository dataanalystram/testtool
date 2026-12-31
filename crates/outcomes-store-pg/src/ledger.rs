//! Value realisation ledger (`axiom.value_ledger`).
//!
//! * `record_contracted`: base fee + success fee of an APPROVED contract on the MEASURED
//!   improvement the caller can see INSIDE the contract's billing period (label = the
//!   measurement's, DERIVED at best; exact integer KPI values only).
//! * `record_estimated`: attributed improvement x the outcome's value assumption (INFERRED).
//! * Idempotency: at most one live (non-reversed) contracted entry per contract version (its one
//!   billing period) and one estimated entry per outcome version (its measurement window),
//!   enforced by the guard trigger + a partial unique index (409 otherwise); a correction is a
//!   reversal followed by a new record. A client `idempotency_key` makes a retried POST return
//!   the entry it already recorded (`created = false`); the same key on a different request
//!   is 409.
//! * `certify`: once, by someone other than the author, with MFA (application AND trigger).
//! * `reverse`: the exact negation of a visible entry, at most once (unique key + trigger), by
//!   someone other than the entry's author, with MFA when the entry is certified (application
//!   AND trigger).
//!   Entries are never edited or deleted (trigger, no DELETE / TRUNCATE grant).
//! * Totals are per currency in separate buckets (fact certified / fact uncertified /
//!   estimated) over the entries the caller may see.

use std::collections::BTreeMap;

use axiom_ontology::SecurityContext;
use axiom_outcomes::Issue;
use axiom_outcomes::ledger::{self as engine, CurrencyTotals, EntryDraft, EntryKind, LedgerEntry};
use axiom_outcomes::observe::{Reader, classification_str};
use chrono::NaiveDate;
use serde::Serialize;
use serde_json::Value;
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use crate::{Error, MAX_ROWS, analysis, bounded, class_of, contracts, dec, definitions, label_of, printable, reader, set_of, vec_of, visibility};

const COLS: &str = "id, seq, kind, outcome_name, outcome_version, contract_name, contract_version, currency, amount::text AS amount, label,
    basis, evidence, markings, clearance, reverses, created_by, created_at, certified, certified_by, certified_at";

fn from_row(r: &PgRow) -> Result<LedgerEntry, Error> {
    let kind: String = r.try_get("kind")?;
    let amount: String = r.try_get("amount")?;
    let label: String = r.try_get("label")?;
    let clearance: String = r.try_get("clearance")?;
    let markings: Vec<String> = r.try_get("markings")?;
    let basis: Value = r.try_get("basis")?;
    Ok(LedgerEntry {
        id: r.try_get("id")?,
        seq: r.try_get("seq")?,
        kind: EntryKind::parse(&kind).ok_or_else(|| Error::Corrupt(format!("entry kind {kind}")))?,
        outcome: r.try_get("outcome_name")?,
        outcome_version: r.try_get("outcome_version")?,
        contract: r.try_get("contract_name")?,
        contract_version: r.try_get("contract_version")?,
        currency: r.try_get("currency")?,
        amount: dec(&amount)?,
        label: label_of(&label)?,
        basis,
        evidence: r.try_get("evidence")?,
        markings: set_of(markings),
        clearance: class_of(&clearance)?,
        reverses: r.try_get("reverses")?,
        created_by: r.try_get("created_by")?,
        created_at: r.try_get("created_at")?,
        certified: r.try_get("certified")?,
        certified_by: r.try_get("certified_by")?,
        certified_at: r.try_get("certified_at")?,
    })
}

/// A recorded entry and whether this call created it (`false`: an idempotent replay).
#[derive(Debug, Clone, Serialize)]
pub struct Recorded {
    pub entry: LedgerEntry,
    pub created: bool,
}

fn valid_key(key: Option<&str>) -> Result<(), Error> {
    if key.is_some_and(|k| !printable(k, 1, 200) || k.contains('\n')) {
        return Err(Error::Invalid(vec![Issue::new("idempotency_key", "1..=200 printable characters")]));
    }
    Ok(())
}

/// The entry this caller already recorded with `key`, when it is for the same request.
async fn replay(
    conn: &mut PgConnection,
    sec: &SecurityContext,
    key: Option<&str>,
    same: impl Fn(&LedgerEntry) -> bool,
) -> Result<Option<Recorded>, Error> {
    let Some(key) = key else { return Ok(None) };
    let row = sqlx::query(sql!("SELECT {COLS} FROM axiom.value_ledger WHERE created_by = $1 AND idempotency_key = $2"))
        .bind(&sec.subject.id)
        .bind(key)
        .fetch_optional(&mut *conn)
        .await?;
    let Some(row) = row else { return Ok(None) };
    let e = from_row(&row)?;
    if same(&e) && reader(sec).may_see(&e.markings, e.clearance) {
        return Ok(Some(Recorded { entry: e, created: false }));
    }
    Err(Error::Conflict("idempotency_key was already used for a different request".into()))
}

/// 409 when the slot already holds a live (non-reversed) entry (the trigger and the partial
/// unique index enforce the same rule; this gives the caller a clear message first).
async fn slot_free(conn: &mut PgConnection, slot: &str, what: &str) -> Result<(), Error> {
    let live: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM axiom.value_ledger e WHERE e.slot = $1
             AND NOT EXISTS (SELECT 1 FROM axiom.value_ledger x WHERE x.tenant_id = e.tenant_id AND x.reverses = e.id))",
    )
    .bind(slot)
    .fetch_one(&mut *conn)
    .await?;
    if live {
        return Err(Error::Conflict(format!("{what} is already recorded; reverse that entry to record a correction")));
    }
    Ok(())
}

async fn insert(conn: &mut PgConnection, sec: &SecurityContext, d: &EntryDraft, key: Option<&str>) -> Result<LedgerEntry, Error> {
    if d.markings.len() > 64 || d.evidence.len() > 512 {
        return Err(Error::Unprocessable("the entry carries more than 64 markings or 512 evidence ids".into()));
    }
    let row = sqlx::query(sql!(
        "INSERT INTO axiom.value_ledger (kind, outcome_name, outcome_version, contract_name, contract_version, currency, amount, label,
             basis, evidence, markings, clearance, reverses, created_by, idempotency_key)
         VALUES ($1, $2, $3, $4, $5, $6, $7::numeric, $8, $9, $10, $11, $12, $13, $14, $15) RETURNING {COLS}"
    ))
    .bind(d.kind.as_str())
    .bind(&d.outcome)
    .bind(d.outcome_version)
    .bind(d.contract.as_ref().map(|c| c.0.clone()))
    .bind(d.contract.as_ref().map(|c| c.1))
    .bind(&d.currency)
    .bind(d.amount.to_string())
    .bind(d.label.as_str())
    .bind(d.basis.clone())
    .bind(d.evidence.clone())
    .bind(vec_of(&d.markings))
    .bind(classification_str(d.clearance))
    .bind(d.reverses)
    .bind(&sec.subject.id)
    .bind(key)
    .fetch_one(&mut *conn)
    .await?;
    from_row(&row)
}

/// Record the contracted fee of `contract`@`version` (its one billing period) as the caller.
pub async fn record_contracted(
    conn: &mut PgConnection,
    sec: &SecurityContext,
    contract: &str,
    version: i32,
    key: Option<&str>,
) -> Result<Recorded, Error> {
    valid_key(key)?;
    let c = contracts::get(conn, sec, contract, Some(version)).await?.ok_or(Error::NotFound)?;
    let same = |e: &LedgerEntry| {
        e.kind == EntryKind::Contracted && e.contract.as_deref() == Some(contract) && e.contract_version == Some(version)
    };
    if let Some(r) = replay(conn, sec, key, same).await? {
        return Ok(r);
    }
    if !c.approved {
        return Err(Error::Conflict("the contract version is not approved".into()));
    }
    slot_free(conn, &format!("contracted:{contract}@{version}"), "the fee of this contract version's billing period").await?;
    let ov = definitions::get(conn, sec, &c.spec.outcome, Some(c.spec.outcome_version)).await?.ok_or(Error::NotFound)?;
    let a = analysis::contract_basis(conn, sec, &ov, c.spec.billing_period).await?;
    let d = engine::contracted(&ov.spec, ov.version, &c.spec, c.version, &a)?;
    Ok(Recorded { entry: insert(conn, sec, &d, key).await?, created: true })
}

/// Record the estimated value of `outcome` (newest version when `version` is `None`) for its
/// measurement window, as the caller.
pub async fn record_estimated(
    conn: &mut PgConnection,
    sec: &SecurityContext,
    outcome: &str,
    version: Option<i32>,
    today: NaiveDate,
    key: Option<&str>,
) -> Result<Recorded, Error> {
    valid_key(key)?;
    let same = |e: &LedgerEntry| {
        e.kind == EntryKind::Estimated && e.outcome == outcome && version.is_none_or(|v| e.outcome_version == v)
    };
    if let Some(r) = replay(conn, sec, key, same).await? {
        return Ok(r);
    }
    let rep = analysis::report(conn, sec, outcome, version, today).await?.ok_or(Error::NotFound)?;
    slot_free(conn, &format!("estimated:{}@{}", rep.outcome.name, rep.outcome.version), "the estimate of this outcome version").await?;
    let d = engine::estimated(&rep.outcome.spec, rep.outcome.version, &rep.attribution)?;
    Ok(Recorded { entry: insert(conn, sec, &d, key).await?, created: true })
}

/// One entry; `None` when missing or hidden.
pub async fn get(conn: &mut PgConnection, sec: &SecurityContext, id: Uuid) -> Result<Option<LedgerEntry>, Error> {
    let row = sqlx::query(sql!("SELECT {COLS} FROM axiom.value_ledger WHERE id = $1")).bind(id).fetch_optional(&mut *conn).await?;
    let Some(row) = row else { return Ok(None) };
    let e = from_row(&row)?;
    Ok(reader(sec).may_see(&e.markings, e.clearance).then_some(e))
}

/// Certify an entry as the caller.
pub async fn certify(conn: &mut PgConnection, sec: &SecurityContext, id: Uuid) -> Result<LedgerEntry, Error> {
    let e = get(conn, sec, id).await?.ok_or(Error::NotFound)?;
    if !sec.subject.mfa {
        return Err(Error::Forbidden("certifying a ledger entry requires multi-factor authentication".into()));
    }
    if e.created_by == sec.subject.id {
        return Err(Error::Forbidden("separation of duties: the author cannot certify their own entry".into()));
    }
    if e.certified {
        return Err(Error::Conflict("this entry is already certified".into()));
    }
    let row = sqlx::query(sql!(
        "UPDATE axiom.value_ledger SET certified = true, certified_by = $2, certified_at = now(), certified_mfa = true WHERE id = $1 RETURNING {COLS}"
    ))
    .bind(id)
    .bind(&sec.subject.id)
    .fetch_one(&mut *conn)
    .await?;
    from_row(&row)
}

/// Append the exact reversal of a visible entry as the caller.
pub async fn reverse(conn: &mut PgConnection, sec: &SecurityContext, id: Uuid, reason: &str) -> Result<LedgerEntry, Error> {
    if !printable(reason, 1, 500) {
        return Err(Error::Invalid(vec![Issue::new("reason", "1..=500 printable characters")]));
    }
    let e = get(conn, sec, id).await?.ok_or(Error::NotFound)?;
    if e.created_by == sec.subject.id {
        return Err(Error::Forbidden("separation of duties: the author cannot reverse their own entry".into()));
    }
    if e.certified && !sec.subject.mfa {
        return Err(Error::Forbidden("reversing a certified entry requires multi-factor authentication".into()));
    }
    let reversed: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM axiom.value_ledger WHERE reverses = $1)").bind(id).fetch_one(&mut *conn).await?;
    if reversed {
        return Err(Error::Conflict("this entry is already reversed".into()));
    }
    let d = engine::reversal(&e, reason)?;
    insert(conn, sec, &d, None).await
}

/// Entries the reader may see (optionally of one outcome), in sequence order.
pub async fn visible(conn: &mut PgConnection, r: &Reader, outcome: Option<&str>) -> Result<Vec<LedgerEntry>, Error> {
    let (held, levels) = visibility(r);
    let rows = sqlx::query(sql!(
        "SELECT {COLS} FROM axiom.value_ledger WHERE ($1::text IS NULL OR outcome_name = $1)
             AND markings <@ $3::text[] AND clearance = ANY($4::text[]) ORDER BY seq LIMIT $2"
    ))
    .bind(outcome)
    .bind(MAX_ROWS + 1)
    .bind(held)
    .bind(levels)
    .fetch_all(&mut *conn)
    .await?;
    let rows = bounded(rows, "ledger entries")?;
    let mut out = Vec::new();
    for row in &rows {
        let e = from_row(row)?;
        if r.may_see(&e.markings, e.clearance) {
            out.push(e);
        }
    }
    Ok(out)
}

/// Per-currency totals over the entries the caller may see.
pub async fn totals(
    conn: &mut PgConnection,
    sec: &SecurityContext,
    outcome: Option<&str>,
) -> Result<BTreeMap<String, CurrencyTotals>, Error> {
    let entries = visible(conn, &reader(sec), outcome).await?;
    Ok(engine::totals(&entries)?)
}
