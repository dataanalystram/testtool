//! Identity matching runs over materialised objects of two mappings, the review queue, and
//! relationship-proposal decisions. Links never merge objects; they are recorded facts with
//! evidence. Decisions are MFA-human only and never by the link's or proposal's creator (the
//! database trigger enforces both).

use std::collections::BTreeMap;

use axiom_dataintel::contract_shim::{IdentityLink, LinkStatus, RecordRef};
use axiom_dataintel::ident::ontology_name_ok;
use axiom_dataintel::identity::{Candidate, MatchConfig, match_candidates};
use axiom_ontology_store_pg::store as ostore;
use axiom_tenancy::TenantTx;
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::{Value, json};
use sqlx::Row;
use uuid::Uuid;

use crate::{StoreError, json_err, mappings};

/// Most candidates read per side in one run.
pub const MAX_CANDIDATES: i64 = 50_000;

fn attr_text(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

async fn candidates(tx: &mut TenantTx, key: &str) -> Result<Vec<Candidate>, StoreError> {
    let m = mappings::active(tx, key).await?.ok_or_else(|| StoreError::Invalid(format!("mapping {key} has no approved version")))?;
    let rows = sqlx::query(
        "SELECT l.record_id, l.entity_id, e.properties FROM axiom.di_record_ledger l
           JOIN axiom.entities e ON e.tenant_id = l.tenant_id AND e.id = l.entity_id
          WHERE l.mapping_key = $1 AND l.deleted_at IS NULL AND e.valid_to IS NULL ORDER BY l.record_id LIMIT $2",
    )
    .bind(key)
    .bind(MAX_CANDIDATES)
    .fetch_all(tx.conn())
    .await?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let props: Value = r.try_get("properties")?;
        let attrs: BTreeMap<String, String> =
            props.as_object().map(|o| o.iter().filter_map(|(k, v)| attr_text(v).map(|t| (k.clone(), t))).collect()).unwrap_or_default();
        out.push(Candidate {
            record: RecordRef { entity_id: r.try_get("entity_id")?, system: m.connector_id.clone(), record_id: r.try_get("record_id")? },
            attrs,
        });
    }
    Ok(out)
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct MatchSummary {
    pub left_candidates: usize,
    pub right_candidates: usize,
    pub accepted: usize,
    pub review: usize,
    pub already_linked: usize,
}

/// Match the objects of `left_key` against those of `right_key` and store new links.
pub async fn run_matching(
    tx: &mut TenantTx,
    left_key: &str,
    right_key: &str,
    cfg: &MatchConfig,
    actor: &str,
) -> Result<MatchSummary, StoreError> {
    cfg.validate().map_err(StoreError::Invalid)?;
    if left_key == right_key {
        return Err(StoreError::Invalid("identity matching needs two different mappings".into()));
    }
    let left = candidates(tx, left_key).await?;
    let right = candidates(tx, right_key).await?;
    let links: Vec<IdentityLink> = match_candidates(&left, &right, cfg).map_err(StoreError::Invalid)?;
    let cfg_sha = axiom_dataintel::sha256_json(&serde_json::to_value(cfg).map_err(json_err)?);
    let mut s = MatchSummary { left_candidates: left.len(), right_candidates: right.len(), ..MatchSummary::default() };
    for l in &links {
        let res = sqlx::query(
            "INSERT INTO axiom.di_identity_links (left_entity, left_system, left_record, right_entity, right_system, right_record, method, score,
                 status, evidence, note, config_sha256, created_by)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8::numeric, $9, $10, $11, $12, $13)
             ON CONFLICT (tenant_id, left_entity, right_entity) DO NOTHING",
        )
        .bind(l.left.entity_id)
        .bind(&l.left.system)
        .bind(&l.left.record_id)
        .bind(l.right.entity_id)
        .bind(&l.right.system)
        .bind(&l.right.record_id)
        .bind(match l.method {
            axiom_dataintel::contract_shim::MatchMethod::Deterministic => "deterministic",
            axiom_dataintel::contract_shim::MatchMethod::Fuzzy => "fuzzy",
        })
        .bind(l.score.to_string())
        .bind(l.status.as_str())
        .bind(serde_json::to_value(&l.evidence).map_err(json_err)?)
        .bind(&l.note)
        .bind(&cfg_sha)
        .bind(actor)
        .execute(tx.conn())
        .await?;
        if res.rows_affected() == 0 {
            s.already_linked += 1;
        } else if l.status == LinkStatus::Accepted {
            s.accepted += 1;
        } else {
            s.review += 1;
        }
    }
    Ok(s)
}

const LINK_COLS: &str =
    "id, left_entity, left_system, left_record, right_entity, right_system, right_record, method, score::text AS score, status, evidence, note,
    created_by, created_at, decided_by, decided_at";

fn link_json(r: &sqlx::postgres::PgRow) -> Result<Value, StoreError> {
    Ok(json!({
        "id": r.try_get::<Uuid, _>("id")?,
        "left": {"entity_id": r.try_get::<Uuid, _>("left_entity")?, "system": r.try_get::<String, _>("left_system")?, "record_id": r.try_get::<String, _>("left_record")?},
        "right": {"entity_id": r.try_get::<Uuid, _>("right_entity")?, "system": r.try_get::<String, _>("right_system")?, "record_id": r.try_get::<String, _>("right_record")?},
        "method": r.try_get::<String, _>("method")?, "score": r.try_get::<String, _>("score")?, "status": r.try_get::<String, _>("status")?,
        "evidence": r.try_get::<Value, _>("evidence")?, "note": r.try_get::<Option<String>, _>("note")?,
        "created_by": r.try_get::<String, _>("created_by")?, "created_at": r.try_get::<DateTime<Utc>, _>("created_at")?,
        "decided_by": r.try_get::<Option<String>, _>("decided_by")?, "decided_at": r.try_get::<Option<DateTime<Utc>>, _>("decided_at")?,
    }))
}

/// Links, optionally only one status (`review` is the queue).
pub async fn links(tx: &mut TenantTx, status: Option<&str>, limit: i64) -> Result<Vec<Value>, StoreError> {
    let sql = format!(
        "SELECT {LINK_COLS} FROM axiom.di_identity_links WHERE ($1::text IS NULL OR status = $1) ORDER BY created_at DESC, id LIMIT $2"
    );
    let rows = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(status).bind(limit.clamp(1, 1000)).fetch_all(tx.conn()).await?;
    rows.iter().map(link_json).collect()
}

pub async fn link(tx: &mut TenantTx, id: Uuid) -> Result<Option<Value>, StoreError> {
    let sql = format!("SELECT {LINK_COLS} FROM axiom.di_identity_links WHERE id = $1");
    let r = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(id).fetch_optional(tx.conn()).await?;
    r.as_ref().map(link_json).transpose()
}

/// Decide a review item (accept / reject) or revoke an accepted link (reject).
pub async fn decide_link(tx: &mut TenantTx, id: Uuid, accept: bool) -> Result<Value, StoreError> {
    let status = if accept { "accepted" } else { "rejected" };
    let sql = format!("UPDATE axiom.di_identity_links SET status = $2 WHERE id = $1 RETURNING {LINK_COLS}");
    let r = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(id).bind(status).fetch_optional(tx.conn()).await?;
    r.as_ref().map(link_json).transpose()?.ok_or(StoreError::NotFound)
}

const PROP_COLS: &str =
    "id, connector_id, connection, proposal_key, from_object, from_field, to_object, cardinality, source, name, target_discovered,
    status, link_type, proposed_by, proposed_at, decided_by, decided_at";

fn proposal_json(r: &sqlx::postgres::PgRow) -> Result<Value, StoreError> {
    Ok(json!({
        "id": r.try_get::<Uuid, _>("id")?, "connector": r.try_get::<String, _>("connector_id")?, "connection": r.try_get::<String, _>("connection")?,
        "key": r.try_get::<String, _>("proposal_key")?, "from_object": r.try_get::<String, _>("from_object")?,
        "from_field": r.try_get::<Option<String>, _>("from_field")?, "to_object": r.try_get::<String, _>("to_object")?,
        "cardinality": r.try_get::<String, _>("cardinality")?, "source": r.try_get::<String, _>("source")?,
        "name": r.try_get::<Option<String>, _>("name")?, "target_discovered": r.try_get::<bool, _>("target_discovered")?,
        "status": r.try_get::<String, _>("status")?, "link_type": r.try_get::<Option<String>, _>("link_type")?,
        "proposed_by": r.try_get::<String, _>("proposed_by")?, "proposed_at": r.try_get::<DateTime<Utc>, _>("proposed_at")?,
        "decided_by": r.try_get::<Option<String>, _>("decided_by")?, "decided_at": r.try_get::<Option<DateTime<Utc>>, _>("decided_at")?,
    }))
}

pub async fn proposals(tx: &mut TenantTx, connector: &str, connection: &str) -> Result<Vec<Value>, StoreError> {
    let sql = format!(
        "SELECT {PROP_COLS} FROM axiom.di_relationship_proposals WHERE connector_id = $1 AND connection = $2 ORDER BY proposal_key"
    );
    let rows = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(connector).bind(connection).fetch_all(tx.conn()).await?;
    rows.iter().map(proposal_json).collect()
}

/// Approve a relationship proposal onto an ontology link type of the published ontology, or reject it.
pub async fn decide_proposal(tx: &mut TenantTx, id: Uuid, approve: bool, link_type: Option<&str>) -> Result<Value, StoreError> {
    if approve {
        let lt = link_type.ok_or_else(|| StoreError::Invalid("an approved relationship names its ontology link type".into()))?;
        if !ontology_name_ok(lt) {
            return Err(StoreError::Invalid("link type is not an ontology name".into()));
        }
        let def = ostore::published(tx.conn()).await?.map(|(_, d)| d);
        if def.as_ref().and_then(|d| d.link_type(lt)).is_none() {
            return Err(StoreError::Invalid("link type not in the published ontology".into()));
        }
    }
    let sql = format!("UPDATE axiom.di_relationship_proposals SET status = $2, link_type = $3 WHERE id = $1 RETURNING {PROP_COLS}");
    let r = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(id)
        .bind(if approve { "approved" } else { "rejected" })
        .bind(if approve { link_type } else { None })
        .fetch_optional(tx.conn())
        .await?;
    r.as_ref().map(proposal_json).transpose()?.ok_or(StoreError::NotFound)
}
