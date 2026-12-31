//! Records of one rule side as one reader may see them, and the reader-coverage check.

use std::collections::BTreeSet;

use axiom_ontology::model::OntologyDefinition;
use axiom_ontology::security::{ObjectRecord, SecurityContext};
use axiom_reconcile::engine::{SourceRecord, reader_view};
use axiom_reconcile::rule::MAX_RECORDS_PER_SIDE;
use axiom_tenancy::TenantTx;
use serde_json::Value;
use sqlx::Row;
use uuid::Uuid;

use crate::StoreError;

/// Rows fetched per page while scanning one side (keyset pagination on the entity id).
pub const PAGE_ROWS: i64 = 5_000;
/// Operational ceiling on rows SCANNED for one side (hidden rows included). Reaching it gives the
/// SAME error as too many visible records, so the message never tells a reader whether hidden
/// rows exist; reaching it at all is the documented one-bit residual (see M7B_RECONCILE.md).
pub const MAX_SCANNED_ROWS_PER_SIDE: usize = 2_000_000;

/// The one message for a side that is too large (visible limit or scan ceiling).
pub fn too_many() -> StoreError {
    StoreError::Invalid(format!("more than {MAX_RECORDS_PER_SIDE} records on one side; narrow the rule"))
}

const COLS: &str = "e.id, t.api_name, e.classification, e.markings, e.owner_id, e.properties, e.provenance, e.valid_from, e.valid_to,
    e.synthetic, e.version, e.external_id";

fn record(r: &sqlx::postgres::PgRow) -> Result<(ObjectRecord, Option<String>), StoreError> {
    let props: Value = r.try_get("properties")?;
    Ok((
        ObjectRecord {
            id: r.try_get("id")?,
            object_type: r.try_get("api_name")?,
            classification: r.try_get("classification")?,
            markings: r.try_get("markings")?,
            owner: r.try_get("owner_id")?,
            properties: props.as_object().map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect()).unwrap_or_default(),
            provenance: r.try_get("provenance")?,
            valid_from: r.try_get("valid_from")?,
            valid_to: r.try_get("valid_to")?,
            synthetic: r.try_get("synthetic")?,
            version: r.try_get("version")?,
        },
        r.try_get("external_id")?,
    ))
}

/// The reader's view of one record: [`axiom_reconcile::engine::reader_view`] (the same function
/// the RC-P1 property test drives).
fn view(
    sec: &SecurityContext,
    def: Option<&OntologyDefinition>,
    o: &ObjectRecord,
    source_id: Option<String>,
) -> Option<(SourceRecord, Vec<String>)> {
    reader_view(sec, def, o, source_id)
}

/// The records of `object_type` from `source_system` that `sec` may see, as it sees them.
pub async fn side(
    tx: &mut TenantTx,
    sec: &SecurityContext,
    def: Option<&OntologyDefinition>,
    object_type: &str,
    source_system: &str,
) -> Result<Vec<SourceRecord>, StoreError> {
    // Page through the side by entity id and count only what the reader sees: hidden rows never
    // change the outcome or the error (m1).
    let sql = format!(
        "SELECT {COLS} FROM axiom.entities e JOIN axiom.object_types t ON t.tenant_id = e.tenant_id AND t.id = e.object_type_id
         WHERE t.api_name = $1 AND e.external_source = $2 AND e.id > $3 ORDER BY e.id LIMIT $4"
    );
    let mut out = Vec::new();
    let mut after = Uuid::nil();
    let mut scanned = 0usize;
    loop {
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql.clone()))
            .bind(object_type)
            .bind(source_system)
            .bind(after)
            .bind(PAGE_ROWS)
            .fetch_all(tx.conn())
            .await?;
        let n = rows.len();
        for r in &rows {
            let (o, sid) = record(r)?;
            after = o.id;
            if let Some((rec, _)) = view(sec, def, &o, sid) {
                out.push(rec);
                if out.len() > MAX_RECORDS_PER_SIDE {
                    return Err(too_many());
                }
            }
        }
        scanned += n;
        if scanned >= MAX_SCANNED_ROWS_PER_SIDE {
            return Err(too_many());
        }
        if (n as i64) < PAGE_ROWS {
            break;
        }
    }
    Ok(out)
}

/// Whether `sec` can see EVERY one of `ids` (current, visible) with none of `fields` redacted.
/// A stored run is shown to a reader other than its starter only when this holds for the run's
/// inputs and the rule's fields: then nothing in it can be derived from data the reader lacks.
pub async fn covers(
    tx: &mut TenantTx,
    sec: &SecurityContext,
    def: Option<&OntologyDefinition>,
    ids: &[Uuid],
    fields: &BTreeSet<String>,
) -> Result<bool, StoreError> {
    let want: BTreeSet<Uuid> = ids.iter().copied().collect();
    let mut seen = BTreeSet::new();
    for chunk in ids.chunks(5_000) {
        let sql = format!(
            "SELECT {COLS} FROM axiom.entities e JOIN axiom.object_types t ON t.tenant_id = e.tenant_id AND t.id = e.object_type_id
             WHERE e.id = ANY($1)"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(chunk.to_vec()).fetch_all(tx.conn()).await?;
        for r in &rows {
            let (o, sid) = record(r)?;
            match view(sec, def, &o, sid) {
                Some((_, redacted)) if !redacted.iter().any(|f| fields.contains(f)) => {
                    seen.insert(o.id);
                }
                _ => return Ok(false),
            }
        }
    }
    Ok(want.iter().all(|i| seen.contains(i)))
}
