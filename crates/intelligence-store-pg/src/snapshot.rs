//! Load the caller's secure snapshot.
//!
//! Rows are read in keyset pages inside the caller's tenant-bound transaction (RLS) and handed,
//! unfiltered, to [`Snapshot::secure`], which applies the M1 visibility decision
//! (`SecurityContext::present` + validity) and drops links with a hidden endpoint. Reads are
//! bounded like M1's secure scan: beyond [`MAX_OBJECTS`] candidate objects or [`MAX_LINKS`]
//! links the read FAILS (`TooLarge`) instead of computing over a partial (and therefore wrong)
//! population. As in M1, the bound counts the tenant's candidate rows, hidden ones included: a
//! caller can learn only that more than the bound exist for the requested types.

use std::collections::BTreeMap;

use axiom_intelligence::Snapshot;
use axiom_ontology::{LinkRecord, ObjectRecord, OntologyDefinition, OntologyError, SecurityContext};
use serde_json::Value;
use sqlx::{PgConnection, Row};
use uuid::Uuid;

/// Most candidate objects one snapshot reads.
pub const MAX_OBJECTS: usize = 200_000;
/// Most candidate links one snapshot reads.
pub const MAX_LINKS: usize = 200_000;
const PAGE: i64 = 1_000;

fn object_from(r: &sqlx::postgres::PgRow) -> Result<ObjectRecord, sqlx::Error> {
    let props: Value = r.try_get("properties")?;
    Ok(ObjectRecord {
        id: r.try_get("id")?,
        object_type: r.try_get("api_name")?,
        classification: r.try_get("classification")?,
        markings: r.try_get("markings")?,
        owner: r.try_get("owner_id")?,
        properties: props
            .as_object()
            .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect::<BTreeMap<_, _>>())
            .unwrap_or_default(),
        provenance: r.try_get("provenance")?,
        valid_from: r.try_get("valid_from")?,
        valid_to: r.try_get("valid_to")?,
        synthetic: r.try_get("synthetic")?,
        version: r.try_get("version")?,
    })
}

/// Current objects of `types` (raw; the caller must pass them through [`Snapshot::secure`]).
async fn raw_objects(conn: &mut PgConnection, sec: &SecurityContext, types: &[String]) -> Result<Vec<ObjectRecord>, OntologyError> {
    let mut out = Vec::new();
    let mut after: Option<Uuid> = None;
    loop {
        let rows = sqlx::query(
            "SELECT e.id, t.api_name, e.classification, e.markings, e.owner_id, e.properties, e.provenance, e.valid_from, e.valid_to, e.synthetic, e.version
             FROM axiom.entities e JOIN axiom.object_types t ON t.tenant_id = e.tenant_id AND t.id = e.object_type_id
             WHERE t.api_name = ANY($1) AND e.valid_from <= $2 AND (e.valid_to IS NULL OR e.valid_to > $2)
               AND ($3::uuid IS NULL OR e.id > $3)
             ORDER BY e.id LIMIT $4",
        )
        .bind(types.to_vec())
        .bind(sec.now)
        .bind(after)
        .bind(PAGE)
        .fetch_all(&mut *conn)
        .await?;
        let n = rows.len();
        for r in &rows {
            out.push(object_from(r)?);
        }
        if out.len() > MAX_OBJECTS {
            return Err(OntologyError::TooLarge(format!("more than {MAX_OBJECTS} candidate objects; narrow the request")));
        }
        match out.last() {
            Some(last) if n as i64 == PAGE => after = Some(last.id),
            _ => break,
        }
    }
    Ok(out)
}

/// Current links of `link_types` between objects in `ids` (raw).
async fn raw_links(
    conn: &mut PgConnection,
    sec: &SecurityContext,
    link_types: &[String],
    ids: &[Uuid],
) -> Result<Vec<LinkRecord>, OntologyError> {
    if ids.is_empty() || link_types.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut after: Option<Uuid> = None;
    loop {
        let rows = sqlx::query(
            "SELECT r.id, rt.api_name, r.source_entity_id, r.target_entity_id, r.assertion, r.confidence::float8 AS confidence,
                    r.evidence_ids, r.provenance, r.synthetic
             FROM axiom.relationships r JOIN axiom.relationship_types rt ON rt.tenant_id = r.tenant_id AND rt.id = r.relationship_type_id
             WHERE rt.api_name = ANY($1) AND r.source_entity_id = ANY($2) AND r.target_entity_id = ANY($2)
               AND r.valid_from <= $3 AND (r.valid_to IS NULL OR r.valid_to > $3)
               AND ($4::uuid IS NULL OR r.id > $4)
             ORDER BY r.id LIMIT $5",
        )
        .bind(link_types.to_vec())
        .bind(ids.to_vec())
        .bind(sec.now)
        .bind(after)
        .bind(PAGE)
        .fetch_all(&mut *conn)
        .await?;
        let n = rows.len();
        for r in &rows {
            out.push(LinkRecord {
                id: r.try_get("id")?,
                link_type: r.try_get("api_name")?,
                source: r.try_get("source_entity_id")?,
                target: r.try_get("target_entity_id")?,
                assertion: r.try_get("assertion")?,
                confidence: r.try_get("confidence")?,
                evidence_ids: r.try_get("evidence_ids")?,
                provenance: r.try_get("provenance")?,
                synthetic: r.try_get("synthetic")?,
            });
        }
        if out.len() > MAX_LINKS {
            return Err(OntologyError::TooLarge(format!("more than {MAX_LINKS} candidate links; narrow the request")));
        }
        match out.last() {
            Some(last) if n as i64 == PAGE => after = Some(last.id),
            _ => break,
        }
    }
    Ok(out)
}

/// The caller's secure snapshot of `types` and the `link_types` between them.
pub async fn load(
    conn: &mut PgConnection,
    sec: &SecurityContext,
    def: Option<&OntologyDefinition>,
    types: &[String],
    link_types: &[String],
) -> Result<Snapshot, OntologyError> {
    let objects = raw_objects(conn, sec, types).await?;
    // Only links between objects the caller can see are loaded at all.
    let visible: Vec<Uuid> = objects.iter().filter(|o| sec.can_see(o)).map(|o| o.id).collect();
    let links = raw_links(conn, sec, link_types, &visible).await?;
    Ok(Snapshot::secure(objects, links, sec, def))
}
