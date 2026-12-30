//! PostgreSQL implementation of the ontology store. Every function runs on a connection that is
//! already inside a tenant-bound transaction (`TenantTx::conn()`), so RLS confines it to one
//! tenant. Raw reads are private; the public read API is security-aware (`secure_*`).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use axiom_ontology::OntologyError;
use axiom_ontology::impact::{Impact, impact};
use axiom_ontology::model::{Assertion, OntologyDefinition};
use axiom_ontology::security::{EvidenceRecord, LinkRecord, ObjectRecord, SecurityContext, VisibleObject};
use axiom_ontology::validate::{Issue, validate_definition, validate_instance};

#[derive(Debug, Clone, Serialize)]
pub struct VersionInfo {
    pub version: i32,
    pub status: String,
    pub definition_sha256: String,
    pub created_by: String,
    pub published_by: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PublishResult {
    pub version: i32,
    pub previous: Option<i32>,
    pub impact: Impact,
}

fn invalid(issues: Vec<Issue>) -> OntologyError {
    OntologyError::Invalid(issues)
}

pub async fn save_draft(conn: &mut PgConnection, def: &OntologyDefinition, actor: &str) -> Result<i32, OntologyError> {
    let issues = validate_definition(def);
    if !issues.is_empty() {
        return Err(invalid(issues));
    }
    let (json, sha) = def.canonical_sha256();
    let based_on: Option<i32> =
        sqlx::query_scalar("SELECT version FROM axiom.ontology_versions WHERE status = 'published'").fetch_optional(&mut *conn).await?;
    let v: i32 = sqlx::query_scalar(
        "INSERT INTO axiom.ontology_versions (version, definition, definition_sha256, based_on, created_by)
         SELECT coalesce(max(version), 0) + 1, $1, $2, $3, $4 FROM axiom.ontology_versions RETURNING version",
    )
    .bind(&json)
    .bind(&sha)
    .bind(based_on)
    .bind(actor)
    .fetch_one(&mut *conn)
    .await?;
    Ok(v)
}

async fn load_version(conn: &mut PgConnection, version: i32) -> Result<Option<(String, OntologyDefinition, String)>, OntologyError> {
    let row = sqlx::query("SELECT status, definition, definition_sha256 FROM axiom.ontology_versions WHERE version = $1")
        .bind(version)
        .fetch_optional(&mut *conn)
        .await?;
    let Some(r) = row else { return Ok(None) };
    let def: OntologyDefinition = serde_json::from_value(r.try_get("definition")?).map_err(|e| OntologyError::Corrupt(e.to_string()))?;
    Ok(Some((r.try_get("status")?, def, r.try_get("definition_sha256")?)))
}

pub async fn get_version(conn: &mut PgConnection, version: i32) -> Result<Option<OntologyDefinition>, OntologyError> {
    Ok(load_version(conn, version).await?.map(|(_, d, _)| d))
}

/// The published definition (and its version), integrity-checked against its stored hash.
pub async fn published(conn: &mut PgConnection) -> Result<Option<(i32, OntologyDefinition)>, OntologyError> {
    let v: Option<i32> =
        sqlx::query_scalar("SELECT version FROM axiom.ontology_versions WHERE status = 'published'").fetch_optional(&mut *conn).await?;
    let Some(v) = v else { return Ok(None) };
    let Some((_, def, sha)) = load_version(conn, v).await? else { return Ok(None) };
    if def.canonical_sha256().1 != sha {
        return Err(OntologyError::Corrupt(format!("published version {v} does not match its hash")));
    }
    Ok(Some((v, def)))
}

pub async fn versions(conn: &mut PgConnection) -> Result<Vec<VersionInfo>, OntologyError> {
    let rows =
        sqlx::query("SELECT version, status, definition_sha256, created_by, published_by FROM axiom.ontology_versions ORDER BY version")
            .fetch_all(&mut *conn)
            .await?;
    rows.iter()
        .map(|r| {
            Ok(VersionInfo {
                version: r.try_get("version")?,
                status: r.try_get("status")?,
                definition_sha256: r.try_get("definition_sha256")?,
                created_by: r.try_get("created_by")?,
                published_by: r.try_get("published_by")?,
            })
        })
        .collect()
}

/// Impact of publishing `version` over the current published definition (no changes made).
pub async fn impact_of(conn: &mut PgConnection, version: i32) -> Result<Impact, OntologyError> {
    let Some((_, new, _)) = load_version(conn, version).await? else { return Err(OntologyError::NotFound) };
    let old = published(conn).await?.map(|(_, d)| d).unwrap_or_default();
    Ok(impact(&old, &new))
}

/// Publish a draft: re-validate, supersede the current version, freeze the draft, and sync the
/// type registry (object_types / relationship_types) used by instance foreign keys.
pub async fn publish(conn: &mut PgConnection, version: i32, actor: &str) -> Result<PublishResult, OntologyError> {
    let Some((status, def, _)) = load_version(conn, version).await? else { return Err(OntologyError::NotFound) };
    if status != "draft" {
        return Err(OntologyError::Conflict(format!("version {version} is {status}, not a draft")));
    }
    let issues = validate_definition(&def);
    if !issues.is_empty() {
        return Err(invalid(issues));
    }
    let prev = published(conn).await?;
    let imp = impact(&prev.as_ref().map(|(_, d)| d.clone()).unwrap_or_default(), &def);
    sqlx::query("UPDATE axiom.ontology_versions SET status = 'superseded' WHERE status = 'published'").execute(&mut *conn).await?;
    sqlx::query("UPDATE axiom.ontology_versions SET status = 'published', published_by = $2, published_at = now() WHERE version = $1")
        .bind(version)
        .bind(actor)
        .execute(&mut *conn)
        .await?;
    let mut type_ids = HashMap::new();
    for t in &def.object_types {
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO axiom.object_types (api_name, display_name) VALUES ($1, $2)
             ON CONFLICT (tenant_id, api_name, version) DO UPDATE SET display_name = EXCLUDED.display_name RETURNING id",
        )
        .bind(&t.api_name)
        .bind(if t.display_name.is_empty() { &t.api_name } else { &t.display_name })
        .fetch_one(&mut *conn)
        .await?;
        type_ids.insert(t.api_name.clone(), id);
    }
    for l in &def.link_types {
        sqlx::query(
            "INSERT INTO axiom.relationship_types (api_name, source_object_type_id, target_object_type_id, cardinality) VALUES ($1, $2, $3, $4)
             ON CONFLICT (tenant_id, api_name) DO UPDATE SET source_object_type_id = EXCLUDED.source_object_type_id,
                 target_object_type_id = EXCLUDED.target_object_type_id, cardinality = EXCLUDED.cardinality",
        )
        .bind(&l.api_name)
        .bind(type_ids.get(&l.source).copied())
        .bind(type_ids.get(&l.target).copied())
        .bind(l.cardinality.as_str())
        .execute(&mut *conn)
        .await?;
    }
    Ok(PublishResult { version, previous: prev.map(|(v, _)| v), impact: imp })
}

#[derive(Debug, Clone)]
pub struct EvidenceInput {
    pub source_system: String,
    pub source_object: String,
    pub source_id: String,
    pub excerpt: Value,
    pub classification: String,
    pub markings: Vec<String>,
    pub synthetic: bool,
}

pub async fn insert_evidence(conn: &mut PgConnection, e: &EvidenceInput) -> Result<Uuid, OntologyError> {
    let sha = hex::encode(Sha256::digest(serde_json::to_string(&e.excerpt).unwrap_or_default().as_bytes()));
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO axiom.evidence (source_system, source_object, source_id, excerpt, content_sha256, classification, markings, synthetic)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id",
    )
    .bind(&e.source_system)
    .bind(&e.source_object)
    .bind(&e.source_id)
    .bind(&e.excerpt)
    .bind(sha)
    .bind(&e.classification)
    .bind(&e.markings)
    .bind(e.synthetic)
    .fetch_one(&mut *conn)
    .await?;
    Ok(id)
}

#[derive(Debug, Clone)]
pub struct ObjectInput {
    pub object_type: String,
    pub source_system: String,
    pub source_object: String,
    pub source_id: String,
    pub properties: Map<String, Value>,
    pub classification: Option<String>,
    pub extra_markings: Vec<String>,
    pub owner: Option<String>,
    pub valid_from: Option<DateTime<Utc>>,
    pub valid_to: Option<DateTime<Utc>>,
    pub evidence_id: Option<Uuid>,
    pub synthetic: bool,
}

/// Create or update the object identified by its source-system id; returns the stable Axiom id.
pub async fn upsert_object(
    conn: &mut PgConnection,
    def: &OntologyDefinition,
    version: i32,
    o: &ObjectInput,
) -> Result<Uuid, OntologyError> {
    let issues = validate_instance(def, &o.object_type, &o.properties);
    if !issues.is_empty() {
        return Err(invalid(issues));
    }
    let t = def.object_type(&o.object_type).ok_or(OntologyError::NotFound)?;
    let class = o.classification.clone().unwrap_or_else(|| t.classification.clone());
    let mut markings: BTreeSet<String> = t.markings.iter().cloned().collect();
    markings.extend(o.extra_markings.iter().cloned());
    let markings: Vec<String> = markings.into_iter().collect();
    let provenance = json!({"method": "fact", "source_system": o.source_system, "source_object": o.source_object,
        "source_id": o.source_id, "evidence_id": o.evidence_id, "ontology_version": version, "recorded_at": Utc::now()});
    let props = Value::Object(o.properties.clone());
    let existing: Option<Uuid> =
        sqlx::query_scalar("SELECT entity_id FROM axiom.entity_sources WHERE source_system = $1 AND source_object = $2 AND source_id = $3")
            .bind(&o.source_system)
            .bind(&o.source_object)
            .bind(&o.source_id)
            .fetch_optional(&mut *conn)
            .await?;
    if let Some(id) = existing {
        sqlx::query(
            "UPDATE axiom.entities SET properties = $2, classification = $3, markings = $4, provenance = $5, ontology_version = $6,
                 version = version + 1, updated_at = now(), valid_from = coalesce($7, valid_from), valid_to = $8 WHERE id = $1",
        )
        .bind(id)
        .bind(&props)
        .bind(&class)
        .bind(&markings)
        .bind(&provenance)
        .bind(version)
        .bind(o.valid_from)
        .bind(o.valid_to)
        .execute(&mut *conn)
        .await?;
        return Ok(id);
    }
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO axiom.entities (object_type_id, owner_id, classification, properties, external_source, external_id, markings, provenance,
                                     ontology_version, synthetic, valid_from, valid_to)
         SELECT t.id, $2, $3, $4, $5, $6, $7, $8, $9, $10, coalesce($11, now()), $12
         FROM axiom.object_types t WHERE t.api_name = $1 ORDER BY t.version DESC LIMIT 1
         RETURNING id",
    )
    .bind(&o.object_type)
    .bind(&o.owner)
    .bind(&class)
    .bind(&props)
    .bind(format!("{}:{}", o.source_system, o.source_object))
    .bind(&o.source_id)
    .bind(&markings)
    .bind(&provenance)
    .bind(version)
    .bind(o.synthetic)
    .bind(o.valid_from)
    .bind(o.valid_to)
    .fetch_optional(&mut *conn)
    .await?
    .ok_or_else(|| OntologyError::Conflict(format!("object type {} is not published", o.object_type)))?;
    sqlx::query(
        "INSERT INTO axiom.entity_sources (entity_id, source_system, source_object, source_id, evidence_id) VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(id)
    .bind(&o.source_system)
    .bind(&o.source_object)
    .bind(&o.source_id)
    .bind(o.evidence_id)
    .execute(&mut *conn)
    .await?;
    Ok(id)
}

/// Attach another source-system identity to an existing object (identity resolution).
pub async fn add_source(
    conn: &mut PgConnection,
    id: Uuid,
    system: &str,
    object: &str,
    source_id: &str,
    evidence: Option<Uuid>,
) -> Result<(), OntologyError> {
    sqlx::query(
        "INSERT INTO axiom.entity_sources (entity_id, source_system, source_object, source_id, evidence_id) VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(id)
    .bind(system)
    .bind(object)
    .bind(source_id)
    .bind(evidence)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

#[derive(Debug, Clone)]
pub struct LinkInput {
    pub link_type: String,
    pub source: Uuid,
    pub target: Uuid,
    pub assertion: Assertion,
    pub confidence: Option<f64>,
    pub evidence_ids: Vec<Uuid>,
    pub rule: Option<String>,
    pub synthetic: bool,
}

/// Create a typed link, enforcing endpoint types, allowed assertion levels and cardinality.
pub async fn link(conn: &mut PgConnection, def: &OntologyDefinition, l: &LinkInput) -> Result<Uuid, OntologyError> {
    let lt = def
        .link_type(&l.link_type)
        .ok_or_else(|| invalid(vec![Issue { path: l.link_type.clone(), message: "unknown link type".into() }]))?;
    if !lt.allowed_assertions.contains(&l.assertion) {
        return Err(invalid(vec![Issue { path: l.link_type.clone(), message: format!("assertion {} not allowed", l.assertion.as_str()) }]));
    }
    if l.assertion != Assertion::Fact && l.confidence.is_none() {
        return Err(invalid(vec![Issue { path: l.link_type.clone(), message: "inferred/predicted links need a confidence".into() }]));
    }
    // Lock both endpoints (serialises concurrent cardinality checks) and read their types.
    let rows = sqlx::query(
        "SELECT e.id, t.api_name FROM axiom.entities e JOIN axiom.object_types t ON t.tenant_id = e.tenant_id AND t.id = e.object_type_id
         WHERE e.id = ANY($1) ORDER BY e.id FOR UPDATE OF e",
    )
    .bind(vec![l.source, l.target])
    .fetch_all(&mut *conn)
    .await?;
    let types: HashMap<Uuid, String> = rows.iter().filter_map(|r| Some((r.try_get("id").ok()?, r.try_get("api_name").ok()?))).collect();
    if types.get(&l.source) != Some(&lt.source) || types.get(&l.target) != Some(&lt.target) {
        return Err(invalid(vec![Issue {
            path: l.link_type.clone(),
            message: format!("endpoints must be {} -> {}", lt.source, lt.target),
        }]));
    }
    let count = |col: &'static str, id: Uuid| {
        let sql = format!(
            "SELECT count(*) FROM axiom.relationships r JOIN axiom.relationship_types rt ON rt.tenant_id = r.tenant_id AND rt.id = r.relationship_type_id
             WHERE rt.api_name = $1 AND r.{col} = $2 AND r.valid_to IS NULL"
        );
        (sql, id)
    };
    if lt.cardinality.source_single() {
        let (sql, id) = count("source_entity_id", l.source);
        let n: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(sql)).bind(&l.link_type).bind(id).fetch_one(&mut *conn).await?;
        if n > 0 {
            return Err(OntologyError::Cardinality(format!("{} allows one link per source ({})", l.link_type, lt.cardinality.as_str())));
        }
    }
    if lt.cardinality.target_single() {
        let (sql, id) = count("target_entity_id", l.target);
        let n: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(sql)).bind(&l.link_type).bind(id).fetch_one(&mut *conn).await?;
        if n > 0 {
            return Err(OntologyError::Cardinality(format!("{} allows one link per target ({})", l.link_type, lt.cardinality.as_str())));
        }
    }
    let provenance = json!({"method": l.assertion.as_str(), "rule": l.rule, "recorded_at": Utc::now()});
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO axiom.relationships (relationship_type_id, source_entity_id, target_entity_id, assertion, confidence, evidence_ids, provenance, synthetic)
         SELECT rt.id, $2, $3, $4, $5::numeric, $6, $7, $8 FROM axiom.relationship_types rt WHERE rt.api_name = $1 RETURNING id",
    )
    .bind(&l.link_type)
    .bind(l.source)
    .bind(l.target)
    .bind(l.assertion.as_str())
    .bind(l.confidence)
    .bind(&l.evidence_ids)
    .bind(&provenance)
    .bind(l.synthetic)
    .fetch_optional(&mut *conn)
    .await?
    .ok_or_else(|| OntologyError::Conflict(format!("link type {} is not published", l.link_type)))?;
    Ok(id)
}

const OBJECT_COLS: &str = "e.id, t.api_name, e.classification, e.markings, e.owner_id, e.properties, e.provenance, e.valid_from, e.valid_to, e.synthetic, e.version";

fn object_from(r: &sqlx::postgres::PgRow) -> Result<ObjectRecord, sqlx::Error> {
    let props: Value = r.try_get("properties")?;
    Ok(ObjectRecord {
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
    })
}

async fn raw_objects(
    conn: &mut PgConnection,
    ids: Option<&[Uuid]>,
    object_type: Option<&str>,
    q: Option<&str>,
    cap: i64,
) -> Result<Vec<ObjectRecord>, OntologyError> {
    let sql = format!(
        "SELECT {OBJECT_COLS} FROM axiom.entities e JOIN axiom.object_types t ON t.tenant_id = e.tenant_id AND t.id = e.object_type_id
         WHERE ($1::uuid[] IS NULL OR e.id = ANY($1)) AND ($2::text IS NULL OR t.api_name = $2)
           AND ($3::text IS NULL OR e.properties::text ILIKE '%' || $3 || '%')
         ORDER BY e.id LIMIT $4"
    );
    let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(ids.map(|i| i.to_vec()))
        .bind(object_type)
        .bind(q)
        .bind(cap)
        .fetch_all(&mut *conn)
        .await?;
    Ok(rows.iter().map(object_from).collect::<Result<Vec<_>, _>>()?)
}

/// Upper bound on rows examined by one secure read (pagination comes later).
pub const SCAN_CAP: i64 = 5000;

pub async fn secure_get(
    conn: &mut PgConnection,
    sec: &SecurityContext,
    def: Option<&OntologyDefinition>,
    id: Uuid,
) -> Result<Option<VisibleObject>, OntologyError> {
    let rows = raw_objects(conn, Some(&[id]), None, None, 1).await?;
    Ok(rows.first().filter(|o| sec.is_current(o.valid_from, o.valid_to, sec.now)).and_then(|o| sec.present(o, def)))
}

/// Search: only visible, current objects; `total` counts visible matches only.
pub async fn secure_search(
    conn: &mut PgConnection,
    sec: &SecurityContext,
    def: Option<&OntologyDefinition>,
    object_type: Option<&str>,
    q: Option<&str>,
    limit: usize,
) -> Result<(usize, Vec<VisibleObject>), OntologyError> {
    let rows = raw_objects(conn, None, object_type, q, SCAN_CAP).await?;
    let visible: Vec<VisibleObject> =
        rows.iter().filter(|o| sec.is_current(o.valid_from, o.valid_to, sec.now)).filter_map(|o| sec.present(o, def)).collect();
    let total = visible.len();
    Ok((total, visible.into_iter().take(limit).collect()))
}

/// Counts per object type over VISIBLE objects only.
pub async fn secure_counts(conn: &mut PgConnection, sec: &SecurityContext) -> Result<BTreeMap<String, usize>, OntologyError> {
    let rows = raw_objects(conn, None, None, None, SCAN_CAP).await?;
    let mut m = BTreeMap::new();
    for o in rows.iter().filter(|o| sec.is_current(o.valid_from, o.valid_to, sec.now) && sec.can_see(o)) {
        *m.entry(o.object_type.clone()).or_insert(0) += 1;
    }
    Ok(m)
}

async fn raw_links(conn: &mut PgConnection, around: &[Uuid]) -> Result<Vec<LinkRecord>, OntologyError> {
    let rows = sqlx::query(
        "SELECT r.id, rt.api_name, r.source_entity_id, r.target_entity_id, r.assertion, r.confidence::float8 AS confidence, r.evidence_ids, r.provenance, r.synthetic
         FROM axiom.relationships r JOIN axiom.relationship_types rt ON rt.tenant_id = r.tenant_id AND rt.id = r.relationship_type_id
         WHERE (r.source_entity_id = ANY($1) OR r.target_entity_id = ANY($1)) AND r.valid_from <= now() AND (r.valid_to IS NULL OR r.valid_to > now())
         ORDER BY r.id",
    )
    .bind(around.to_vec())
    .fetch_all(&mut *conn)
    .await?;
    rows.iter()
        .map(|r| {
            Ok(LinkRecord {
                id: r.try_get("id")?,
                link_type: r.try_get("api_name")?,
                source: r.try_get("source_entity_id")?,
                target: r.try_get("target_entity_id")?,
                assertion: r.try_get("assertion")?,
                confidence: r.try_get("confidence")?,
                evidence_ids: r.try_get("evidence_ids")?,
                provenance: r.try_get("provenance")?,
                synthetic: r.try_get("synthetic")?,
            })
        })
        .collect::<Result<Vec<_>, sqlx::Error>>()
        .map_err(OntologyError::from)
}

#[derive(Debug, Clone, Serialize)]
pub struct Subgraph {
    pub nodes: Vec<VisibleObject>,
    pub edges: Vec<LinkRecord>,
}

/// Breadth-first traversal from `start` up to `depth` hops (max 4) over `link_types` (all when
/// empty). The security filter is applied at every hop: hidden objects are neither returned nor
/// expanded, and an edge is returned only when both endpoints are visible.
pub async fn secure_neighbors(
    conn: &mut PgConnection,
    sec: &SecurityContext,
    def: Option<&OntologyDefinition>,
    start: Uuid,
    depth: usize,
    link_types: &[String],
) -> Result<Option<Subgraph>, OntologyError> {
    let Some(root) = secure_get(conn, sec, def, start).await? else { return Ok(None) };
    let mut nodes: BTreeMap<Uuid, VisibleObject> = BTreeMap::from([(start, root)]);
    let mut edges: BTreeMap<Uuid, LinkRecord> = BTreeMap::new();
    let mut frontier = vec![start];
    for _ in 0..depth.min(4) {
        if frontier.is_empty() {
            break;
        }
        let links: Vec<LinkRecord> =
            raw_links(conn, &frontier).await?.into_iter().filter(|l| link_types.is_empty() || link_types.contains(&l.link_type)).collect();
        let candidate_ids: Vec<Uuid> = links
            .iter()
            .flat_map(|l| [l.source, l.target])
            .filter(|id| !nodes.contains_key(id))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let candidates =
            if candidate_ids.is_empty() { Vec::new() } else { raw_objects(conn, Some(&candidate_ids), None, None, SCAN_CAP).await? };
        let mut next = Vec::new();
        for o in &candidates {
            if !sec.is_current(o.valid_from, o.valid_to, sec.now) {
                continue;
            }
            if let Some(v) = sec.present(o, def) {
                nodes.insert(o.id, v);
                next.push(o.id);
            }
        }
        for l in links {
            if nodes.contains_key(&l.source) && nodes.contains_key(&l.target) {
                edges.insert(l.id, l);
            }
        }
        frontier = next;
    }
    Ok(Some(Subgraph { nodes: nodes.into_values().collect(), edges: edges.into_values().collect() }))
}

#[derive(Debug, Clone, Serialize)]
pub struct SourceRef {
    pub source_system: String,
    pub source_object: String,
    pub source_id: String,
    pub evidence: Option<EvidenceRecord>,
}

/// Source identities and visible evidence of a visible object (None when the object is hidden).
pub async fn secure_sources(conn: &mut PgConnection, sec: &SecurityContext, id: Uuid) -> Result<Option<Vec<SourceRef>>, OntologyError> {
    if secure_get(conn, sec, None, id).await?.is_none() {
        return Ok(None);
    }
    let rows = sqlx::query(
        "SELECT s.source_system, s.source_object, s.source_id, ev.id AS ev_id, ev.source_system AS ev_system, ev.source_object AS ev_object,
                ev.source_id AS ev_source_id, ev.excerpt, ev.content_sha256, ev.classification, ev.markings, ev.synthetic, ev.captured_at
         FROM axiom.entity_sources s LEFT JOIN axiom.evidence ev ON ev.tenant_id = s.tenant_id AND ev.id = s.evidence_id
         WHERE s.entity_id = $1 ORDER BY s.source_system, s.source_object",
    )
    .bind(id)
    .fetch_all(&mut *conn)
    .await?;
    let mut out = Vec::new();
    for r in &rows {
        let ev_id: Option<Uuid> = r.try_get("ev_id")?;
        let evidence = match ev_id {
            Some(eid) => {
                let e = EvidenceRecord {
                    id: eid,
                    source_system: r.try_get("ev_system")?,
                    source_object: r.try_get("ev_object")?,
                    source_id: r.try_get("ev_source_id")?,
                    excerpt: r.try_get("excerpt")?,
                    content_sha256: r.try_get("content_sha256")?,
                    classification: r.try_get("classification")?,
                    markings: r.try_get("markings")?,
                    synthetic: r.try_get("synthetic")?,
                    captured_at: r.try_get("captured_at")?,
                };
                sec.can_see_evidence(&e).then_some(e)
            }
            None => None,
        };
        out.push(SourceRef {
            source_system: r.try_get("source_system")?,
            source_object: r.try_get("source_object")?,
            source_id: r.try_get("source_id")?,
            evidence,
        });
    }
    Ok(Some(out))
}

/// Evidence records by id, visible ones only.
pub async fn secure_evidence(conn: &mut PgConnection, sec: &SecurityContext, ids: &[Uuid]) -> Result<Vec<EvidenceRecord>, OntologyError> {
    let rows = sqlx::query(
        "SELECT id, source_system, source_object, source_id, excerpt, content_sha256, classification, markings, synthetic, captured_at
         FROM axiom.evidence WHERE id = ANY($1) ORDER BY id",
    )
    .bind(ids.to_vec())
    .fetch_all(&mut *conn)
    .await?;
    let mut out = Vec::new();
    for r in &rows {
        let e = EvidenceRecord {
            id: r.try_get("id")?,
            source_system: r.try_get("source_system")?,
            source_object: r.try_get("source_object")?,
            source_id: r.try_get("source_id")?,
            excerpt: r.try_get("excerpt")?,
            content_sha256: r.try_get("content_sha256")?,
            classification: r.try_get("classification")?,
            markings: r.try_get("markings")?,
            synthetic: r.try_get("synthetic")?,
            captured_at: r.try_get("captured_at")?,
        };
        if sec.can_see_evidence(&e) {
            out.push(e);
        }
    }
    Ok(out)
}
