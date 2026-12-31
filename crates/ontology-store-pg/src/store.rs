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

pub use axiom_ontology::api::{PublishResult, VersionInfo};
pub use axiom_ontology::traverse::Subgraph;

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

/// Rows by id, whatever their validity (callers filter by valid time).
pub(crate) async fn objects_by_id(conn: &mut PgConnection, ids: &[Uuid]) -> Result<Vec<ObjectRecord>, OntologyError> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let sql = format!(
        "SELECT {OBJECT_COLS} FROM axiom.entities e JOIN axiom.object_types t ON t.tenant_id = e.tenant_id AND t.id = e.object_type_id
         WHERE e.id = ANY($1) ORDER BY e.id"
    );
    let rows = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(ids.to_vec()).fetch_all(&mut *conn).await?;
    Ok(rows.iter().map(object_from).collect::<Result<Vec<_>, _>>()?)
}

/// Maximum rows one secure scan (search / counts) examines. Beyond it the read FAILS with
/// [`OntologyError::TooLarge`] instead of returning a partial, and therefore wrong, total.
///
/// Known, accepted signal (review #5): the limit counts SQL prefilter candidates of the caller's
/// own tenant (RLS), which include objects and property matches the caller may not see. A caller
/// can therefore learn only that more than this many candidate rows exist for a type / text
/// filter. The limit is a resource bound on work done before visibility is decided; counting only
/// visible rows would make the work unbounded. Documented in docs/ontology/M1_ONTOLOGY_ENGINE.md.
pub const SCAN_LIMIT: usize = 200_000;
/// Keyset page size of a secure scan.
const SCAN_BATCH: i64 = 1_000;
/// Default and maximum page size of a search response.
pub const SEARCH_DEFAULT_LIMIT: usize = 50;
pub const SEARCH_MAX_LIMIT: usize = 500;

/// Escape LIKE metacharacters so the user's text is matched literally.
fn like_escape(q: &str) -> String {
    let mut s = String::with_capacity(q.len());
    for c in q.chars() {
        if matches!(c, '\\' | '%' | '_') {
            s.push('\\');
        }
        s.push(c);
    }
    s
}

/// Text form of a property value as matched by search (strings raw, other values as JSON).
fn value_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// True when `q` (already lower-cased) occurs in a VISIBLE (post-redaction) property value.
pub fn matches_visible(v: &VisibleObject, q_lower: &str) -> bool {
    v.object.properties.values().any(|val| value_text(val).to_lowercase().contains(q_lower))
}

/// Keyset scan over CURRENT rows (valid at `at`), optionally narrowed by type and by a SQL
/// prefilter on top-level property values. The prefilter is only a superset narrowing; the exact
/// decision is made by the caller on visible values. Errors when more than [`SCAN_LIMIT`] rows
/// would be examined.
async fn scan_current(
    conn: &mut PgConnection,
    at: DateTime<Utc>,
    object_type: Option<&str>,
    q: Option<&str>,
    mut each: impl FnMut(&ObjectRecord) + Send,
) -> Result<(), OntologyError> {
    let sql = format!(
        "SELECT {OBJECT_COLS} FROM axiom.entities e JOIN axiom.object_types t ON t.tenant_id = e.tenant_id AND t.id = e.object_type_id
         WHERE ($1::text IS NULL OR t.api_name = $1)
           AND ($2::text IS NULL OR EXISTS (SELECT 1 FROM jsonb_each_text(e.properties) kv WHERE kv.value ILIKE '%' || $2 || '%'))
           AND e.valid_from <= $3 AND (e.valid_to IS NULL OR e.valid_to > $3)
           AND ($4::uuid IS NULL OR e.id > $4)
         ORDER BY e.id LIMIT $5"
    );
    let pattern = q.map(like_escape);
    let mut after: Option<Uuid> = None;
    let mut examined = 0usize;
    loop {
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql.clone()))
            .bind(object_type)
            .bind(pattern.as_deref())
            .bind(at)
            .bind(after)
            .bind(SCAN_BATCH)
            .fetch_all(&mut *conn)
            .await?;
        examined += rows.len();
        if examined > SCAN_LIMIT {
            return Err(OntologyError::TooLarge(format!("more than {SCAN_LIMIT} candidate objects; narrow the query")));
        }
        let page = rows.iter().map(object_from).collect::<Result<Vec<_>, _>>()?;
        for o in &page {
            each(o);
        }
        match page.last() {
            Some(last) if page.len() as i64 == SCAN_BATCH => after = Some(last.id),
            _ => break,
        }
    }
    Ok(())
}

/// One object at the context's `now` (None when missing, not current, or not visible).
pub async fn secure_get(
    conn: &mut PgConnection,
    sec: &SecurityContext,
    def: Option<&OntologyDefinition>,
    id: Uuid,
) -> Result<Option<VisibleObject>, OntologyError> {
    secure_get_as_of(conn, sec, def, id, sec.now).await
}

/// One object valid at `as_of`. Only the current row is stored in `axiom.entities`, so an
/// instant before the current row's `valid_from` yields None (history reads come with
/// `axiom.entity_history`).
pub async fn secure_get_as_of(
    conn: &mut PgConnection,
    sec: &SecurityContext,
    def: Option<&OntologyDefinition>,
    id: Uuid,
    as_of: DateTime<Utc>,
) -> Result<Option<VisibleObject>, OntologyError> {
    let rows = objects_by_id(conn, &[id]).await?;
    Ok(rows.first().filter(|o| sec.is_current(o.valid_from, o.valid_to, as_of)).and_then(|o| sec.present(o, def)))
}

/// Search over visible, current objects. `q` is matched case-insensitively against VISIBLE
/// (post-redaction) property values only, so a hidden field can never decide whether an object is
/// returned; the total is the exact number of visible matches (no sampling, no cap: an
/// over-large scan fails instead).
pub async fn secure_search(
    conn: &mut PgConnection,
    sec: &SecurityContext,
    def: Option<&OntologyDefinition>,
    object_type: Option<&str>,
    q: Option<&str>,
    limit: usize,
) -> Result<(usize, Vec<VisibleObject>), OntologyError> {
    let q = q.map(str::trim).filter(|s| !s.is_empty());
    let q_lower = q.map(str::to_lowercase);
    let limit = if limit == 0 { SEARCH_DEFAULT_LIMIT } else { limit.min(SEARCH_MAX_LIMIT) };
    let mut total = 0usize;
    let mut items = Vec::new();
    scan_current(conn, sec.now, object_type, q, |o| {
        let Some(v) = sec.present(o, def) else { return };
        if q_lower.as_deref().is_some_and(|ql| !matches_visible(&v, ql)) {
            return;
        }
        total += 1;
        if items.len() < limit {
            items.push(v);
        }
    })
    .await?;
    Ok((total, items))
}

/// Exact counts per object type over VISIBLE, current objects only.
pub async fn secure_counts(conn: &mut PgConnection, sec: &SecurityContext) -> Result<BTreeMap<String, usize>, OntologyError> {
    let mut m = BTreeMap::new();
    scan_current(conn, sec.now, None, None, |o| {
        if sec.can_see(o) {
            *m.entry(o.object_type.clone()).or_insert(0) += 1;
        }
    })
    .await?;
    Ok(m)
}

/// Maximum events returned for one subject.
pub const EVENTS_LIMIT: usize = 10_000;

/// Business events about a visible object, oldest first, occurring at or before `as_of`.
/// None when the subject is missing or hidden. Payload fields are withheld unless the ontology
/// definition declares the field with a classification within the caller's clearance (fail
/// closed: no definition, or an undeclared field, means the field is withheld).
pub async fn secure_events(
    conn: &mut PgConnection,
    sec: &SecurityContext,
    def: Option<&OntologyDefinition>,
    subject: Uuid,
    as_of: DateTime<Utc>,
) -> Result<Option<Vec<axiom_ontology::api::EventRecord>>, OntologyError> {
    if secure_get(conn, sec, def, subject).await?.is_none() {
        return Ok(None);
    }
    let rows = sqlx::query(
        "SELECT id, event_type, subject_entity_id, occurred_at, recorded_at, payload, provenance, synthetic
         FROM axiom.business_events WHERE subject_entity_id = $1 AND occurred_at <= $2
         ORDER BY occurred_at, id LIMIT $3",
    )
    .bind(subject)
    .bind(as_of)
    .bind(EVENTS_LIMIT as i64 + 1)
    .fetch_all(&mut *conn)
    .await?;
    if rows.len() > EVENTS_LIMIT {
        return Err(OntologyError::TooLarge(format!("more than {EVENTS_LIMIT} events for one object; narrow by as_of")));
    }
    let mut out = Vec::with_capacity(rows.len());
    for r in &rows {
        let event_type: String = r.try_get("event_type")?;
        let payload: Value = r.try_get("payload")?;
        let declared = def.and_then(|d| d.event_type(&event_type));
        let mut kept = BTreeMap::new();
        let mut redacted = Vec::new();
        for (k, v) in payload.as_object().cloned().unwrap_or_default() {
            let allowed = declared.and_then(|e| e.payload.iter().find(|p| p.api_name == k)).is_some_and(|p| {
                p.classification
                    .as_deref()
                    .map_or(Some(axiom_authorization::Classification::Internal), axiom_authorization::Classification::parse)
                    .is_some_and(|c| c <= sec.subject.clearance)
            });
            if allowed {
                kept.insert(k, v);
            } else {
                redacted.push(k);
            }
        }
        out.push(axiom_ontology::api::EventRecord {
            id: r.try_get("id")?,
            event_type,
            subject: r.try_get("subject_entity_id")?,
            occurred_at: r.try_get("occurred_at")?,
            recorded_at: r.try_get("recorded_at")?,
            payload: kept,
            provenance: r.try_get("provenance")?,
            synthetic: r.try_get("synthetic")?,
            redacted_fields: redacted,
        });
    }
    Ok(Some(out))
}

/// Maximum links one traversal hop loads (around all of that hop's frontier nodes). A hub with
/// more links fails the read with [`OntologyError::TooLarge`] instead of loading them all before
/// the node cap applies (review #8). Like [`SCAN_LIMIT`], the bound counts stored links, hidden
/// ones included, so it is a resource bound, not a visibility decision; see docs/ontology.
pub const MAX_LINKS_PER_HOP: usize = 20_000;

pub(crate) async fn raw_links(conn: &mut PgConnection, around: &[Uuid], as_of: DateTime<Utc>) -> Result<Vec<LinkRecord>, OntologyError> {
    let rows = sqlx::query(
        "SELECT r.id, rt.api_name, r.source_entity_id, r.target_entity_id, r.assertion, r.confidence::float8 AS confidence, r.evidence_ids, r.provenance, r.synthetic
         FROM axiom.relationships r JOIN axiom.relationship_types rt ON rt.tenant_id = r.tenant_id AND rt.id = r.relationship_type_id
         WHERE (r.source_entity_id = ANY($1) OR r.target_entity_id = ANY($1)) AND r.valid_from <= $2 AND (r.valid_to IS NULL OR r.valid_to > $2)
         ORDER BY r.id LIMIT $3",
    )
    .bind(around.to_vec())
    .bind(as_of)
    .bind(MAX_LINKS_PER_HOP as i64 + 1)
    .fetch_all(&mut *conn)
    .await?;
    if rows.len() > MAX_LINKS_PER_HOP {
        return Err(OntologyError::TooLarge(format!(
            "more than {MAX_LINKS_PER_HOP} links at one hop; reduce depth or start from a less connected object"
        )));
    }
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

/// Breadth-first traversal from `start` up to `depth` hops over `link_types` (all when empty),
/// at the security context's `now`. Delegates to the storage-independent secure traversal in
/// `axiom_ontology::traverse` (hidden objects are never returned nor expanded; an edge is returned
/// only when both endpoints are visible; depth and node count are capped there).
pub async fn secure_neighbors(
    conn: &mut PgConnection,
    sec: &SecurityContext,
    def: Option<&OntologyDefinition>,
    start: Uuid,
    depth: usize,
    link_types: &[String],
) -> Result<Option<Subgraph>, OntologyError> {
    let mut req = axiom_ontology::traverse::TraversalRequest::new(start, depth);
    req.link_types = link_types.to_vec();
    let mut g = crate::PgGraph::new(conn);
    axiom_ontology::traverse::traverse(&mut g, sec, def, &req).await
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

/// How many referencing rows [`secure_evidence_item`] examines per kind of reference.
const EVIDENCE_REF_LIMIT: i64 = 1_000;

/// One evidence item by id, returned only when (a) the caller may see the evidence itself and
/// (b) at least one object, link or event that cites it is visible to the caller (review #7):
/// an object that cites it (source identity or provenance), a business event whose subject is
/// visible, or a link whose two endpoints are visible. Otherwise `None`, identical to a missing id.
/// Evidence is still decided with the `entity` grants until the authorization owner adds an
/// `evidence` resource type (requested; see docs/ontology/M1_ONTOLOGY_ENGINE.md).
pub async fn secure_evidence_item(
    conn: &mut PgConnection,
    sec: &SecurityContext,
    id: Uuid,
) -> Result<Option<EvidenceRecord>, OntologyError> {
    let Some(e) = secure_evidence(conn, sec, &[id]).await?.into_iter().next() else { return Ok(None) };
    let citing: Vec<Uuid> = sqlx::query_scalar(
        "(SELECT entity_id FROM axiom.entity_sources WHERE evidence_id = $1 LIMIT $2)
         UNION (SELECT id FROM axiom.entities WHERE provenance ? 'evidence_id' AND provenance->>'evidence_id' = $1::text LIMIT $2)
         UNION (SELECT subject_entity_id FROM axiom.business_events WHERE evidence_id = $1 LIMIT $2)",
    )
    .bind(id)
    .bind(EVIDENCE_REF_LIMIT)
    .fetch_all(&mut *conn)
    .await?;
    if objects_by_id(conn, &citing).await?.iter().any(|o| sec.can_see(o)) {
        return Ok(Some(e));
    }
    let pairs: Vec<(Uuid, Uuid)> = sqlx::query_as(
        "SELECT source_entity_id, target_entity_id FROM axiom.relationships WHERE evidence_ids @> ARRAY[$1]::uuid[] LIMIT $2",
    )
    .bind(id)
    .bind(EVIDENCE_REF_LIMIT)
    .fetch_all(&mut *conn)
    .await?;
    let ends: Vec<Uuid> = pairs.iter().flat_map(|(a, b)| [*a, *b]).collect::<BTreeSet<_>>().into_iter().collect();
    let visible: BTreeSet<Uuid> = objects_by_id(conn, &ends).await?.into_iter().filter(|o| sec.can_see(o)).map(|o| o.id).collect();
    Ok(pairs.iter().any(|(a, b)| visible.contains(a) && visible.contains(b)).then_some(e))
}

/// Record a business event (append-only). The payload is validated against the event type and
/// the subject must be an object of the event type's subject type. Idempotent on
/// (source_system, event_type, source_id): a replay returns the id of the stored event.
pub async fn record_event(
    conn: &mut PgConnection,
    def: &OntologyDefinition,
    version: i32,
    e: &axiom_ontology::api::EventInput,
) -> Result<Uuid, OntologyError> {
    let issues = axiom_ontology::validate::validate_event(def, &e.event_type, &e.payload);
    if !issues.is_empty() {
        return Err(invalid(issues));
    }
    let et = def.event_type(&e.event_type).ok_or(OntologyError::NotFound)?;
    let subject_type: Option<String> = sqlx::query_scalar(
        "SELECT t.api_name FROM axiom.entities e JOIN axiom.object_types t ON t.tenant_id = e.tenant_id AND t.id = e.object_type_id WHERE e.id = $1",
    )
    .bind(e.subject)
    .fetch_optional(&mut *conn)
    .await?;
    match subject_type {
        None => return Err(OntologyError::NotFound),
        Some(t) if t != et.subject => {
            return Err(OntologyError::invalid(format!("{}.subject", e.event_type), format!("subject must be a {}", et.subject)));
        }
        Some(_) => {}
    }
    let provenance = json!({"method": "fact", "source_system": e.source_system, "source_id": e.source_id,
        "evidence_id": e.evidence_id, "ontology_version": version});
    let inserted: Option<Uuid> = sqlx::query_scalar(
        "INSERT INTO axiom.business_events (event_type, subject_entity_id, occurred_at, payload, provenance, source_system, source_id,
                                            evidence_id, ontology_version, synthetic)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
         ON CONFLICT (tenant_id, source_system, event_type, source_id) DO NOTHING RETURNING id",
    )
    .bind(&e.event_type)
    .bind(e.subject)
    .bind(e.occurred_at)
    .bind(Value::Object(e.payload.clone()))
    .bind(&provenance)
    .bind(&e.source_system)
    .bind(&e.source_id)
    .bind(e.evidence_id)
    .bind(version)
    .bind(e.synthetic)
    .fetch_optional(&mut *conn)
    .await?;
    if let Some(id) = inserted {
        return Ok(id);
    }
    let existing: Uuid =
        sqlx::query_scalar("SELECT id FROM axiom.business_events WHERE source_system = $1 AND event_type = $2 AND source_id = $3")
            .bind(&e.source_system)
            .bind(&e.event_type)
            .bind(&e.source_id)
            .fetch_one(&mut *conn)
            .await?;
    Ok(existing)
}

/// The version of an object Axiom held at transaction time `at`: the current row when it was
/// recorded at or before `at`, otherwise the history row whose recorded period covers `at`.
/// No security filtering here; callers present the record through the security context.
pub async fn object_recorded_at(conn: &mut PgConnection, id: Uuid, at: DateTime<Utc>) -> Result<Option<ObjectRecord>, OntologyError> {
    let row = sqlx::query(
        "SELECT h.entity_id AS id, t.api_name, h.classification, h.markings, h.owner_id, h.properties, h.provenance,
                h.valid_from, h.valid_to, h.synthetic, h.version
         FROM axiom.entity_history h JOIN axiom.object_types t ON t.tenant_id = h.tenant_id AND t.id = h.object_type_id
         WHERE h.entity_id = $1 AND h.recorded_from <= $2 AND $2 < h.recorded_to
         ORDER BY h.version DESC LIMIT 1",
    )
    .bind(id)
    .bind(at)
    .fetch_optional(&mut *conn)
    .await?;
    if let Some(r) = row {
        return Ok(Some(object_from(&r)?));
    }
    let current = sqlx::query_scalar::<_, DateTime<Utc>>("SELECT updated_at FROM axiom.entities WHERE id = $1")
        .bind(id)
        .fetch_optional(&mut *conn)
        .await?;
    match current {
        Some(updated) if updated <= at => Ok(objects_by_id(conn, &[id]).await?.into_iter().next()),
        _ => Ok(None),
    }
}
