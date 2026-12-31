//! Dry-run migration plans: validate a spec against the latest discovery snapshot and the
//! published ontology, diff source rows against the records the PLANNER may see, store the
//! report. Never executed.

use std::collections::{BTreeMap, BTreeSet};

use axiom_authorization::Classification;
use axiom_ontology::model::OntologyDefinition;
use axiom_ontology::security::SecurityContext;
use axiom_reconcile::migration::{DryRunReport, Existing, MigrationSpec, normalize_key};
use axiom_tenancy::TenantTx;
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::{Value, json};
use sqlx::Row;
use uuid::Uuid;

use crate::{StoreError, class_of, class_str, json_err};

/// The existing records of `object_type` whose `key_prop` is one of `keys` (normalised with
/// [`normalize_key`]), as `sec` sees them (hidden records are absent: hidden == missing; a hidden
/// record with the same key shows as `create`, which a real execution would have to resolve -
/// execution does not exist). Each carries its labels (the plan takes their union) and how many
/// further visible records share its key.
pub async fn existing(
    tx: &mut TenantTx,
    sec: &SecurityContext,
    def: &OntologyDefinition,
    object_type: &str,
    key_prop: &str,
    keys: &BTreeSet<String>,
) -> Result<BTreeMap<String, Existing>, StoreError> {
    let mut out = BTreeMap::new();
    if keys.is_empty() {
        return Ok(out);
    }
    let rows = sqlx::query(
        "SELECT e.id, t.api_name, e.classification, e.markings, e.owner_id, e.properties, e.provenance, e.valid_from, e.valid_to,
                e.synthetic, e.version
         FROM axiom.entities e JOIN axiom.object_types t ON t.tenant_id = e.tenant_id AND t.id = e.object_type_id
         WHERE t.api_name = $1 AND btrim(e.properties ->> $2) = ANY($3) ORDER BY e.id",
    )
    .bind(object_type)
    .bind(key_prop)
    .bind(keys.iter().cloned().collect::<Vec<String>>())
    .fetch_all(tx.conn())
    .await?;
    for r in &rows {
        let props: Value = r.try_get("properties")?;
        let o = axiom_ontology::security::ObjectRecord {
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
        };
        if !sec.is_current(o.valid_from, o.valid_to, sec.now) {
            continue;
        }
        let Some(v) = sec.present(&o, Some(def)) else { continue };
        // The key itself must be visible to match on it, normalised exactly like source keys.
        let Some(k) = v.object.properties.get(key_prop).and_then(normalize_key) else { continue };
        match out.get_mut(&k) {
            // Two visible targets share the key: an explicit conflict in the plan (m6).
            Some(e) => e.also_matching = e.also_matching.saturating_add(1),
            None => {
                out.insert(
                    k,
                    Existing {
                        entity_id: o.id.to_string(),
                        properties: v.object.properties,
                        classification: class_of(&o.classification),
                        markings: o.markings.iter().cloned().collect(),
                        also_matching: 0,
                    },
                );
            }
        }
    }
    Ok(out)
}

/// A stored plan.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PlanRow {
    pub id: Uuid,
    pub plan_key: String,
    pub source_name: String,
    pub spec: Value,
    pub spec_sha256: String,
    pub snapshot_id: Uuid,
    pub summary: Value,
    pub report: Value,
    pub classification: Classification,
    pub markings: Vec<String>,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
}

const COLS: &str =
    "id, plan_key, source_name, spec, spec_sha256, snapshot_id, summary, report, classification, markings, created_by, created_at";

fn row(r: &sqlx::postgres::PgRow) -> Result<PlanRow, StoreError> {
    let class: String = r.try_get("classification")?;
    Ok(PlanRow {
        id: r.try_get("id")?,
        plan_key: r.try_get("plan_key")?,
        source_name: r.try_get("source_name")?,
        spec: r.try_get("spec")?,
        spec_sha256: r.try_get("spec_sha256")?,
        snapshot_id: r.try_get("snapshot_id")?,
        summary: r.try_get("summary")?,
        report: r.try_get("report")?,
        classification: class_of(&class),
        markings: r.try_get("markings")?,
        created_by: r.try_get("created_by")?,
        created_at: r.try_get("created_at")?,
    })
}

/// Summary counts of a report.
pub fn summary(r: &DryRunReport) -> Value {
    let mut s = json!({"rows": 0, "create": 0, "update": 0, "unchanged": 0, "error": 0});
    for q in r.quality.values() {
        for (k, v) in [("rows", q.rows), ("create", q.create), ("update", q.update), ("unchanged", q.unchanged), ("error", q.error)] {
            s[k] = json!(s[k].as_u64().unwrap_or(0) + v);
        }
    }
    s["execution"] = json!(r.execution);
    s
}

/// Store a plan (the bound human is its author).
#[allow(clippy::too_many_arguments)]
pub async fn create(
    tx: &mut TenantTx,
    spec: &MigrationSpec,
    source_name: &str,
    snapshot_id: Uuid,
    report: &DryRunReport,
    classification: Classification,
    markings: &BTreeSet<String>,
    author: &str,
) -> Result<PlanRow, StoreError> {
    let doc = serde_json::to_value(spec).map_err(json_err)?;
    let sql = format!(
        "INSERT INTO axiom.migration_plans (plan_key, source_name, spec, spec_sha256, snapshot_id, summary, report, classification, markings,
             created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING {COLS}"
    );
    let r = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(&spec.id)
        .bind(source_name)
        .bind(&doc)
        .bind(axiom_reconcile::sha256_hex(doc.to_string().as_bytes()))
        .bind(snapshot_id)
        .bind(summary(report))
        .bind(serde_json::to_value(report).map_err(json_err)?)
        .bind(class_str(classification))
        .bind(markings.iter().cloned().collect::<Vec<String>>())
        .bind(author)
        .fetch_one(tx.conn())
        .await?;
    row(&r)
}

pub async fn get(tx: &mut TenantTx, id: Uuid) -> Result<Option<PlanRow>, StoreError> {
    let sql = format!("SELECT {COLS} FROM axiom.migration_plans WHERE id = $1");
    let r = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(id).fetch_optional(tx.conn()).await?;
    r.as_ref().map(row).transpose()
}
