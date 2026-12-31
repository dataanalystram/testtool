//! Agent definitions: append-only versions in `axiom.agent_definitions`, each published as a
//! catalog AI asset (`agent`), with the built-in tools (`tool`) and the platform system prompt
//! (`prompt`) registered once per tenant. Callers authorise the registration (MFA admin) and
//! install the compiled `AgentProfile` into the tenant policy.

use std::collections::BTreeSet;

use axiom_agents::definition::AgentDefinition;
use axiom_agents::injection::system_prompt;
use axiom_agents::tools::builtin_tools;
use axiom_authorization::{AgentProfile, Classification, Verb};
use axiom_catalog::model::{AssetType, NewAsset};
use axiom_catalog_store_pg::assets;
use axiom_tenancy::TenantTx;
use serde_json::{Value, json};
use sqlx::Row;
use uuid::Uuid;

use crate::{StoreError, sha256_hex};

/// A stored definition version.
#[derive(Debug, Clone, PartialEq)]
pub struct StoredAgent {
    pub def: AgentDefinition,
    pub version: i32,
    pub action_needs: BTreeSet<(String, Verb)>,
    pub catalog_asset_id: Option<Uuid>,
    pub created_by: String,
}

fn needs_json(n: &BTreeSet<(String, Verb)>) -> Value {
    Value::Array(n.iter().map(|(t, v)| json!([t, v.as_str()])).collect())
}

fn needs_from(v: &Value) -> BTreeSet<(String, Verb)> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|p| Some((p.get(0)?.as_str()?.to_string(), Verb::parse(p.get(1)?.as_str()?)?)))
                .collect()
        })
        .unwrap_or_default()
}

async fn ensure_asset(tx: &mut TenantTx, a: &NewAsset, actor: &str) -> Result<Uuid, StoreError> {
    if let Some(row) = assets::asset_by_qualified_name(tx.conn(), &a.qualified_name).await? {
        return Ok(row.id);
    }
    Ok(assets::create_asset(tx.conn(), a, actor).await?)
}

/// Register the built-in tools and the system prompt template as catalog AI assets (idempotent).
pub async fn ensure_platform_assets(tx: &mut TenantTx, actor: &str) -> Result<(), StoreError> {
    for t in builtin_tools() {
        let a = NewAsset {
            asset_type: AssetType::Tool,
            qualified_name: format!("agents.tools.{}", t.name),
            name: t.name.clone(),
            description: Some(t.description.clone()),
            parent_id: None,
            source_id: None,
            attributes: json!({"capability": t.capability, "parameters": t.parameters}),
            classification: Classification::Internal,
            domain: Some("agents".into()),
            markings: BTreeSet::new(),
        };
        ensure_asset(tx, &a, actor).await?;
    }
    let template = system_prompt("{objective}", &["{allowed_actions}".to_string()]);
    let p = NewAsset {
        asset_type: AssetType::Prompt,
        qualified_name: "agents.prompts.system.v1".into(),
        name: "Agent system prompt v1".into(),
        description: Some("Platform-owned system prompt; tool output is always untrusted data.".into()),
        parent_id: None,
        source_id: None,
        attributes: json!({"template_sha256": sha256_hex(&template), "version": 1}),
        classification: Classification::Internal,
        domain: Some("agents".into()),
        markings: BTreeSet::new(),
    };
    ensure_asset(tx, &p, actor).await?;
    Ok(())
}

/// Store a new version of `def` and publish its catalog asset. Returns the version.
pub async fn register(
    tx: &mut TenantTx,
    def: &AgentDefinition,
    action_needs: &BTreeSet<(String, Verb)>,
    actor: &str,
) -> Result<StoredAgent, StoreError> {
    ensure_platform_assets(tx, actor).await?;
    let version: i32 = sqlx::query_scalar("SELECT coalesce(max(version), 0) + 1 FROM axiom.agent_definitions WHERE agent_id = $1")
        .bind(&def.agent_id)
        .fetch_one(tx.conn())
        .await?;
    let asset = def.catalog_asset(version);
    let asset_id = ensure_asset(tx, &asset, actor).await?;
    let body = serde_json::to_value(def)?;
    sqlx::query(
        "INSERT INTO axiom.agent_definitions (agent_id, version, definition, action_needs, definition_sha256, catalog_asset_id, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(&def.agent_id)
    .bind(version)
    .bind(&body)
    .bind(needs_json(action_needs))
    .bind(sha256_hex(&body.to_string()))
    .bind(asset_id)
    .bind(actor)
    .execute(tx.conn())
    .await?;
    Ok(StoredAgent { def: def.clone(), version, action_needs: action_needs.clone(), catalog_asset_id: Some(asset_id), created_by: actor.into() })
}

fn stored(r: &sqlx::postgres::PgRow) -> Result<StoredAgent, StoreError> {
    let def: AgentDefinition = serde_json::from_value(r.try_get("definition")?)?;
    let needs: Value = r.try_get("action_needs")?;
    Ok(StoredAgent {
        def,
        version: r.try_get("version")?,
        action_needs: needs_from(&needs),
        catalog_asset_id: r.try_get("catalog_asset_id")?,
        created_by: r.try_get("created_by")?,
    })
}

const COLS: &str = "definition, version, action_needs, catalog_asset_id, created_by";

/// The latest version of an agent.
pub async fn current(tx: &mut TenantTx, agent_id: &str) -> Result<Option<StoredAgent>, StoreError> {
    let sql = format!("SELECT {COLS} FROM axiom.agent_definitions WHERE agent_id = $1 ORDER BY version DESC LIMIT 1");
    let row = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(agent_id).fetch_optional(tx.conn()).await?;
    row.as_ref().map(stored).transpose()
}

/// A specific version (runs pin the version they started with).
pub async fn version(tx: &mut TenantTx, agent_id: &str, version: i32) -> Result<Option<StoredAgent>, StoreError> {
    let sql = format!("SELECT {COLS} FROM axiom.agent_definitions WHERE agent_id = $1 AND version = $2");
    let row = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(agent_id).bind(version).fetch_optional(tx.conn()).await?;
    row.as_ref().map(stored).transpose()
}

/// Latest version of every agent.
pub async fn list(tx: &mut TenantTx) -> Result<Vec<StoredAgent>, StoreError> {
    let sql = format!("SELECT DISTINCT ON (agent_id) {COLS} FROM axiom.agent_definitions ORDER BY agent_id, version DESC");
    let rows = sqlx::query(sqlx::AssertSqlSafe(sql)).fetch_all(tx.conn()).await?;
    rows.iter().map(stored).collect()
}

/// Profiles for every registered agent (suspended where a kill switch is engaged), for
/// re-seeding a tenant policy after a restart.
pub async fn profiles(tx: &mut TenantTx) -> Result<Vec<AgentProfile>, StoreError> {
    let all = list(tx).await?;
    let mut out = Vec::new();
    for a in all {
        let suspended = crate::kill::engaged(tx, &a.def.agent_id).await?;
        out.push(a.def.profile(&a.action_needs, suspended));
    }
    Ok(out)
}
