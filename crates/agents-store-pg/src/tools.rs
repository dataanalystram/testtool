//! Read tools executed with the agent session's security context: the same security-aware
//! reads as the API (visible, current objects only; property redaction; hidden == missing).
//! Every call runs in its own short tenant transaction bound to the agent principal, so no
//! connection is held across model calls.

use std::collections::BTreeSet;
use std::sync::Arc;

use async_trait::async_trait;
use axiom_agents::planner::{ToolError, ToolHost};
use axiom_agents::tools::{ONTOLOGY_GET, ONTOLOGY_SEARCH, ToolOutput};
use axiom_authorization::{Classification, PolicySet, Subject};
use axiom_ontology::model::OntologyDefinition;
use axiom_ontology::security::{SecurityContext, VisibleObject};
use axiom_ontology_store_pg::store as ostore;
use axiom_tenancy::{ActorType, BoundPrincipal, TenantContext, TenantDb, TenantId};
use chrono::Utc;
use serde_json::{Value, json};
use uuid::Uuid;

/// Search page size offered to models.
pub const TOOL_SEARCH_LIMIT: usize = 20;

#[derive(Debug, Clone)]
pub struct PgToolHost {
    pub tdb: TenantDb,
    /// The AgentSession subject.
    pub subject: Subject,
    pub policy: Arc<PolicySet>,
    pub def: Option<OntologyDefinition>,
    pub correlation_id: String,
}

fn view(v: &VisibleObject) -> Value {
    json!({"id": v.object.id, "object_type": v.object.object_type, "properties": v.object.properties, "redacted_fields": v.redacted_fields})
}

fn label(items: &[VisibleObject]) -> (Classification, BTreeSet<String>) {
    let class = items.iter().filter_map(|v| Classification::parse(&v.object.classification)).max().unwrap_or(Classification::Public);
    let marks = items.iter().flat_map(|v| v.object.markings.iter().cloned()).collect();
    (class, marks)
}

impl PgToolHost {
    fn sec(&self) -> SecurityContext {
        SecurityContext::new(self.subject.clone(), self.policy.clone(), self.subject.markings())
    }
    async fn tx(&self) -> Result<axiom_tenancy::TenantTx, ToolError> {
        let agent = self.subject.agent_id.clone().unwrap_or_else(|| self.subject.id.clone());
        let ctx =
            TenantContext::new(TenantId::from_uuid(self.subject.tenant_id), agent.clone(), ActorType::Agent, self.correlation_id.clone());
        self.tdb.begin_as(&ctx, &BoundPrincipal::new(agent, ActorType::Agent, false)).await.map_err(|e| ToolError::Failed(e.to_string()))
    }
}

#[async_trait]
impl ToolHost for PgToolHost {
    async fn call(&mut self, tool: &str, args: &Value) -> Result<ToolOutput, ToolError> {
        let sec = SecurityContext { now: Utc::now(), ..self.sec() };
        let mut tx = self.tx().await?;
        let out = match tool {
            ONTOLOGY_SEARCH => {
                let ty = args.get("object_type").and_then(Value::as_str);
                let q = args.get("q").and_then(Value::as_str);
                let limit = args
                    .get("limit")
                    .and_then(Value::as_u64)
                    .map_or(TOOL_SEARCH_LIMIT, |l| usize::try_from(l).unwrap_or(1).clamp(1, TOOL_SEARCH_LIMIT));
                let (total, items) = ostore::secure_search(tx.conn(), &sec, self.def.as_ref(), ty, q, limit)
                    .await
                    .map_err(|e| ToolError::Failed(e.to_string()))?;
                let (classification, markings) = label(&items);
                Ok(ToolOutput {
                    data: json!({"total_visible": total, "items": items.iter().map(view).collect::<Vec<_>>()}),
                    classification,
                    markings,
                })
            }
            ONTOLOGY_GET => {
                let id = args.get("id").and_then(Value::as_str).and_then(|s| Uuid::parse_str(s).ok()).ok_or(ToolError::NotFound)?;
                match ostore::secure_get(tx.conn(), &sec, self.def.as_ref(), id).await.map_err(|e| ToolError::Failed(e.to_string()))? {
                    Some(v) => {
                        let (classification, markings) = label(std::slice::from_ref(&v));
                        Ok(ToolOutput { data: view(&v), classification, markings })
                    }
                    None => Err(ToolError::NotFound),
                }
            }
            other => Err(ToolError::Invalid(format!("no read tool {other}"))),
        };
        let _ = tx.rollback().await;
        out
    }
}
