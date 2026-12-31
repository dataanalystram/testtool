//! Kill switches (`axiom.agent_kill_switches`). Set only by an MFA-authenticated human bound to
//! the transaction (database trigger); read by the planner before every step and by the worker
//! before every execution.

use async_trait::async_trait;
use axiom_agents::planner::KillSwitch;
use axiom_tenancy::{ActorType, BoundPrincipal, TenantContext, TenantDb, TenantId, TenantTx};
use uuid::Uuid;

use crate::{StoreError, WORKER_PRINCIPAL};

/// Tenant-wide scope.
pub const ALL_AGENTS: &str = "*";

/// Capability the API binds (after an Administer permit) to release a switch; the database
/// trigger refuses a release without it.
pub const ADMINISTER_CAPABILITY: &str = "agents.administer";

/// Engage or release a switch. `actor` must be the transaction's bound principal.
pub async fn set(tx: &mut TenantTx, scope: &str, engaged: bool, reason: &str, actor: &str) -> Result<(), StoreError> {
    let n = sqlx::query("UPDATE axiom.agent_kill_switches SET engaged = $2, reason = $3, changed_by = $4 WHERE scope = $1")
        .bind(scope)
        .bind(engaged)
        .bind(reason)
        .bind(actor)
        .execute(tx.conn())
        .await?
        .rows_affected();
    if n == 0 {
        sqlx::query("INSERT INTO axiom.agent_kill_switches (scope, engaged, reason, changed_by) VALUES ($1, $2, $3, $4)")
            .bind(scope)
            .bind(engaged)
            .bind(reason)
            .bind(actor)
            .execute(tx.conn())
            .await?;
    }
    Ok(())
}

/// Whether the tenant-wide or the agent's switch is engaged.
pub async fn engaged(tx: &mut TenantTx, agent_id: &str) -> Result<bool, StoreError> {
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM axiom.agent_kill_switches WHERE engaged AND scope IN ('*', $1)")
        .bind(agent_id)
        .fetch_one(tx.conn())
        .await?;
    Ok(n > 0)
}

/// [`KillSwitch`] backed by PostgreSQL; fails CLOSED (a read error counts as engaged).
#[derive(Debug, Clone)]
pub struct PgKillSwitch {
    pub tdb: TenantDb,
}

#[async_trait]
impl KillSwitch for PgKillSwitch {
    async fn engaged(&self, tenant: Uuid, agent_id: &str) -> bool {
        let ctx = TenantContext::new(TenantId::from_uuid(tenant), WORKER_PRINCIPAL, ActorType::Service, "kill-switch-check");
        let Ok(mut tx) = self.tdb.begin_as(&ctx, &BoundPrincipal::new(WORKER_PRINCIPAL, ActorType::Service, false)).await else {
            return true;
        };
        let r = engaged(&mut tx, agent_id).await;
        let _ = tx.rollback().await;
        r.unwrap_or(true)
    }
}
