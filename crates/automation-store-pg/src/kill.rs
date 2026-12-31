//! Automation kill switches (`axiom.automation_kill_switches`): per workflow or tenant-wide
//! (`*`). Set only by an MFA-authenticated human bound to the transaction; releasing needs the
//! `automation.administer` capability (database trigger). While engaged, triggers start no runs
//! and the worker advances no run of the scope (runs resume when it is released). In-flight M5
//! drafts still need their human approval; the executor agent's own M5 kill switch stops
//! execution of approved drafts.

use axiom_tenancy::TenantTx;

use crate::StoreError;

/// Tenant-wide scope.
pub const ALL_WORKFLOWS: &str = "*";

pub async fn set(tx: &mut TenantTx, scope: &str, engaged: bool, reason: &str, actor: &str) -> Result<(), StoreError> {
    let n = sqlx::query("UPDATE axiom.automation_kill_switches SET engaged = $2, reason = $3, changed_by = $4 WHERE scope = $1")
        .bind(scope)
        .bind(engaged)
        .bind(reason)
        .bind(actor)
        .execute(tx.conn())
        .await?
        .rows_affected();
    if n == 0 {
        sqlx::query("INSERT INTO axiom.automation_kill_switches (scope, engaged, reason, changed_by) VALUES ($1, $2, $3, $4)")
            .bind(scope)
            .bind(engaged)
            .bind(reason)
            .bind(actor)
            .execute(tx.conn())
            .await?;
    }
    Ok(())
}

/// Whether the tenant-wide or the workflow's switch is engaged.
pub async fn engaged(tx: &mut TenantTx, workflow_id: &str) -> Result<bool, StoreError> {
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM axiom.automation_kill_switches WHERE engaged AND scope IN ('*', $1)")
        .bind(workflow_id)
        .fetch_one(tx.conn())
        .await?;
    Ok(n > 0)
}
