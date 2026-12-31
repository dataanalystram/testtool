//! PostgreSQL permit ledger and approval store (M0.2, migration 20261231000008).
//!
//! Every function takes the caller's tenant-bound transaction ([`TenantTx`], opened with
//! `TenantDb::begin_as` so the principal is bound). Consequences:
//!
//! * **Single use across instances**: [`Enforcer::redeem_durable`] inserts the permit id through
//!   `axiom.consume_permit()` (PRIMARY KEY permit_id). A second redemption anywhere, by any API
//!   instance or job, gets `false` and fails with [`PermitError::AlreadyRedeemed`]. Concurrent
//!   redemptions serialise on the key: exactly one commits.
//! * **Atomic with the operation**: the ledger row commits or rolls back with the business
//!   transaction. A rolled-back operation did not happen, so its permit is not spent (it still
//!   expires after the permit TTL).
//! * **Approvals** are rows in `axiom.authz_approvals`, visible to every instance of the tenant
//!   (RLS: never to another tenant). They are written only by `axiom.record_authz_approval()`,
//!   which takes the approver from the transaction's bound principal (MFA human with the
//!   `authz.approve` capability) and refuses self-approval, independently of this Rust code.
//! * Store errors fail closed ([`PermitError::StoreUnavailable`]).

use axiom_tenancy::TenantTx;
use sqlx::Row;

use crate::enforcer::{approval_covers, validate_approver};
use crate::{
    Action, Approval, ApprovalRequest, Authorized, Decision, Denied, Enforcer, Obligations, Permit, PermitError, Reason, RequestContext,
    Resource, Subject, Verb,
};

/// Capability the approver's bound principal must carry for `axiom.record_authz_approval`.
/// The API adds it to the `BoundPrincipal` only after an `Approve` permit was checked.
pub const APPROVE_CAPABILITY: &str = "authz.approve";

fn store_err(e: sqlx::Error) -> PermitError {
    match e {
        sqlx::Error::Database(d) if d.code().as_deref() == Some("42501") => PermitError::ApprovalRejected("refused by the database"),
        _ => PermitError::StoreUnavailable,
    }
}

impl Enforcer {
    /// Load an approval visible in the transaction's tenant (`None` when unknown here).
    pub async fn load_approval(&self, tx: &mut TenantTx, approval_ref: &str) -> Result<Option<Approval>, PermitError> {
        let row = sqlx::query(
            "SELECT tenant_id, requester_id, resource_type, resource_id, verb, approver_id, approved_at, expires_at,
                    revoked_at IS NOT NULL AS revoked
             FROM axiom.authz_approvals WHERE approval_ref = $1",
        )
        .bind(approval_ref)
        .fetch_optional(tx.conn())
        .await
        .map_err(|_| PermitError::StoreUnavailable)?;
        let Some(row) = row else { return Ok(None) };
        let get_err = |_| PermitError::StoreUnavailable;
        let verb: String = row.try_get("verb").map_err(get_err)?;
        let Some(verb) = Verb::parse(&verb) else { return Ok(None) };
        let tenant_id: uuid::Uuid = row.try_get("tenant_id").map_err(get_err)?;
        Ok(Some(Approval {
            approval_ref: approval_ref.to_string(),
            request: ApprovalRequest {
                requester: row.try_get("requester_id").map_err(get_err)?,
                tenant_id,
                resource_type: row.try_get("resource_type").map_err(get_err)?,
                resource_id: row.try_get("resource_id").map_err(get_err)?,
                verb,
            },
            approver: row.try_get("approver_id").map_err(get_err)?,
            approver_tenant: tenant_id,
            approved_at: row.try_get("approved_at").map_err(get_err)?,
            expires_at: row.try_get("expires_at").map_err(get_err)?,
            revoked: row.try_get("revoked").map_err(get_err)?,
        }))
    }

    async fn durable_approval_state(
        &self,
        tx: &mut TenantTx,
        subject: &Subject,
        action: &Action,
        resource: &Resource,
        ctx: &RequestContext,
    ) -> Result<Option<Result<(), PermitError>>, PermitError> {
        let Some(r) = ctx.approval_ref.as_deref() else { return Ok(None) };
        Ok(Some(match self.load_approval(tx, r).await? {
            Some(ap) => approval_covers(&ap, subject, action, resource, ctx.now),
            None => Err(PermitError::ApprovalRejected("unknown approval")),
        }))
    }

    /// [`Enforcer::check`] with the approval reference resolved in PostgreSQL.
    pub async fn check_durable(
        &self,
        subject: &Subject,
        action: &Action,
        resource: &Resource,
        ctx: &RequestContext,
        tx: &mut TenantTx,
    ) -> Result<Permit, Denied> {
        let state = self.durable_approval_state(tx, subject, action, resource, ctx).await;
        if !matches!(state, Ok(None) | Ok(Some(Ok(())))) {
            return Err(Denied(Decision {
                allowed: false,
                reason: Reason::ApprovalRequired,
                matched: vec!["approval-invalid".into()],
                obligations: Obligations { visible_fields: None, dry_run_only: false },
            }));
        }
        self.issue(subject, action, resource, ctx)
    }

    /// [`Enforcer::redeem`] against the durable ledger: verify the binding, revalidate (with the
    /// approval read from PostgreSQL), then consume the permit id in `tx`.
    pub async fn redeem_durable(
        &self,
        permit: Permit,
        subject: &Subject,
        action: &Action,
        resource: &Resource,
        ctx: &RequestContext,
        tx: &mut TenantTx,
    ) -> Result<Authorized, PermitError> {
        let state = self.durable_approval_state(tx, subject, action, resource, ctx).await?;
        let approval = |_: &str| state.clone().unwrap_or(Err(PermitError::ApprovalRejected("unknown approval")));
        let auth = self.redeem_unrecorded(permit, subject, action, resource, ctx, &approval)?;
        self.record_in_memory(auth.binding(), ctx.now)?;
        let b = auth.binding();
        let fresh: bool = sqlx::query_scalar("SELECT axiom.consume_permit($1, $2, $3, $4, $5, $6)")
            .bind(b.permit_id)
            .bind(&b.principal)
            .bind(b.verb.as_str())
            .bind(&b.resource_type)
            .bind(&b.resource_id)
            .bind(b.expires_at)
            .fetch_one(tx.conn())
            .await
            .map_err(|e| match store_err(e) {
                PermitError::ApprovalRejected(_) => PermitError::OperationMismatch("principal"),
                other => other,
            })?;
        if !fresh {
            return Err(PermitError::AlreadyRedeemed);
        }
        Ok(auth)
    }

    /// Record a human approval durably. `tx` must be bound to the approver with the
    /// [`APPROVE_CAPABILITY`]; the database re-checks approver kind, MFA, capability and
    /// self-approval. Returns the approval reference.
    pub async fn record_approval_durable(
        &self,
        approver: &Subject,
        approver_permit: Permit,
        request: ApprovalRequest,
        resource: &Resource,
        ctx: &RequestContext,
        tx: &mut TenantTx,
    ) -> Result<String, PermitError> {
        validate_approver(approver, &request, resource)?;
        self.redeem_durable(approver_permit, approver, &Action::new(Verb::Approve, &request.resource_type), resource, ctx, tx).await?;
        let ttl = i32::try_from(self.approval_ttl().num_seconds()).unwrap_or(900);
        sqlx::query_scalar("SELECT axiom.record_authz_approval($1, $2, $3, $4, $5)")
            .bind(&request.requester)
            .bind(&request.resource_type)
            .bind(&request.resource_id)
            .bind(request.verb.as_str())
            .bind(ttl)
            .fetch_one(tx.conn())
            .await
            .map_err(store_err)
    }

    /// Revoke an approval (its approver, or an MFA human with [`APPROVE_CAPABILITY`]).
    /// `Ok(false)` when no unrevoked approval with that reference is visible to this caller.
    pub async fn revoke_approval_durable(&self, approval_ref: &str, tx: &mut TenantTx) -> Result<bool, PermitError> {
        sqlx::query_scalar("SELECT axiom.revoke_authz_approval($1)").bind(approval_ref).fetch_one(tx.conn()).await.map_err(store_err)
    }
}

/// Capability the purge job's bound principal must carry for `axiom.purge_permit_redemptions`.
pub const PERMIT_PURGE_CAPABILITY: &str = "authz.permit_purge";
/// Default retention of redeemed-permit rows after the permit's expiry (evidence window), days.
pub const PERMIT_RETENTION_DEFAULT_DAYS: i64 = 30;
/// Smallest retention the database accepts (`axiom.purge_permit_redemptions`, migration
/// 20261231000011), days; rows whose permit expired less than this long ago can never be deleted.
pub const PERMIT_RETENTION_FLOOR_DAYS: i64 = 1;
/// Documented schedule of the purge job: once a day per tenant (03:15 UTC), cron syntax.
pub const PERMIT_PURGE_SCHEDULE: &str = "15 3 * * *";

/// Delete the transaction tenant's redeemed-permit rows whose permit expired more than `retain`
/// ago. `tx` must be bound to a principal holding [`PERMIT_PURGE_CAPABILITY`]; the database
/// re-checks it and refuses a retention below [`PERMIT_RETENTION_FLOOR_DAYS`] or above 400 days.
/// Returns the number of rows deleted.
pub async fn purge_permit_redemptions(tx: &mut TenantTx, retain: chrono::Duration) -> Result<u64, PermitError> {
    let secs = i32::try_from(retain.num_seconds()).map_err(|_| PermitError::OperationMismatch("retention"))?;
    let n: i64 =
        sqlx::query_scalar("SELECT axiom.purge_permit_redemptions($1)").bind(secs).fetch_one(tx.conn()).await.map_err(store_err)?;
    Ok(u64::try_from(n).unwrap_or(0))
}

/// Outcome of one purge run over several tenants.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PurgeReport {
    /// Rows deleted per tenant that was purged.
    pub purged: Vec<(axiom_tenancy::TenantId, u64)>,
    /// Tenants whose purge failed (the run continues with the next tenant).
    pub failed: Vec<(axiom_tenancy::TenantId, String)>,
}

/// The scheduled purge job ([`PERMIT_PURGE_SCHEDULE`]): for each tenant (from the operator's
/// tenant registry; the runtime role cannot list tenants), one tenant-bound transaction as the
/// system principal `job:permit-purge` with [`PERMIT_PURGE_CAPABILITY`], committed per tenant.
pub async fn run_permit_purge(tdb: &axiom_tenancy::TenantDb, tenants: &[axiom_tenancy::TenantId], retain: chrono::Duration) -> PurgeReport {
    use axiom_tenancy::{ActorType, BoundPrincipal, TenantContext};
    let mut report = PurgeReport::default();
    for t in tenants {
        let ctx = TenantContext::new(*t, "job:permit-purge", ActorType::System, format!("permit-purge-{}", uuid::Uuid::new_v4().simple()));
        let principal = BoundPrincipal::new("job:permit-purge", ActorType::System, false).with_capability(PERMIT_PURGE_CAPABILITY);
        let outcome = async {
            let mut tx = tdb.begin_as(&ctx, &principal).await.map_err(|e| e.to_string())?;
            let n = purge_permit_redemptions(&mut tx, retain).await.map_err(|e| e.to_string())?;
            tx.commit().await.map_err(|e| e.to_string())?;
            Ok::<u64, String>(n)
        }
        .await;
        match outcome {
            Ok(n) => report.purged.push((*t, n)),
            Err(e) => report.failed.push((*t, e)),
        }
    }
    report
}
