# Durable authorization state: permit ledger and approvals (M0.2, workstream A)

Status: implemented (PR #10). Code: `crates/authorization/src/durable.rs` (feature `pg`),
migration `20261231000008_durable_permits_and_approvals.sql`.

## Why

M0.1 kept the single-use permit ledger and the approval store in process memory. With more than
one API instance (or delayed execution by a job), an approval recorded on one instance was unknown
to the others, and single use held only per process.

## Design

| Concern | Mechanism |
|---|---|
| Single use across instances | `axiom.permit_redemptions` PRIMARY KEY `permit_id`; `Enforcer::redeem_durable` calls `axiom.consume_permit()` inside the business transaction. Concurrent redemptions serialise on the key; exactly one commits, the rest get `AlreadyRedeemed`. |
| Atomicity | The ledger row commits or rolls back with the operation. A rolled-back operation did not happen, so its permit stays usable until its TTL (60 s). |
| Principal binding | `consume_permit` refuses (42501) unless the permit's principal equals the transaction's bound principal (`axiom.bind_principal`). |
| Approvals shared | `axiom.authz_approvals`, read with RLS (tenant-scoped). `check_durable` / `redeem_durable` resolve `approval_ref` there; revocation (`revoke_approval_durable`) is seen by every instance at the next check or redemption (sensitive operations always revalidate). |
| Approval integrity | Written only by `axiom.record_authz_approval()`: approver = bound principal, must be human + MFA + capability `authz.approve` (granted by the API only after an `Approve` permit was checked), never the requester (also a table CHECK), lifetime 1 s..24 h. No runtime INSERT/UPDATE/DELETE; no DELETE at all (trigger). |
| Sealed permits | `Permit::seal()` / `Enforcer::unseal()` move a permit between instances or to a job. MAC under a key shared by the deployment (`Enforcer::with_key`, from the secret manager); still bound to one operation and expiring; single use only via `redeem_durable`. |
| Failure | Store errors fail closed (`StoreUnavailable`). |

Use of the durable path: mutations and approval-gated or sealed permits use `redeem_durable`
(the API's entity creation does). In-request, non-sensitive reads may keep the in-process ledger
(the permit never leaves the process). The in-process ledger is still consulted first by
`redeem_durable` as a cheap duplicate check.

Retention (M0.3, migration `20261231000011`): rows cannot be updated or truncated; a row can be
deleted only once its permit expired more than 1 day ago (trigger floor, applies to every role,
including the owner). An expired permit is refused before the ledger is consulted, so purging an
expired row cannot re-enable a replay. The purge job `axiom_authorization::durable::run_permit_purge`
runs **daily at 03:15 UTC** (`PERMIT_PURGE_SCHEDULE = "15 3 * * *"`), per tenant (tenant list from
the operator's registry), as system principal `job:permit-purge` with capability
`authz.permit_purge`, retention **30 days** (`PERMIT_RETENTION_DEFAULT_DAYS`; database accepts
1-400 days). Tests: PUR-001/002 in `crates/authorization/tests/m03_durable.rs`.

## Durable agent policy profiles (M0.3, migration `20261231000010`)

Code: `crates/authorization/src/profiles.rs`. `axiom.agent_policy_profiles` holds the current
`AgentProfile` per (tenant, agent); `axiom.agent_policy_profile_history` every version
(append-only). RLS forced; runtime SELECT only; no DELETE (retire = suspend).

| Operation | Who (bound principal, checked in the database) |
|---|---|
| create / replace (`put_agent_profile`, optimistic version) | MFA human with `policy.agent_profiles` |
| suspend / kill switch (`set_agent_suspended(.., true)`) | any principal with `policy.agent_profiles` or `policy.agent_suspend` |
| resume (`set_agent_suspended(.., false)`) | MFA human with `policy.agent_profiles` |

`Enforcer::hydrate_agent_profiles(tx)` loads a tenant's stored profiles into the enforcer (replacing
the in-memory agent map, fail closed) at start-up and after each change, so a kill switch survives
restarts and is shared by every instance. Public API for the agent runtime (WS G) to switch to:
`put_agent_profile`, `set_agent_suspended`, `load_agent_profile(s)`, `hydrate_agent_profiles`.
Tests: PRF-001..004 in `crates/authorization/tests/m03_durable.rs`.

## Revocation via the Keycloak admin-events pull path

Not implemented in M0.3 (deferred). Back-channel logout + the shared `axiom.session_revocations`
table (M0.2) remain the revocation path; an admin-events poller (user disabled / role removed)
needs an admin service account and event storage enabled on the realm, which is a deployment
decision. Tracked as an open item.

## Tests (real PostgreSQL, `crates/authorization/tests/durable_store.rs`)

* DUR-001: 25 rounds × 6 concurrent instances (own pools) redeem one sealed permit: exactly one wins.
* DUR-002: rollback leaves the permit usable; after commit every instance gets `AlreadyRedeemed`;
  ledger rows invisible to another tenant.
* DUR-003: runtime INSERT refused; `consume_permit` for another principal refused.
* APR-001..003: approval recorded on instance A authorises on instance B; revocation on A defeats a
  permit issued on B earlier; cross-tenant invisible; self-approval, missing capability, direct
  INSERT/UPDATE refused by the database.
