//! PostgreSQL side of Axiom M7 automation. Every function runs inside a tenant-bound transaction
//! ([`axiom_tenancy::TenantTx`]); RLS confines it to one tenant and the database guards see the
//! bound principal.
//!
//! * [`definitions`] - workflow definitions: versions, submit, certify/publish (separation of duties).
//! * [`context`] - the principal a run executes as: the executor agent's session for the owner,
//!   narrowed by the workflow's classification and markings ceilings.
//! * [`queue`] - durable job queue (SKIP LOCKED leases, retries, dead letter, deferral).
//! * [`kill`] - per-workflow / tenant-wide kill switches (MFA humans only).
//! * [`runs`] - runs, steps, approvals, notifications.
//! * [`triggers`] - trigger ingestion (manual, schedule, M1 business events, M4 insights, M6
//!   outcome breaches): gating, conditions, idempotent run creation, rate limits.
//! * [`worker`] - advances runs; every data change is an M5 draft executed by the M5 governed
//!   executor (no new write path); emits `axiom.action_taken/v1`.
//! * [`simulate`] - dry-run a workflow against current data: diffs, no writes.
//! * [`compensate`] - chain M5 compensations of a run's executed steps (reverse order).

pub mod compensate;
pub mod context;
pub mod definitions;
pub mod kill;
pub mod queue;
pub mod runs;
pub mod simulate;
pub mod triggers;
pub mod worker;

pub use axiom_agents_store_pg::StoreError;

/// The automation worker's service principal id (queue bookkeeping and trigger ingestion).
pub const WORKER_PRINCIPAL: &str = "axiom-automation-worker";

/// SHA-256 hex of a string.
pub fn sha256_hex(s: &str) -> String {
    axiom_agents_store_pg::sha256_hex(s)
}

/// Wire name of a classification.
pub fn class_str(c: axiom_authorization::Classification) -> String {
    axiom_agents_store_pg::worker::class_str(c)
}
