# Temporal evaluation at M5 (durable execution for agents)

Status: **evaluation, not adoption.** Decision for M5: keep the PostgreSQL queue + transactional
outbox (already the platform's locked choice, ADR decisions of 30 Dec 2026) and re-evaluate Temporal
against the criteria below when a workflow needs what the queue does not give (long multi-step
sagas with timers, cross-service orchestration). Temporal was **not installed or run** for this
evaluation (no server in CI, no paid service); every Temporal statement below is from its public
documentation, cited, and is a claim to verify, not a measurement. The PostgreSQL numbers are
measured in CI (test `AG-PG-012-queue-benchmark`).

## What M5 needs from durable execution

| Need | M5 requirement |
|---|---|
| Survive process failure | an in-flight run or execution resumes on another worker |
| Exactly-once effects | an approved action is applied once even if a worker dies or a job is replayed |
| Human approval waits | a draft can wait hours for a second human; the wait holds no worker |
| Re-authorisation at execution | permit + approval re-verified against the CURRENT policy when the job runs |
| Tenant isolation | job state is tenant data: RLS, tenant-bound transactions, silo/BYOC parity |
| Auditability | every step, model call (hashes) and decision in the tamper-evident audit chain |
| Kill switch | stop planning and execution immediately per tenant / agent |
| Non-determinism | model calls and tool reads must stay out of any replayed deterministic code |
| Operations | runs in pooled, silo and BYOC deployments without an extra stateful cluster per customer |

## How the PostgreSQL implementation meets them (implemented, tested)

* `axiom.agent_jobs` (migration `20270106000001`): claim = one `UPDATE ... WHERE (tenant_id, id) =
  (SELECT ... FOR UPDATE SKIP LOCKED)`, lease owner + expiry, attempts counted at claim, capped
  exponential backoff, dead letter at `max_attempts`, idempotent enqueue per `(tenant, key)`
  (`crates/agents-store-pg/src/queue.rs`).
* **Exactly-once effects**: the executor writes the entity edits, the outbox events, the audit
  event, the compensation record, the draft status, the durable permit redemption and the job
  completion in ONE transaction; completion is lease-checked, so a worker that lost its lease
  cannot commit. Tested: `AG-PG-009-crash-recovery` (uncommitted execution leaves no trace and no
  spent permit; a dead worker's job is reclaimed after lease expiry and executes once),
  `AG-PG-005-no-replay`, `AG-PG-011-queue-semantics` (4 concurrent workers, each job once).
* **Approval waits** are rows (`axiom.agent_drafts`, principal-bound state machine), not a held
  worker. The approval itself is `axiom.authz_approvals` (single requester/resource/verb, TTL).
* **Non-determinism**: model calls run outside any database transaction; each read tool uses its
  own short transaction; only the results are persisted.
* Tenancy, audit and kill switch reuse the platform's existing mechanisms (RLS, `append_audit`,
  `axiom.agent_kill_switches`), identically in pooled and silo mode.

Known limits of the queue (honest): no timers / cron beyond `available_at`; no built-in workflow
versioning (handlers must stay backward compatible with queued payloads); throughput is bounded by
PostgreSQL write capacity (one transaction per claim and per completion); a poison job is
dead-lettered, not auto-repaired; there is no visual workflow history beyond our run steps, draft
events and audit chain.

## Temporal against the criteria (documentation-based)

| Criterion | Temporal (per docs) | Assessment for Axiom |
|---|---|---|
| Durable state, resume after failure | Event-sourced workflow history; workers replay it ([docs](https://docs.temporal.io/workflows)) | Strong fit for long, multi-step workflows |
| Exactly-once external side effects | Activities can run more than once; idempotency is the application's job ([docs](https://docs.temporal.io/activities)) | Same work as today: our effects still need the single-transaction design and idempotency keys |
| Determinism constraints | Workflow code must be deterministic; model calls / I/O belong in activities ([docs](https://docs.temporal.io/workflows)) | Compatible with our split, but adds a programming-model constraint |
| Human waits | Signals / updates to a waiting workflow ([docs](https://docs.temporal.io/develop)) | Equivalent to our draft rows; approval MUST still be the central authz approval store, not a signal payload |
| Versioning | Workflow versioning / patching APIs ([docs](https://docs.temporal.io/workflows)) | Better than ours for long-lived workflows |
| Tenant isolation | Namespaces; persistence is Temporal's own schema, outside our RLS | Gap: job state would leave the RLS-protected tenant model; payload encryption via a data converter/codec would be required |
| Audit chain | Workflow history is separate from our audit chain | Would need mirroring into `append_audit`; two sources of truth |
| Operations | Server cluster (frontend, history, matching, worker services) + persistence ([self-hosted guide](https://docs.temporal.io/self-hosted-guide)) or Temporal Cloud | Significant extra stateful service per silo / BYOC deployment; Cloud is a third-party data processor |
| Rust support | Rust SDK and Core SDK in [temporalio/sdk-rust](https://github.com/temporalio/sdk-rust) (crates `temporalio-sdk`, `temporalio-client`; building needs `protoc`) | Maturity of the Rust SDK for production must be verified before adoption |

## Decision and re-evaluation triggers

Keep the PostgreSQL queue + outbox for M5. Do **not** adopt Temporal without a benchmark and a
security review. Re-evaluate when any of these becomes true:

1. A workflow needs durable timers / schedules longer than a lease or multi-day sagas with
   compensation across several services (M7 automation is the likely first case).
2. Measured queue throughput or claim latency becomes a bottleneck (see the benchmark below; the
   queue is one table per tenant database and scales with PostgreSQL).
3. Workflow versioning of long-lived, in-flight executions becomes a recurring problem.

A Temporal proof of concept must then measure, on the same CI runner class: throughput and p95
latency of a two-activity workflow; recovery after killing a worker mid-activity; exactly-once
effects with our single-transaction executor as the activity; tenant isolation of payloads
(codec) and of visibility queries; and the operational footprint of a self-hosted cluster per silo.

## PostgreSQL queue benchmark (CI)

Test: `crates/agents-store-pg/tests/agents_pg.rs::queue_benchmark` - 1,500 no-op jobs per round,
claim + complete each in its own tenant-bound transaction (binding token, RLS, principal binding:
the real path), 1 / 4 / 8 concurrent workers, PostgreSQL 18 service container on a GitHub-hosted
`ubuntu-24.04` runner. Every job must be processed exactly once (asserted).

Results (one CI run, `ci-stage-a` run 52909043193, PR head 4fbad91 (evidence `git_commit` 95dd8c3 is the PR merge ref), evidence file
`evidence-out/agents-pg-20261231T053328Z.jsonl` in artifact `evidence-stage-a`, test status pass):

| Concurrent workers | Jobs | Wall time (s) | Jobs/s |
|---:|---:|---:|---:|
| 1 | 1,500 | 12.187 | 123.1 |
| 4 | 1,500 | 4.915 | 305.2 |
| 8 | 1,500 | 3.327 | 450.8 |

Every job was processed exactly once in each round (asserted). These are single-run numbers on a
shared GitHub-hosted `ubuntu-24.04` runner with PostgreSQL in a service container on the same host; they
vary between runs and are for comparison only, not a capacity claim. Temporal was not benchmarked
(no Temporal cluster was run), so there is no like-for-like comparison yet.
