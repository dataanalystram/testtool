# ADR-003: Reliable events — transactional outbox, idempotency keys, consumer de-duplication

- Status: Accepted — confirmed by owner 2026-12-30 · Date: 2026-12-30

## Context
Directive §22 requires reliable events and workflows that survive crashes, broker outages and
retries without losing or duplicating effects, across clouds whose queues differ (SQS, Pub/Sub,
Service Bus).

## Decision
- Business write and event row (`axiom.outbox_events`) commit in **one tenant-bound transaction**.
- A relay (`axiom_relay` role, outbox-only grants, fixed set of updatable delivery columns) leases
  batches with `FOR UPDATE SKIP LOCKED`, publishes through the `MessageQueueProvider` trait, and
  retries with capped exponential backoff, dead-lettering after `max_attempts`.
- Delivery is **at-least-once**. Exactly-once *effects* only for consumers that record
  `axiom.processed_events (tenant, consumer, event_id)` in the same transaction as their effect.
- API idempotency: `axiom.idempotency_keys (tenant, scope, key)` with request hash; a replay with a
  different body is rejected; in-progress keys are reclaimable after a crash.
- Temporal (directive §5) is deferred until workflows need durable timers/sagas beyond this.

## Evidence
`tests/recovery/tests/outbox_recovery.rs`: RC-001 crash before commit (row and event vanish
together), RC-002 crash after publish before ack (re-published after lease, consumer de-duplicates),
RC-003 transient broker outage retried, RC-004 permanent failure dead-lettered, RC-005 producer-side
idempotency key keeps one event, RC-006 two concurrent relays never double-publish within a lease,
RC-007 end-to-end through the queue trait.

## Owner decision 2026-12-30 (owner, directive M0_1_M1 §1)
Confirmed: **PostgreSQL queue + transactional outbox** initially. **Temporal is evaluated at M5**
(durable agent workflows), against the PostgreSQL implementation, with an explicit exit criterion
(workflow durability, operability, licence and BYOC footprint). No Temporal dependency before then.
