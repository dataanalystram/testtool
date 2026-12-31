# M7 — Governed workflow automation

Owner: WS-I. Crates: `axiom-automation` (pure core), `axiom-automation-store-pg` (PostgreSQL
runtime); routes in `crates/api/src/automation.rs`; migration `20270108000001_automation.sql`.

## Principles

* **No new write path.** Every data change a workflow makes is an M1 typed ontology action
  proposed as an **M5 agent draft** for the workflow's executor agent, dry-run by the M5
  executor (`exec::dry_run`), approved by a **different MFA-authenticated human** through the M5
  review route, and executed by the M5 worker under a single-use permit (`exec::execute`). The
  automation runtime only observes the draft's status. Its only writes are its own bookkeeping
  (runs, steps, approvals, notifications, outbox, audit).
* **A run is a principal, never an administrator.** A run executes as the workflow's
  **executor agent** (an M5 registry entry registered by an MFA admin; its profile is the
  explicit, narrow grant: allowed action types, classification and markings ceilings, never
  Export / Administer / ExpandAccess) in a session **on behalf of the workflow owner**, with the
  owner narrowed by the workflow's own `max_classification` and `markings_ceiling`. Effective
  access = agent ∩ purpose ∩ owner ∩ workflow ceiling, re-checked by the central policy engine on
  every read and write. The agent version is pinned at publication.
* **Hidden objects never trigger and never influence conditions.** Triggers are gated
  (`axiom_automation::gate`) for the run's principal: a hidden, retired or missing object, or an
  event whose markings / classification the principal lacks, produces *no run and no record that
  names it*. Conditions are evaluated over a scope built only from the redacted view (field
  rules, property classification and markings applied; payload fields are an allowlist with
  labels). The scope is rebuilt from current data on every advance; an object that became hidden
  fails the run without naming it.
* **Certification with separation of duties.** A version is authored and submitted by the owner
  and published only by an MFA-authenticated human who is not the author and holds
  `automation.certify` (bound by the API only after an Approve decision). Enforced in the API and
  by the database guard. Submitted / published versions are immutable.
* **Default deny, hidden == missing, problem+json, audit everything.**

## Definition — `axiom.workflow/v1` (JSON or YAML)

```yaml
schema: axiom.workflow/v1
id: health_followup            # ^[a-z][a-z0-9_]{2,63}$
name: Health follow-up
executor_agent: wf-executor    # M5 agent: the narrow grant
max_classification: confidential
markings_ceiling: []
limits: {max_concurrent_runs: 5, max_runs_per_hour: 60, max_attempts: 5, retry_base_ms: 2000, run_timeout_seconds: 1209600}
inputs:                        # manual triggers only
  - {name: customer, type: object_ref, object_type: customer, required: true}
trigger: {kind: manual}        # | schedule {every_seconds >= 60} | business_event {event_type}
                               # | insight {category, min_severity?} | outcome_breach {outcome?}
condition: "inputs.customer.properties.health_score < 50"
steps:
  - {name: check, kind: branch, condition: "inputs.customer.properties.health_score < 45", then: lower, else: tell}
  - name: lower
    kind: action                # an M5 draft; a second MFA human approves; the M5 executor runs it
    action_type: set_customer_health
    parameters: {customer: {$expr: inputs.customer.id}, new_health_score: 35, reason: automated follow-up}
    timeout_seconds: 604800
  - {name: gate, kind: approval, summary: Confirm, timeout_seconds: 259200}   # MFA, never owner/initiator
  - {name: pause, kind: wait, seconds: 300}
  - {name: tell, kind: notify, recipients: [owner, initiator], message: Done.} # in-app feed only
```

Validation (`WorkflowDefinition::compile`): unknown members refused (no e-mail / webhook / code
step exists); ≤ 50 steps; the step graph (successors, branch targets) must be **acyclic**, so every
run terminates; every expression parses; `steps.<name>` / `inputs.<name>` references exist; action
types exist in the published ontology **and** are on the executor agent's allowlist; schedule ≥ 60 s;
bounded limits and timeouts. A run re-validates its pinned version against the current ontology.

### Condition language (`axiom_automation::expr`)

Literals, paths rooted at `trigger | inputs | steps | run`, `! && || == != < <= > >= in + - * / %`,
lists, and the pure built-ins `len lower upper contains starts_with ends_with is_null coalesce`.
No assignment, loops, user functions or I/O; ≤ 2000 bytes, ≤ 400 tokens, depth ≤ 32. Total and fail
closed: missing path = null, type mismatch compares false, overflow / division by zero = null, a
condition holds only when it is exactly `true`.

## Triggers

| Kind | Source | Idempotency key |
|---|---|---|
| manual | `POST /workflows/{id}/runs` (caller must see every object input too) | `manual:<principal>:<Idempotency-Key>` |
| schedule | scheduler tick, epoch-aligned slot | `sched:<slot>` |
| business_event | M1 `axiom.business_events` (cursor + 2 s settle window); subject = trigger object; payload labels from the event type | `be:<event id>` |
| insight | M4 insight feed computed **for the workflow principal**; insight markings are event markings | `ins:<insight id>` |
| outcome_breach | outbox `outcomes.outcome_breached` (planned M6 producer; payload `{outcome, status, subject_entity_id?, markings[], classification?}`) | `ev:<outbox id>` |

Order per occurrence: duplicate → kill switch (audited) → gate (hidden: unrecorded) → condition
(audited) → rate limit (audited) → run + job + `automation.run.started`.

## Runtime (`axiom-automation-store-pg`)

* Queue `axiom.automation_jobs`: same design as the M5 queue (SKIP LOCKED leases, attempts at claim,
  lease-checked completion in the effects' transaction, capped backoff, dead letter, idempotent
  enqueue) plus `defer` (waiting without consuming an attempt). Crash = lease expiry; effects and
  completion commit together, so nothing is applied twice.
* Step state machine (`runtime::step_transition`): an action step reaches `succeeded` **only** on
  observing its draft `executed`; an approval step only on a recorded human approval. Waiting
  steps are re-checked on `poll` and woken explicitly by approval decisions.
* Limits: per-workflow concurrency (pending runs wait), runs per hour (throttled), tenant-wide cap
  of 200 running runs, run timeout.
* Failure: a refused dry run, rejected / failed / cancelled draft, rejected or expired approval,
  timeout, or a hidden trigger fails the run — `compensating` if an action already executed, else
  `failed`. Dead-lettered jobs fail the run as `dead_lettered`.
* Compensation chaining: `POST /runs/{id}/compensate` (MFA human, not the owner) applies each
  executed step's M5 compensation newest-first through `exec::apply_compensation`, all or nothing.
* Kill switch (`axiom.automation_kill_switches`, per workflow or `*`): MFA humans only; release
  needs `automation.administer`. While engaged no run starts and no run advances (pending drafts
  still need their human approval; the executor agent's M5 kill switch stops their execution).
* Events: `axiom.action_taken/v1` (`outcomes.action_taken`, the M6 `ActionTakenEvent` type, not a
  copy; outbox row id = payload `event_id`) for every executed (`completed`), failed or cancelled
  action step; `automation.notification` (in-app feed); `automation.run.started|finished`.
* Simulation: same gating and conditions, M5 dry run per action step, approvals assumed, nothing
  written (the API always rolls back); diffs are withheld when the caller cannot see every touched
  object in full; the trigger must be visible to the caller too.

## API (`/api/v1/automation`, problem+json, authz on every route, hidden == missing, audited)

| Method | Path | Who |
|---|---|---|
| GET / POST | `/workflows` | list: Read; create: a human with Create on `workflow` at the definition's labels (owner = author) |
| GET | `/workflows/{id}`, `/workflows/{id}/versions`, `/workflows/{id}/versions/{v}` | Read on the workflow |
| POST | `/workflows/{id}/versions`; PUT `/workflows/{id}/versions/{v}` | the owner (Update) |
| POST | `/workflows/{id}/versions/{v}/submit` | the author |
| POST | `/workflows/{id}/versions/{v}/publish`, `/return` | MFA reviewer, not the author, Approve (+ `automation.certify` bound for publish) |
| POST | `/workflows/{id}/retire` | MFA, Approve |
| POST | `/workflows/{id}/simulate` | Read; trigger visible to caller and workflow |
| POST | `/workflows/{id}/runs` | Create on `workflow_run`; `Idempotency-Key` header; 202 / 200 duplicate / 404 hidden / 409 `workflow_stopped` / 429 |
| GET | `/runs`, `/runs/{id}` | workflow visible and caller is owner, initiator or run reviewer |
| POST | `/runs/{id}/cancel` | owner, initiator or Administer |
| POST | `/runs/{id}/compensate` | MFA reviewer (Approve on `workflow_run`), not the owner |
| GET | `/approvals`; POST `/approvals/{id}/decision` | MFA reviewer, never owner / initiator (`automation.approve` bound) |
| GET | `/notifications` | the recipient |
| PUT | `/workflows/{id}/kill-switch`, `/kill-switch` | MFA, Administer |

Grants: `axiom_automation::policy::automation_grants(author, approver, admin)` (resource types
`workflow`, `workflow_run`, `workflow_approval` — requested from the security owner).

## Tests

* `crates/automation/tests/automation.rs` — definition validation (JSON = YAML, unknown members,
  cycles, allowlist, expressions, limits), expression semantics and limits, gating; proptests
  **AU-P1** (hidden objects never trigger; hidden content never changes a condition — non-
  interference), **AU-P2** (no step success without the governed path), **AU-P3** (idempotent
  re-delivery), **AU-P4** (parser/evaluator total).
* `crates/automation-store-pg/tests/automation_pg.rs` — PostgreSQL 18: AP-001 certification SoD
  (DB-enforced), AP-002 governed path end to end + `action_taken` accepted by the M6 consumer,
  AP-003 hidden objects (marking, workflow ceiling, agent ceiling) + re-delivery, AP-004 approval
  step, AP-005 kill switch, AP-006 crash recovery + dead letter, AP-007 simulation without writes,
  AP-008 compensation chain, AP-009 limits + schedule + outcome breach, AP-010 rejected draft.
* `crates/api/tests/automation_api_e2e.rs` — PostgreSQL 18 + Keycloak HTTP: AE-001..AE-010
  (authn/tenant, create JSON/YAML, SoD publish, hidden == missing, simulate, governed run approved
  by a second MFA user, approval step, kill switch, compensation, audit + events).

## Limitations / follow-ups

* Every action step needs a human approval (M5 has no unapproved-write mode); "pre-approved"
  low-risk automation would be a security-owner policy decision.
* The owner snapshot (roles, clearance, markings, groups) is taken from the author's token when the
  version is created; a later change in the IdP takes effect with the next version.
* Insight triggers are polled (`AutomationWorker::poll_insights`); business-event / outbox
  ingestion is cursor-based with a 2 s settle window, not push.
* The outcome-breach event is a planned M6 interface (`outcomes.outcome_breached`), consumed here
  but not yet produced by M6.
* Cancelling a run leaves its pending M5 drafts to the owner (they are listed as `open_drafts`).
* The broader M7 directive scope (environment discovery, configuration inventory, migration
  planning, reconciliation through connector capabilities) is not in this milestone.
