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

Order per occurrence: duplicate → gate (hidden: unrecorded; first, so audit row counts cannot count
hidden events) → kill switch (audited) → owner freshness (audited) → condition (audited) → rate
limit (audited, serialised by a per-workflow advisory lock) → run + job + `automation.run.started`.

Manual starts (`POST /workflows/{id}/runs`) compute **no** data-dependent result in the request:
duplicate (same body → the same run; another body → 409 `idempotency_key_reused`) → kill switch →
owner freshness → rate limit → run created with `condition_deferred`; gating and the condition are
evaluated by the worker on the first advance (condition false → `cancelled`, outcome
`condition_false`). The answer is always `202 {run_id, status: accepted}` (409 kill switch / owner
attestation and 429 rate limit do not depend on data). The run records `starter_view_covers`:
whether the starter's gated view of the trigger covered the workflow principal's
(`gate::covers`). When it did not, a starter who is neither the owner nor a run reviewer sees the run
only as `accepted` with `outcome_withheld` (no status, steps or errors; not selectable by a status
filter) and receives no `initiator` notification.

## Separation of duties and owner authority

* **Write path.** Action steps are M5 drafts requested by the owner (M5 refuses the requester). The
  M7 migration adds `axiom.automation_draft_sod_guard` on `axiom.agent_drafts`: for a draft referenced
  by a run step, neither the run's starter nor the workflow owner can approve / reject / request
  changes (42501), and the draft can never be edited (version stays 1). The M5 decision route
  refuses the same principals before any write (`draft_decision_excluded`, 403 audited). Approval
  steps exclude owner and starter as before.
* **Step evidence.** `axiom.automation_step_guard`: an action step becomes `succeeded` only when its
  draft is `executed` at version 1; an approval step only when its approval is `approved`; a step is
  `compensated` only by an MFA human after its draft was compensated.
* **Run starter.** `automation_run_guard` binds `started_by` on INSERT: a human starts only as
  themselves; `trigger:<kind>` runs only by a service principal. Pending approvals expire only by the
  system and are cancelled only by the system, the owner, the starter, or an MFA human with
  `automation.administer` (bound by the cancel route for administrators).
* **Owner freshness.** The owner part of a run's principal is the intersection of the version's
  snapshot and the owner's latest **attestation** (`axiom.automation_owner_attestations`): first
  written from the creating token, refreshed only by the owner with MFA
  (`POST /workflows/{id}/attest`, DB-enforced). An attestation older than **24 h**
  (`OWNER_ATTESTATION_MAX_AGE_HOURS`, the M5 session bound) or followed by a session revocation of the
  owner (`axiom.session_revocations_since`) is not fresh: triggers start no run (`trigger_suppressed`,
  audited), manual starts are 409 `owner_attestation_required`, simulation is 409, and the worker
  pauses in-flight runs (`outcome = paused:owner_attestation_expired | paused:owner_session_revoked`,
  audited) until the owner re-attests; a run that stays paused fails at its run timeout. An owner who
  lost grants re-attests with fewer rights (intersection), so the executor refuses steps that need
  them; an owner who can no longer read the workflow cannot re-attest. `GET /workflows/{id}` shows
  `owner_attestation {attested_at, expires_at, fresh}`.

## Runtime (`axiom-automation-store-pg`)

* Queue `axiom.automation_jobs`: same design as the M5 queue (SKIP LOCKED leases, attempts at claim,
  lease-checked completion in the effects' transaction, capped backoff, dead letter, idempotent
  enqueue) plus `defer` (waiting without consuming an attempt). Crash = lease expiry; effects and
  completion commit together, so nothing is applied twice.
* Step state machine (`runtime::step_transition`): an action step reaches `succeeded` **only** on
  observing its draft `executed`; an approval step only on a recorded human approval. Waiting
  steps are re-checked on `poll` and woken explicitly by approval decisions.
* Limits: per-workflow concurrency (pending runs wait), runs per hour (throttled), tenant-wide cap
  of 200 running runs, run timeout. Admission (pending → running) takes a per-tenant advisory lock
  in the same transaction that marks the run running, so the count-then-act checks cannot race.
* The kill switch is checked before each advance and again before **every** step inside the
  advancing transaction.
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
  action step; `automation.notification` (in-app feed); `automation.run.started|finished`. Run and
  notification events carry the workflow's `classification` and `markings`.
* Simulation: same gating and conditions, M5 dry run per action step, approvals assumed, nothing
  written (the API always rolls back). Results are computed over the workflow principal's view, so:
  the trigger must be visible to the caller (else 404); unless the caller's gated scope covers the
  principal's, the answer is only `result: withheld` (no condition / branch outcome, steps, refusal
  reason or labels — also when the principal cannot see the trigger); an action step is reported
  only when every object its parameters reference and its dry run touches is fully visible to the
  caller, else it is `withheld` and the simulation stops. Every simulation is logged
  (`axiom.automation_simulations`), audited (`simulate`), and limited to 30 per principal per hour
  (429).

## API (`/api/v1/automation`, problem+json, authz on every route, hidden == missing, audited)

| Method | Path | Who |
|---|---|---|
| GET / POST | `/workflows` | list: Read; create: a human with Create on `workflow` at the definition's labels (owner = author) |
| GET | `/workflows/{id}`, `/workflows/{id}/versions`, `/workflows/{id}/versions/{v}` | Read on the workflow |
| POST | `/workflows/{id}/versions`; PUT `/workflows/{id}/versions/{v}` | the owner (Update) |
| POST | `/workflows/{id}/versions/{v}/submit` | the author |
| POST | `/workflows/{id}/versions/{v}/publish`, `/return` | MFA reviewer, not the author, Approve (+ `automation.certify` bound for publish) |
| POST | `/workflows/{id}/retire` | MFA, Approve |
| POST | `/workflows/{id}/simulate` | Read; trigger visible to the caller; results withheld unless the caller's view covers the principal's; logged, audited, 30/h per principal |
| POST | `/workflows/{id}/runs` | Create on `workflow_run`; `Idempotency-Key` header; always 202 `accepted` (same key + same body = same run) / 404 input hidden from the caller / 409 `workflow_stopped`, `owner_attestation_required`, `idempotency_key_reused` / 429 |
| POST | `/workflows/{id}/attest` | the owner, MFA (refreshes the owner attestation) |
| GET | `/runs`, `/runs/{id}` | workflow visible and caller is owner, initiator or run reviewer (outcome withheld from an initiator whose view did not cover the principal's) |
| POST | `/runs/{id}/cancel` | owner, initiator or MFA Administer |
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
  AP-008 compensation chain, AP-009 limits + schedule + outcome breach, AP-010 rejected draft,
  AP-011 starter never decides their run's draft + step evidence + starter binding + approval
  cancel rights, AP-012 a reader with a redacted field cannot tell workflows apart (simulate,
  uniform manual start, coverage recorded, Idempotency-Key reuse), AP-013 owner attestation max age
  and owner session revocation (no start, in-flight pause, MFA re-attestation resumes).
* `crates/api/tests/automation_api_e2e.rs` — PostgreSQL 18 + Keycloak HTTP: AE-001..AE-013
  (authn/tenant, create JSON/YAML, SoD publish, hidden == missing, simulate, governed run approved
  by a second MFA user, approval step, kill switch, compensation, audit + events, starter cannot
  decide the draft, no inference of a redacted field through simulate / start / run views + key
  reuse + simulation rate limit, owner attestation max age and revocation).

## Limitations / follow-ups

* Every action step needs a human approval (M5 has no unapproved-write mode); "pre-approved"
  low-risk automation would be a security-owner policy decision.
* Owner offboarding is detected only through attestation age (24 h) and session revocations; there is
  no durable "principal disabled / offboarded" signal yet (requested from the security owner). A
  revocation PAUSES runs (a normal logout also does, fail-safe) rather than failing them; with a
  durable offboarding signal, runs of an offboarded owner should fail terminally.
* `starter_view_covers` is computed once, at start, from the views at that moment.
* Insight triggers are polled (`AutomationWorker::poll_insights`); business-event / outbox
  ingestion is cursor-based with a 2 s settle window, not push.
* The outcome-breach event is a planned M6 interface (`outcomes.outcome_breached`), consumed here
  but not yet produced by M6.
* Cancelling a run leaves its pending M5 drafts to the owner (they are listed as `open_drafts`).
* The broader M7 directive scope (environment discovery, configuration inventory, migration
  planning, reconciliation through connector capabilities) is not in this milestone.
