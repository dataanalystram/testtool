# M5 — Governed agentic execution and the model gateway

Owner: WS-G. Crates: `axiom-model-gateway`, `axiom-agents`, `axiom-agents-store-pg`; routes in
`crates/api/src/agents.rs`; migration `20270106000001_agents.sql`; Temporal evaluation in
[TEMPORAL_EVALUATION.md](TEMPORAL_EVALUATION.md).

## Principles

* **Agents never authorise themselves.** Every decision is `axiom_authorization::authorize` with
  the `AgentSession` subject: the agent's registry profile ∩ the session purpose (actions,
  markings, classification ceiling) ∩ the human the run acts for (re-checked through
  `on_behalf_of`). The model is never an input to authorization.
* **Every write is a typed M1 ontology action**, proposed as a draft, approved by a DIFFERENT,
  MFA-authenticated human, and executed later under a single-use permit that is issued only when
  the durable approval covers exactly this agent, draft and verb, and is re-validated against the
  current policy.
* **Default deny, least privilege**: an agent's profile lists only `tool:<name>` reads, entity
  reads, `ontology_action:execute` and the object verbs its allowed action types' rules need
  (`executor::required_authz`). Agents can never Export, Administer or ExpandAccess (central deny
  rule + structural rule).
* **External writes stay disabled**: webhook and function-backed actions are refused; notify rules
  only emit outbox events.

## Model gateway (`crates/model-gateway`)

| Concern | Implementation |
|---|---|
| Provider independence | `ModelProvider` trait (chat, completion, embeddings, tool calls); neutral types |
| Adapters | OpenAI, Anthropic, Google Gemini, Azure AI, AWS Bedrock, OpenAI-compatible, customer-hosted as **compile-time stubs** (config + capability discovery; every call returns `provider_disabled`). No endpoint is hard-coded; `credential_ref` is a secret NAME (whitespace refused). No live provider call exists in this build or in CI. |
| Routing | tenant preference order = approved failover; a model must be approved, have the capabilities, be approved for the request's classification, and satisfy residency |
| Data residency | tenant `residency` region set; models outside it are never called |
| Budgets / rate limits | per-tenant daily tokens and cost, per-minute requests; refused before any provider call |
| Redaction | segments above the session clearance or with a marking the session lacks are replaced BEFORE routing/hashing; echoes of withheld text are scrubbed from responses |
| Audit | one `GatewayAuditRecord` per attempt or refusal: SHA-256 of the request actually sent and of the response, token counts, cost, latency, model, region, skipped models. Never text. Persisted to `axiom.agent_model_calls` (append-only). |
| Kill switch | tenant-level `enabled` flag (plus the agent kill switches) |
| Tests | deterministic fake provider (`fake`, test-only); property test GW-P1: no unseen segment is ever sent |

## Agent runtime (`crates/agents`)

* `definition` — purpose, tools, actions, markings ceiling, classification ceiling, model
  preference, budgets (steps, tokens, wall time, proposals), mode (`read_only` |
  `approval_required`; there is no unapproved-write mode). Compiles to `AgentProfile` and
  `AgentPurpose`; published as a catalog AI asset (`agents.<id>`, type `agent`); the built-in
  tools (`agents.tools.*`, type `tool`) and the system prompt (`agents.prompts.system.v1`, type
  `prompt`, hash only) are registered too.
* `tools` — `ontology_search`, `ontology_get` (security-aware reads), `propose_action` (creates a
  proposal; executes nothing). The registry refuses tools with a writing capability or a name that
  could widen access.
* `planner` — model turn → each requested call checked (agent allowlist, central authz with the
  session subject, arguments) → read tools run → output wrapped as labelled untrusted data →
  next turn. Step / token / time / proposal budgets and the kill switch are checked before every
  step.
* `injection` — the decisive defences are structural (data is never instructions, the model can
  only request, no tool writes or widens, a human approves every change, execution re-authorises).
  An indicator scan flags instruction-like tool output on the step record.
* `drafts` — pending_approval → (edit by requester) → approved / changes_requested / rejected
  (reviewer) → executed / failed (worker) → compensated (reviewer).
* `executor` — typed action-rule planning: parameter typing, submission criteria, rule
  resolution (create / modify / create-or-modify / delete object, create / delete link, notify),
  dry-run diff, touched-object versions, compensation (inverse edits, reverse order).
* `eval` — golden tasks (`fixtures/golden_tasks.json`) on the synthetic dataset, scored by
  `evaluate`; the scripted, deliberately gullible model lives in `tests/support/script.rs`.

## Storage, queue and executor (`crates/agents-store-pg`)

| Table | Purpose |
|---|---|
| `agent_definitions` | append-only definition versions + catalog asset link |
| `agent_kill_switches` (+ `_events`) | per agent or tenant-wide (`*`); MFA humans only, release needs `agents.administer` (trigger) |
| `agent_runs`, `agent_run_steps` | runs pinned to a definition version; append-only steps (hashes, flags) |
| `agent_model_calls` | append-only gateway audit (hashes only) |
| `agent_drafts` (+ `_events`) | drafts with diff, touched versions, labels, risk; principal-bound state machine trigger: edits only by the requester, decisions only by an MFA human who is not the requester, execution outcomes only by an agent/service principal, approval needs `approval_ref` |
| `agent_jobs` | durable queue (SKIP LOCKED, leases, retries, dead letter) |

All RLS-forced via `apply_tenant_rls`; no DELETE grant.

The executor (`exec::execute`) runs bound to the AGENT principal and does, in one transaction:
kill switch → session → `check_durable` (approval resolved in PostgreSQL) → `redeem_durable`
(single use across instances) → re-plan against locked rows (stale versions refuse) → per-edit
authorisation → edits → outbox (`agent.action.executed`, `agent.action.notify`) → audit (state
hashes + approval reference) → compensation record → draft `executed` → job completion (lease
checked).

Review-round hardening (PR #15):

* **Link endpoints** resolve only through the session's visible set (classification + markings):
  a hidden endpoint is the same `NotFound` as a missing one, before any type check (no
  type-mismatch oracle). Link writes are authorised on a `relationship` resource carrying both
  endpoints' highest classification and union of markings; the draft labels include every
  referenced object. A `delete_link` that ends no current link is refused (never recorded as
  executed). Deleting an object ends its current links (re-created by the compensation's Revive).
  The executor re-checks the action type against the agent's allowlist.
* **Draft edits** recompute classification, markings, risk class and touched objects from the
  edited parameters and persist them; labels never decrease (also enforced by the draft trigger),
  and every approval field is reset. Reviewer visibility, Approve and Execute use the stored
  (current) labels.
* **Compensation** is applied for the compensating human: every object and link endpoint is
  loaded through that human's security context with its current labels, each inverse edit is
  authorised for that human, object writes are version-checked against the version recorded right
  after the execution (a later edit refuses with `stale`), restored values are validated against
  the current published ontology and stamped with its version, every statement must affect the
  expected rows, and any refusal rolls the whole compensation back (never a partial
  "compensated").
* **Database guards**: an approval pins parameters, diff, touched objects, rationale and labels and
  must reference a live `authz_approvals` row for this agent, Execute, this draft and this approver;
  the requester cannot mark a draft compensated; releasing a kill switch needs the
  `agents.administer` capability, which the API binds only after an Administer decision. The API
  decides MFA and Approve before it opens a transaction carrying the `authz.approve` capability.

## API (`/api/v1/agents`, problem+json, authz on every route, hidden == missing, audited)

| Method | Path | Who |
|---|---|---|
| GET / POST | `/agents` | read: agent users; register: MFA admin (Administer on the tenant policy) |
| GET | `/agents/{agent_id}` | agent users |
| PUT | `/agents/{agent_id}/kill-switch`, `/agents/kill-switch` | Administer on `agent` (MFA) |
| POST | `/agents/{agent_id}/runs` | a human with Create on `agent_run` → 202, plan job queued |
| GET | `/agents/runs/{id}` | requester or reviewer |
| GET | `/agents/drafts`, `/agents/drafts/{id}` | requester (own) or reviewer; others get 404 |
| PUT | `/agents/drafts/{id}` | requester: edit parameters (`version` required), dry run recomputed |
| POST | `/agents/drafts/{id}/decision` | reviewer, MFA, not the requester: `approve` / `reject` / `request_changes` (`version` required) |
| POST | `/agents/drafts/{id}/cancel` | requester |
| POST | `/agents/drafts/{id}/compensate` | reviewer, MFA: apply the compensation record |

Draft JSON carries `draft: {agent, proposed_action, rationale, policy_result, risk_class}` for the
web agent panel (`apps/web/src/triage/AgentPanel.tsx`).

## Tests

* `crates/model-gateway/src/tests.rs` — redaction, response scrubbing, refusal audit, failover,
  routing, budgets, adapter config; proptest GW-P1.
* `crates/agents/tests/runtime.rs` — golden tasks (in-memory synthetic data), kill switch,
  definitions, draft state machine, action planning; proptests AG-P1 (no privilege widening),
  AG-P2 (single-use permits), AG-P3 (injection corpus).
* `crates/agents-store-pg/tests/agents_pg.rs` — PostgreSQL 18: golden tasks on the seeded
  dataset, governed path, DB-level self-approval refusal, replay, approval bound to one draft,
  kill switch (release needs `agents.administer`), crash recovery, stale diff, queue semantics,
  benchmark, link rules (hidden endpoint == missing at dry run and execution, endpoint markings,
  no-op delete_link, allowlist re-check), label recompute on edit, versioned and per-edit
  authorised compensation.
* `crates/api/tests/agents_api_e2e.rs` — PostgreSQL 18 + Keycloak HTTP: registration, runs,
  drafts, edits, request-changes, approval by a second MFA user (and refusal for the requester,
  even with MFA), execution, kill switch, compensation, audit.

## Limitations (M5)

* Hosted provider adapters are stubs; a live adapter is a separate reviewed change.
* Agent profiles live in the in-memory tenant policy (the security owner's durable policy store is
  pending); `registry::profiles` re-seeds them after a restart.
* The human snapshot (roles, clearance, markings, groups) is taken from the token when the run
  starts; execution re-validates the policy, not the identity provider's current state.
* Groups for submission criteria come from token groups (last path segment); no group mapper is
  configured in the dev realm yet.
* Follow-ups from review: gateway budgets and rate limits are in memory per process (limits apply
  per instance; failover attempts do not re-admit the cost estimate); job leases (60 s) have no
  heartbeat, so a long planning run can be reclaimed and model calls repeated (effects still
  commit once because completion checks the lease). The `ontology_action` resource does not carry
  the action type (the allowlist is enforced by the planner and re-checked by the executor).
* MCP server, skill registry, agent memory beyond the existing table, outcome verification and
  continuous adversarial evaluation beyond the golden/proptest corpus are later M5 increments.
