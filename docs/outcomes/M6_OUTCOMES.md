# Axiom outcome intelligence (M6) — deterministic first

Workstream H. Code: `crates/outcomes` (engine, no I/O), `crates/outcomes-store-pg`
(PostgreSQL), `crates/api/src/outcomes.rs` (HTTP). Migration block H
(`20270107000001_outcomes.sql`). All sample data is synthetic.

Customers define what they want to achieve (an **outcome** bound to a pinned M4 metric
version) instead of picking features. Axiom measures it, links insight -> recommended action ->
action taken -> measured KPI change, and records the value realised in an append-only ledger.

## 1. Security model (read this first)

* **Tenant + principal binding.** Every store call runs in a tenant-bound transaction with the
  authenticated principal bound (`TenantDb::begin_as`). Row-level security (forced) confines
  each statement to one tenant; block-H triggers check that every author column
  (`created_by`, `measured_by`, `reported_by`, `principal_id`) equals the bound principal.
* **Hidden == missing.** Outcome definitions carry markings (a reader must hold all of them);
  observations, recommendations, actions and ledger entries carry markings AND a clearance.
  Anything the caller may not see is answered exactly like something that does not exist:
  `GET /outcomes/{name}` for a hidden outcome, a missing name and another tenant's outcome give
  the identical problem+json 404 (e2e `IO-001`); a recommendation naming an insight the caller
  cannot see is 404 like a made-up id; marking a feed item the caller cannot see is 404.
* **No side channel through derived results.** Progress, attribution, ledger totals and feed
  items are computed per request from the records the reader may see only (property test
  `hidden_inputs_never_change_visible_outcomes`; PostgreSQL test `OP-003`: an observation with
  an extra marking leaves another reader's progress and attribution byte-identical).
* **Measurement goes through M4's single visibility gate.** `measure` calls
  `axiom_intelligence_store_pg::service::evaluate_metric` for the caller (their secure
  snapshot). The stored observation carries the union of the metric result's markings and the
  outcome's markings, and the measurer's clearance: it is shown only to readers entitled to
  everything it was computed from.
* **No write-up.** An author may apply only markings they hold (outcomes, actions).
* **Separation of duties + MFA.** A contract version becomes binding only by one approval, by
  a human other than its author, with MFA; a ledger entry is certified once, by someone other
  than its author, with MFA. Enforced by the application (403 / 409) and again by CHECK
  constraints + triggers against the bound principal (42501), so bypassing the application
  does not help (`OP-004`, `OP-005`).
* **Immutability.** Definitions, observations (database time, no back-dating),
  recommendations and actions are insert-only; contracts change only by the one approval;
  ledger entries change only by the one certification, are immutable afterwards, and are
  corrected by an exact reversal (same currency, label, markings, clearance; at most once;
  never by the entry's author, and with MFA when the entry is certified, application AND
  trigger, `OP-009`). No DELETE / TRUNCATE grant or trigger path exists.
* **Ledger idempotency.** At most ONE live (non-reversed) `contracted` entry per contract
  version (a contract version has exactly one billing period) and ONE live `estimated` entry
  per outcome version (its measurement window). The ledger guard trigger sets
  `slot` (`contracted:<contract>@<version>` / `estimated:<outcome>@<version>`) and `slot_seq`
  (number of earlier entries in the slot, all of which must be reversed, under a per-slot
  advisory lock), and a partial unique index on `(tenant_id, slot, slot_seq)` admits one row per
  generation, also under concurrent inserts; the application answers 409 first. A correction is
  a reversal followed by a new record. A client `idempotency_key` (body or `Idempotency-Key`
  header, unique per author) makes a retried POST return the entry it recorded (200,
  `created: false`); the same key on a different request is 409 (`OP-008`, `IO-004`).
* **No back-dating.** `recorded_at` of an action is set by the server (trigger); `occurred_at`
  must be at most 5 minutes ahead and at most 7 days behind it (`MAX_REPORTING_LAG_SECONDS`;
  application AND database CHECK) and not before the named outcome's measurement window. An
  action naming an outcome must name one the reporter can see (hidden == missing: the same 422
  as an unknown name) and must carry every marking of that outcome; only such attested
  actions count as activities or set the intervention instant (`OP-010`).
* **Activities are not outcomes.** Recording actions never changes an outcome's status; only
  visible KPI observations do (property test `actions_never_change_status`).
* **Bounded reads.** At most 10,000 observations / actions / recommendations / entries are read
  for one outcome; more fails (422) instead of computing over a partial history. The cap counts
  only rows the reader may see: the visibility rule is applied in SQL
  (`markings <@ held AND clearance = ANY(levels)`) before the LIMIT, so a 422 reveals nothing
  about hidden rows.
* **Audit.** Every route appends an allow audit event in the business transaction; refusals
  (authorization, tenant header, separation of duties / MFA) are audited as denials in their
  own transaction (`IO-006`).

## 2. Labels

M4's labels. A measured change between two observations is at best DERIVED (against the
declared baseline it is INFERRED); an attribution (a causal claim) is at best INFERRED, never
FACT; a value assumption is INFERRED. Ledger totals keep three buckets per currency: fact-based
certified, fact-based uncertified, estimated (INFERRED / PREDICTED). Estimates are never added
to a fact-based bucket. Money is an exact decimal with 6 fractional digits (`numeric(38,6)` in
PostgreSQL, decimal strings in JSON; floating-point input is refused); no FX conversion.

## 3. Rules

### Outcome definition (`axiom.outcome/v1`)
Name, title, objective, category, KPI binding (metric name + PINNED version + measure + a value
for every metric dimension, optional `empty_as_zero` for SUM / COUNT), optional control series,
direction (increase / decrease / maintain), unit, declared baseline, target + date (+ tolerance
for maintain), measurement window, owner, subjects, systems, capabilities, constraints, risk
class, acceptance (min observations, evidence required), evidence requirements, value
assumption (labelled INFERRED), attribution window, execution plan, markings. Unknown keys and
floats are refused; 64 KiB cap. The store checks the pin (version exists, measure and
dimensions exist); the database foreign key enforces it again.

### Status (`axiom.outcome_status/v1`)
`verified` (latest in-window KPI observation meets the target, FACT/DERIVED, complete inputs,
enough observations, evidence when required) / `target_met_unverified` / `breached` (target
date passed unmet) / `at_risk` (worse than baseline) / `in_progress` / `not_measured`.

### Attribution (`axiom.attribution/v1`)
Intervention `t0` = earliest completed linked action; before = latest KPI observation in
`[t0 - w, t0)`, after = latest in `(t0, t0 + w]`; measured improvement = signed change;
difference-in-differences when both control points exist; attributed clamped to
`[0, measured]`; completed actions in the window share it equally (truncated); confidence high
(control, all FACT/DERIVED and complete) / medium (before-after, both FACT/DERIVED) / low.

### Ledger
`contracted` = the fee of an APPROVED contract version for its billing period:
`base_fee + improvement x kpi_unit_value x rate` (the share only when the KPI improved), then
`min(cap)` at full precision, then truncation toward zero to the currency's minor unit.
`base_fee` and `cap` must be whole minor units (validated), so the fee is always whole minor
units and never above the cap. The improvement is MEASURED from the reader-visible observations
and attested actions dated INSIDE `billing_period` only (an action or measurement outside the
period never moves the fee, `OP-010`). Both measured points must be EXACT: M4 has no decimal
metric output yet (integer SUM/COUNT come back as JSON integers, AVG and float SUMs as f64), so
an observation records `exact = true` only for a JSON-integer value (or the `empty_as_zero`
zero) and a contracted fee on a floating-point value is refused (422); estimates may use them.
Currency: when the KPI `unit` declares a currency (`EUR`, `EUR_minor`) the contract must be in
that currency and `kpi_unit_value` must be the exact unit conversion (`1` or `10^-exponent`);
any other value, another currency, or an unsupported currency code is refused at contract save
and again at recording (no exchange rate is ever applied). For a non-monetary KPI (`days`,
`count`) `kpi_unit_value` is the agreed price per unit (a commercial term of the contract).
`estimated` = attributed improvement x value assumption (INFERRED); `reversal` = exact
negation. Golden (synthetic): KPI 4,800,000 -> 0 EUR minor units, rate 2 %, 0.01 EUR per unit
-> **960.00 EUR, DERIVED**; estimate at 0.001 EUR per unit -> 4,800.00 EUR, INFERRED.

### Home feed (`axiom.feed_rules/v1`)
`outcome_breached`, `outcome_at_risk` (Signal); M4 insights: risk high (Signal), risk medium
FACT/DERIVED (Signal), risk medium INFERRED/PREDICTED, risk low, opportunity (Noise). Ids are
the stable insight ids (`ins_...`) and `out_` + hash(outcome, version, status). Per-user state
(done / reminded until) lives in `axiom.feed_item_states` behind a restrictive own-principal
policy; a passed reminder re-opens the item. Shape matches `apps/web/src/api/views.ts`
`FeedItem` plus `signal`, `rule`, `label`, `markings`.

## 4. Action-taken event interface (`axiom.action_taken/v1`) — for M5 agents and M7 automation

`{schema, event_id, idempotency_key, action_type, source: agent|automation|human, executed_by,
status: completed|failed|cancelled, occurred_at, outcome?, recommendation_id?, insight_id?,
targets[], evidence[], markings[], approval_ref?}`. Delivered over HTTP
(`POST /api/v1/outcomes/actions`) or as the payload of a contracts `EventEnvelope` with
`event_type = outcomes.action_taken` (`ActionTakenEvent::from_envelope`; `event_id` and
`idempotency_key` must equal the envelope's). Idempotent: an identical replay by the same
reporter returns the stored record (200, `created: false`); reusing the id / key for a
different event is 409 `idempotency_key_reused`. The authenticated reporter is recorded, not
`executed_by`. `outcome` is resolved for the reporter (see "No back-dating" in section 1: it
must be visible, the event must carry its markings, `occurred_at` within the bounds);
`recommendation_id` is not resolved. A redelivery more than 7 days after `occurred_at` is
refused (422) rather than replayed.

## 5. API (`crates/api/src/outcomes.rs`, served under `/api/v1` with `/v1` aliases)

Authorization borrows existing grants until WS A adds outcome resource types (request below).

| Route | Authorization | Audit (allow) |
|---|---|---|
| GET /outcomes | list entity | outcome/list |
| POST /outcomes (JSON) | create object_type | outcome/create (+ spec hash) |
| GET /outcomes/{name}?version=&as_of= | list entity; 404 hidden == missing | outcome/read |
| POST /outcomes/{name}/measure?version= | list entity + create entity | outcome/measure |
| GET /outcomes/{name}/recommendations | list entity | outcome/list_recommendations |
| POST /outcomes/{name}/recommendations | list entity + create entity; insight must be visible | outcome_recommendation/create |
| POST /outcomes/actions | create entity | outcome_action/ingest, ingest_replay |
| GET /outcomes/contracts, /outcomes/contracts/{name} | list entity | outcome_contract/list, read |
| POST /outcomes/contracts | create object_type | outcome_contract/create (+ spec hash) |
| POST /outcomes/contracts/{name}/versions/{v}/approve | approve object_type (MFA admin today); MFA; never the author | outcome_contract/approve |
| GET /outcomes/ledger?outcome=, /outcomes/ledger/totals?outcome= | list entity | value_ledger/list, totals |
| POST /outcomes/ledger/contracted `{contract, version, idempotency_key?}`, /outcomes/ledger/estimated `{outcome, version?, as_of?, idempotency_key?}` (or `Idempotency-Key` header) | list entity + create entity | value_ledger/record_* (`*_replay` on a replay) |
| POST /outcomes/ledger/{id}/certify | approve object_type; MFA; never the author | value_ledger/certify |
| POST /outcomes/ledger/{id}/reverse | list entity + create entity; never the entry's author; MFA for a certified entry | value_ledger/reverse |
| GET /feed?as_of= | list entity | feed/list |
| POST /feed/{id}/done, POST /feed/{id}/remind `{remind_at}` | list entity (own state only) | feed/done, feed/reminded |

Every route rejects a tenant header naming another tenant (403 `tenant_mismatch`, audited).
Errors are RFC 9457 problem+json: `validation_failed` (422, issues as JSON in `detail`),
`not_found`, `forbidden`, `conflict`, `idempotency_key_reused`, `unprocessable` (422: nothing to
record, overflow), `invalid_body` / `invalid_query` / `invalid_id` (400). Outcome names
`actions`, `contracts`, `ledger` are reserved (route segments).

## 6. Tests

* `crates/outcomes/tests/engine.rs` + unit tests: definition validation, status rules,
  golden attribution (before/after and difference-in-differences), property tests
  (attribution never exceeds the measured improvement; actions never change status; hidden
  inputs never change visible outcomes; ledger append-only / certified immutable), golden
  ledger amounts (960.00 EUR, 4,800.00 EUR), feed rules, action-taken interface.
* `crates/outcomes-store-pg/tests/outcomes_pg.rs` (real PostgreSQL 18): OP-001 definitions
  (pin, dimensions, write-up, hidden == missing, forged author / UPDATE 42501), OP-002
  measure -> recommend -> act -> measure with the golden attribution and verified status,
  OP-003 hidden observation without side channel, OP-004 contract SoD / MFA in application and
  database, OP-005 ledger golden + certification + immutability + reversal + totals, OP-006
  feed breach item and per-principal state, OP-007 tenant isolation, OP-008 ledger idempotency
  (replay, duplicate 409, direct duplicate INSERT 23505), OP-009 reversal separation of duties,
  OP-010 back-dating bounds, outcome visibility / markings on ingestion, billing-period basis,
  base fee 1,060.00 EUR, currency and sub-cent cap refusals.
* `crates/api/tests/outcomes_api_e2e.rs` (real PostgreSQL 18 + Keycloak): IO-001..IO-006
  (authz, hidden == missing incl. cross-tenant, golden attribution and the 960.00 EUR contracted
  entry over HTTP, approval refusals, feed state, tenant header, audit trail).

## 7. Known limitations (honest)

* The CI Keycloak realm cannot issue an MFA-bearing token through the direct grant
  (docs/M0_1_ACCEPTANCE.md), so the POSITIVE contract approval and ledger certification are
  proven at the store + database layer with an MFA-bound principal; HTTP proves the refusals.
* Borrowed grants (section 5): only the MFA-bound administrator can approve / certify today.
* Insight ids are stable per (category, subject, formula, as_of): two readers who see different
  parts of the same customer share an id (each sees their own visible content).
* Saving a new version of an outcome / contract name whose newest version is hidden returns a
  generic 409: the name space is definition-level (like M1 type names).
* A contracted entry can be recorded before its billing period ends; it then bills the
  measurement visible at that time and occupies the period's slot until reversed. Record after
  the period closes, or reverse and re-record.
* The 409 for an occupied ledger slot or for a hidden outcome contract version reveals that an
  entry exists for a contract the caller can see (it may carry more markings than the contract).
* Observations carry the measurer's clearance; a reader with a lower clearance does not see
  them (and the outcome reads as not measured for that reader).

## 8. Requests to other owners

* WS A (authorization): resource types `outcome`, `outcome_contract`, `value_ledger`, `feed`
  with verbs list/read/create/approve, and an approver role (MFA, not admin) for contract
  approval and ledger certification, so these routes stop borrowing `entity` / `object_type`.
* WS A (identity / CI realm): an MFA-bearing direct-grant path for e2e so approval /
  certification can be proven positively over HTTP.
* WS G (M5 agents) / WS I (M7 automation): emit `axiom.action_taken/v1` (section 4) through the
  outbox with `event_type = outcomes.action_taken`.
* WS J (frontend): `GET /api/v1/feed` serves the triage feed shape; done / remind routes above.
