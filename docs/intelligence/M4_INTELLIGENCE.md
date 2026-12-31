# Axiom enterprise intelligence (M4) — deterministic first

Workstream F. Code: `crates/intelligence` (engine, no SQL), `crates/intelligence-store-pg`
(PostgreSQL), `crates/api/src/intelligence.rs` (HTTP). Migration block F
(`20270105000001_intelligence_metric_definitions.sql`). All sample data is synthetic.

## 1. Security model (read this first)

* **One visibility gate.** Every calculation reads a `Snapshot` built by `Snapshot::secure`:
  an object is kept only when it is valid at the caller's instant and the ontology's
  `SecurityContext::present` returns a view for it (default-deny `authorize`, AND-markings,
  classification, property / value redaction — the decision every M1 read uses). A link is kept
  only when both endpoints were kept. Raw rows never reach the engine any other way; tests feed
  generated rows through the same gate.
* **Aggregates cannot leak hidden data.** Totals, counts, groups, ratios, rankings, scores,
  explanations and insight ids are functions of the snapshot only. Property test
  `non_interference::hidden_objects_never_change_results` (96 cases) and PostgreSQL test
  `IP-004-aggregates-no-side-channel` show that adding / changing rows the caller cannot see
  changes nothing, byte for byte, while a reader holding the marking does see the change.
* **Withheld is not zero.** A visible object whose needed property is withheld contributes no
  amount and is reported in `incomplete_inputs`; a SUM over no visible value is `null`.
* **Hidden == missing.** `/v1/intelligence/customers/{id}` answers the same 404 for a hidden
  object, a non-customer, another tenant's object and a random id. Answer 5 ("what may I see")
  names object types the caller cannot see at all (definition-level, from type markings) and
  properties withheld on visible objects; it never counts hidden objects.
* **Markings on derived results** are the union of the markings of every object the
  calculation READ and of every visible property / value (M1 `derived_markings`, the same
  propagation M3 uses): not only inputs that fired a signal, but every object examined and
  scored 0 (all active contracts, which feed `days_to_renewal`; every usage record compared, which
  feeds `utilisation_bp`; every ticket and project examined), both endpoints of every non-fact
  link seen, and, for metrics, the objects and link hops a filter examined on rows it excluded.
  Every measure, finding group, metric result and insight carries them.
* **Link assertion levels.** Every structural link the formulas traverse (`contract_with`,
  `invoice_for`, `ticket_for`, `usage_of`, `delivers`, `depends_on`) is checked for its M1
  assertion level. Only `fact` links feed amounts, scores, model features and FACT / DERIVED
  totals. An `inferred` or `predicted` link (or an unknown level) is not followed: it is reported
  in the result's `non_fact_links` as an INFERRED / PREDICTED annotation, kept separate from
  every total. A customer whose only finding is such an annotation appears in `/analysis` with
  zero totals and no affected contract, and does not become an insight or a Q1 answer.
  `ticket_affects` and `risk_on` are themselves INFERRED / PREDICTED findings and never feed an
  amount. Metrics follow `fact` links only unless the definition opts in (section 4).
* **Evidence** references are filtered through M1 `store::secure_evidence`; a cited record the
  caller may not read is dropped as if absent.
* **Bounded reads.** A snapshot reads at most 200,000 candidate objects / links and fails
  (`query_too_large`, 422) beyond that instead of computing over a partial population. As in M1,
  the bound counts the tenant's candidate rows (hidden included), so a caller can learn only that
  more than the bound exist for the requested types.
* **Nothing is cached or stored across callers**; insights are computed per request.
* **Predictions** come only through `model::PredictionModel`; the deployed default `NoModel`
  calls nothing. Model output is labelled PREDICTED, listed separately, never added to amounts
  or scores; model features are computed from the snapshot (no side channel).

## 2. Labels

`FACT` (a source value), `DERIVED` (deterministic formula over facts), `INFERRED` (deterministic
rule whose premise is a judgement, or reached over an inferred link), `PREDICTED` (model). A
result is at best as strong as its weakest input (`Label::weakest`).

## 3. Formulas (version 1)

| Id | Label | Definition |
|---|---|---|
| F-EXP-OVERDUE | DERIVED | per customer and currency: sum of unpaid invoices with days_overdue > 0 on active contracts (invoice -invoice_for-> contract -contract_with-> customer) |
| F-EXP-CVAR | INFERRED | sum of contract_value of active contracts meeting R2 (ends within 120 days and health < 60) or R3 (delivered by an at_risk / delayed project, directly or through depends_on, <= 6 hops) |
| F-REV-CONC | DERIVED | per currency over visible ARR: total, top share = floor(top*10000/total) bp, HHI = floor(sum(arr^2)*10000/total^2) bp; no FX conversion |
| F-RISK-RENEWAL | INFERRED | renewal window 25, health < 60 25, utilisation < 5000 bp 20, open sev1/sev2 15 each (max 30), delivery risk 20; min(100, sum); high >= 60, medium >= 30 |
| F-RISK-MARGIN | INFERRED | overrun % = max(delayed 10, at_risk 5) over contributing projects + 5 with an open sev1; margin at risk = floor(contract_value * % / 100) |
| F-OPP-EXPANSION | INFERRED | utilisation >= 7000 bp, health >= 65, no open sev1/sev2 |

Parameters are documented heuristics, not calibrated estimates; each explanation lists the ones
it used. Money is integer minor units per currency; sums are checked (overflow is an error).
Every explanation carries `formula_id`, `formula_version`, `label`, typed `inputs` (object id,
type, property, value, label), `parameters`, traversed `link_ids` and `evidence`.

Golden numbers on the synthetic dataset (finance reader): overdue November EUR 4,800,000 and
Tango GBP 1,250,000; at risk November EUR 48,000,000 and Foxtrot GBP 9,500,000; EUR concentration
9,375 / 8,828 bp, GBP 5,581 / 5,067 bp; renewal November 100 (high), Foxtrot 50 (medium); margin
at risk EUR 7,200,000; expansion Alfa, Tango; 10 insights. Without the finance marking: no overdue
amounts, Tango not exposed, `invoice` named as not visible.

## 4. Metric definitions (`axiom.metric/v1`)

Modelled on metric views (source, filter, dimensions, measures) with link paths instead of
joins:

```yaml
format: axiom.metric/v1
name: overdue_by_segment
source: invoice
filter: paid = false AND days_overdue > 0
dimensions:
  - {name: currency, expr: currency}
  - {name: segment, expr: contract.customer.segment}
measures:
  - {name: overdue_amount, expr: SUM(amount)}
  - {name: invoices, expr: COUNT()}
```

* Expression language: paths, literals, `= != <> < <= > >=`, `IN (...)`, `IS [NOT] NULL`,
  `AND OR NOT`, parentheses; measures `COUNT() COUNT_DISTINCT SUM AVG MIN MAX`. No functions,
  comments, `;`, or SQL keywords (rejected with a pointer to link paths). Caps: 1,024 characters,
  256 tokens, nesting 32, 16 dimensions, 16 measures, 4 link hops, 64 KiB document.
* Paths resolve against the PUBLISHED ontology: forward / inverse navigation names, to-one links
  only (a to-many hop is rejected: define the metric on that type). Types are checked (SUM / AVG
  numeric, enum literals must be allowed values, booleans not ordered).
* `joins`, `sql`, author-set `certified` and unknown keys are rejected.
* Storage `axiom.metric_definitions` (RLS forced): each save is a new immutable version
  (trigger); certification is one-way, by someone other than the author (CHECK + trigger + app);
  no DELETE / TRUNCATE. Evaluation re-validates against the current published ontology.
* Evaluation runs over the caller's snapshot; rows whose filter needs a withheld value are
  excluded and counted in `incomplete_inputs`.
* Link hops follow `fact` links only. `include_inferred: true` in the definition (explicit,
  versioned, part of the spec hash; omitted when false so existing hashes are unchanged) also
  follows `inferred` links and labels the result INFERRED. `predicted` links are never followed,
  so a prediction never reaches an amount. A hop that skips a non-fact link resolves to null
  and is counted in `non_fact_links_skipped`.

## 5. Insight record (`axiom.insight/v1`) — feeds Outcomes (H) and the Home feed (J)

`{schema, id, kind: risk|opportunity, category, severity: low|medium|high, label, title, summary,
subject {object_id, object_type, name}, amounts {currency: minor}, score?, evidence [{evidence_id,
object_id, object_type}], related_objects, formula_id, formula_version, markings, as_of,
suggested_action?, synthetic}`. `id` = `ins_` + first 32 hex of SHA-256(schema | category |
subject | formula | version | as_of): stable for de-duplication. `suggested_action` names an
ontology action type (today `open_exposure_review` when published); the action layer validates
and authorises it, not this record. Exposure insights show the larger of overdue / at-risk per
currency so overdue invoices on an at-risk contract are never double counted.

## 6. API (`crates/api/src/intelligence.rs`)

| Route | Authorization (consumed from `crates/authorization`) | Audit |
|---|---|---|
| GET /v1/intelligence/formulas | list entity | — (no allow audit for reads of definitions, as for M1 definition reads; denials are audited) |
| GET /v1/intelligence/questions?as_of= | list entity | allow `intelligence/answer_questions` |
| GET /v1/intelligence/analysis?as_of= | list entity | allow `intelligence/compute` |
| GET /v1/intelligence/insights?as_of= | list entity | allow `intelligence/list_insights` |
| GET /v1/intelligence/customers/{id}?as_of= | list entity; 404 hidden == missing | allow `intelligence/explain_customer` |
| GET /v1/intelligence/metrics | list object_type | — |
| POST /v1/intelligence/metrics (YAML body) | create object_type | allow `metric_definition/create` (+ spec hash) |
| GET /v1/intelligence/metrics/{name} | read object_type | — |
| GET /v1/intelligence/metrics/{name}/evaluate?version= | read object_type + list entity | allow `metric_definition/evaluate` |
| POST /v1/intelligence/metrics/{name}/versions/{v}/certify | approve object_type; author refused | allow / deny `metric_definition/certify` |

Every route rejects a tenant header naming another tenant (403 `tenant_mismatch`, audited);
every refusal is audited in its own transaction; computations run in the caller's tenant-bound
transaction. `as_of` sets the business date of the rules; visibility is always evaluated now.

## 7. Tests

* `crates/intelligence/tests/engine.rs`: golden numbers, labels, markings, explanations,
  determinism (reversed input order), insights, the five answers, metric validation (22
  rejection cases incl. SQL, joins, to-many paths, type errors, YAML alias bomb, size cap),
  property tests (non-interference; totals equal sums of visible inputs; random assertion
  levels on every structural link never change FACT / DERIVED totals, scores, features,
  labels or feed amounts), explicit inferred / predicted `invoice_for`, `contract_with`,
  `delivers`, `depends_on`, `usage_of`, `ticket_for` links, markings of a marked out-of-window
  contract and a marked latest usage record, metric markings of filter-excluded rows, and
  metric `include_inferred` opt-in.
* `crates/intelligence/src/metric/expr.rs`: parser accepts the documented forms, rejects SQL.
* `crates/intelligence-store-pg/tests/intelligence_pg.rs` (real PostgreSQL 18): IP-001..005,
  IM-001..004 (golden for three clearances, side channels, evidence, versions, certification
  SoD in app and database, immutability, tenant isolation).
* `crates/api/tests/intelligence_api_e2e.rs` (real PostgreSQL 18 + Keycloak): IA-001..006
  (two users of different clearance, hidden == missing, insights, metrics, certification denial,
  tenant-header mismatch, audit rows).

## 8. Open requests / follow-ups

* WS A (authorization): resource types `metric_definition` and `insight` (and a `certify` /
  `approve` grant for a data-steward role) so metric routes stop borrowing `object_type` grants;
  today certification is possible only for the MFA-bound administrator.
* WS C (ontology): a public `store::secure_scan(types)` returning visible objects in keyset
  pages, so this crate can drop its own raw select (it already applies the same gate).
* WS A (API): when PR #10 lands (`/api/v1`, problem+json) these routes move with the shared
  router and `ApiError`; no route logic changes.
* Model gateway (later workstream): implement `PredictionModel`; keep `NoModel` as default.
