# M7b — Environment discovery, reconciliation and dry-run migration planning

Owner: WS-I (I-b). Crates: `axiom-reconcile` (pure core), `axiom-reconcile-store-pg` (PostgreSQL);
routes in `crates/api/src/reconcile.rs` under `/api/v1/reconcile`; migration
`20270108100001_reconcile.sql` (block I-b 20270108100000–20270108199999).

## Principles

* **Read-only towards every connected system.** Discovery calls only `discover_objects` and
  `describe_object` of the M2 `Connector` contract (metadata; no records). `axiom-connector-sdk`
  is never built with `write-capability`, so the connector write path does not exist in M7b builds
  (test RC-005 asserts `WriteGate::compiled() == false`).
* **No new write path into Axiom data.** A reconciliation fix is an **M5 draft** for a registered
  executor agent acting for the requesting person, dry-run by the M5 governed executor, approved
  by a **different MFA human** through `/api/v1/agents/drafts/{id}/decision`, executed by the M5
  worker. Migration plans are dry runs; there is no execution code.
* **Hidden == missing, and no count leak.** Records are always read as the caller may see them.
  A record the caller cannot see is treated exactly as if it did not exist; rules, runs, findings,
  sources and plans the caller may not see answer the same 404 as missing ones.
* **Default deny, problem+json, audit everything** (allowed operations in the business
  transaction; denials in their own transaction).

## Reconciliation — `axiom.reconcile/v1`

```yaml
schema: axiom.reconcile/v1
id: contract_totals
name: CRM contract totals vs billing
object_type: service_contract          # both sides are records of ONE ontology type
left:  {source_system: crm, label: CRM}            # axiom.entities.external_source
right: {source_system: billing, label: Billing, markings: [finance], classification: confidential}
keys:                                  # deterministic matching (1-8 pairs)
  - {left: contract_no, right: contract_no, normalize: trim_lower}   # exact | trim | trim_lower
compare:                               # up to 64
  - {left: total, right: total, how: {kind: number, abs_tolerance: 0.05, rel_tolerance: 0}}
  - {left: currency, right: currency, how: {kind: text, case_insensitive: true, trim: false}}
  - {left: status, right: status, how: {kind: exact}}
fix:                                   # optional; proposals become M5 drafts
  executor_agent: recon-fixer
  action_type: set_contract_total
  parameters: {contract: {$ref: left.id}, new_total: {$ref: right.properties.total}, reason: billing is authoritative}
```

Validation (`ReconcileRule::validate`): unknown members refused; ids, source systems (two
different ones), markings, property names; tolerances finite, `abs ≥ 0`, `0 ≤ rel ≤ 1`; with the
published ontology: the object type and every property exist, numeric comparisons use numeric
properties, the fix action exists; `$ref` paths are closed (`left.id`, `right.id`, `key`,
`left.properties.<p>`, `right.properties.<p>`).

### Engine (`axiom_reconcile::engine::reconcile`)

Deterministic and order-independent (BTreeMap grouping; records ordered by entity id):

| Finding | When |
|---|---|
| `missing_key` | a record lacks a key value |
| `duplicate_key` | a key is held by more than one record on a side (never compared: ambiguous) |
| `missing_in_left` / `missing_in_right` | a key exists on one side only |
| `field_mismatch` | both sides, one or more comparisons differ beyond the tolerance (both values, numeric delta) |

Every finding is labelled **FACT** (stored values compared, nothing inferred), carries evidence
from each record it names (entity id, source id, the key and differing values), the **union** of
both sides' declared markings and the records' markings, and the **highest** classification.
Finding ids are a hash of (rule, key, kind, entities).

### Who sees what

* **Authors** need `reconcile_rule:create` and must be able to read entities at the rule's
  classification **with every side marking** (they cannot define a comparison over data they
  lack; denial audited).
* **Rules** are visible only to principals who can see **both sides** (rule labels = union of the
  sides; entity read at that level). Otherwise 404.
* **A run** (`POST /rules/{id}/runs`) evaluates over the records **the caller** may see (hidden
  records absent, redacted properties absent) and stores the result with the list of records it
  compared. Consequence (by design): when one side's record is hidden from the caller, the other
  side's record appears as `missing_in_*` — exactly what the caller would see if the hidden record
  did not exist; nothing in the response or counts depends on hidden data (property test RC-P1,
  PG RP-002, HTTP RE-005).
* **A stored run** is shown to its starter, and to another reader only when that reader can see
  **every** record the run compared with none of the rule's fields redacted
  (`records::covers`); otherwise the same 404 as a missing run, never a partial view or counts.
  (Residual: the 404/200 difference for a reader is one bit about whether the run compared
  something the reader cannot see — the same accepted pattern as M7 `simulate` → `withheld`.)
* **Fix proposals** need a visible finding, a human, `reconcile_run:create`, the executor agent's
  allowlist and the M5 dry run; one draft per (finding, person), repeated calls return it.

## Discovery

* `POST /discovery/sources` `{name, connector_id, interval_seconds (300..604800), classification?, markings?}`
  (humans; identity and labels immutable afterwards, DB-enforced); `PUT /discovery/sources/{name}`
  `{enabled?, interval_seconds?}`.
* `DiscoveryRunner::tick(tenant, max)` (service principal): claims due sources
  (`FOR UPDATE SKIP LOCKED`, pushes `next_due_at` first, so a crash retries at the next slot), asks
  the host's `ConnectorProvider` for the M2 connector (connector id must match), inventories it
  read-only, then in one transaction: no change of fingerprint → `unchanged`; else a metadata-only
  snapshot (`baseline` the first time), drift rows against the previous snapshot (object added /
  removed / changed with the M2 `detect_drift` field detail; breaking = removed object or field,
  type or key change), `connector.schema.drift_detected` outbox events (references only), the
  catalog's `connector.schema_discovered` event (payload `axiom.catalog.schema_discovered.v1`,
  `complete: true`; a schema over the 64 KiB outbox cap travels as `discovery.snapshot_recorded`
  by reference) and, when a catalog source of the same name is registered, the M3 catalog ingest
  (idempotent on the event id).
* `GET /discovery/sources/{name}/drift` and `GET /discovery/feed`: drift as FACT items in the Home
  feed item shape (`id = drift_<uuid>`, `signal = breaking`). Merging them into `/api/v1/feed` is a
  request to the outcomes owner.
* Hosts wire real connectors (with their secret references) into a `ConnectorProvider`; the API
  process does not run discovery.

## Migration planning (dry run only)

`POST /migrations/plans` `{source, spec, rows}` with an `axiom.migration/v1` spec:

```yaml
schema: axiom.migration/v1
id: crm_to_ontology
source_system: crm                     # a discovery source with a snapshot
mappings:
  - name: contracts
    source_object: Contract            # must exist in the latest snapshot
    target_object_type: service_contract
    key: {source: Number, target: contract_no}
    fields:
      - {source: Amount, target: total, transform: to_decimal}
      - {source: Signed, target: signed_on, transform: to_date}
      - {source: AccountId, target: account, transform: {lookup: accounts}}   # dependency edge
      - {target: tier, transform: {constant: silver}}
```

Transforms: `copy trim lower upper to_integer to_decimal to_boolean to_date {constant} {lookup}`.
Validation: fields exist in the snapshot, properties exist, types are compatible, required
properties mapped, lookups point at mappings producing the referenced type; mappings are ordered
by lookup dependencies (cycles refused). The dry run diffs each row against the records **the
planner** may see (`create` / `update` with from→to / `unchanged` / `error`), resolves lookups to
existing ids or `planned:<mapping>:<key>`, and reports data quality per mapping and field (null or
missing, conversion failures, duplicate and missing keys, unresolved lookups, enum violations).
Plans are stored append-only and readable only by their author (the diff holds values as the
author saw them). **Execution is not implemented**: every report says
`not_available: dry-run only; target-system writes are compiled out (connector write gate off)`.
A hidden existing record with the same key shows as `create` (hidden == missing); a future executor
would have to resolve that under its own authority and approvals.

## Authorization resource types (borrowed grants)

`reconcile_rule` (Read/List/Create/Execute), `reconcile_run` (Read/List/Create = propose fix),
`discovery_source` (Read/List/Create/Update), `migration_plan` (Read/List/Create);
`axiom_reconcile::policy::reconcile_grants(author_role, reader_role)` until the security owner
adds them to `axiom_authorization::resource_types`.

## Tables (all RLS forced, no DELETE grant)

`reconcile_rules` (append-only versions), `reconcile_runs`, `reconcile_findings` (append-only),
`reconcile_fix_proposals` (→ `agent_drafts`), `discovery_sources` (identity/labels immutable),
`discovery_snapshots`, `discovery_drift`, `migration_plans` (append-only). Author / starter /
requester / taker columns must equal the transaction's bound principal (`reconcile_actor_guard`;
humans where a person decides).

## Tests

* Core (`crates/reconcile/tests/reconcile.rs`): RC-001 golden CRM-vs-billing findings, RC-002
  duplicate and missing keys, RC-003 fix parameters only from evidence, RC-P1 hidden records never
  affect a reader's findings / ids / counts, RC-P2 order-independent deterministic matching, RC-P3
  markings union, RC-004 discovery uses only metadata calls + drift, RC-005 write capability
  compiled out, RC-006/007 migration validation, ordering, dry-run diff and quality.
* PostgreSQL (`crates/reconcile-store-pg/tests/reconcile_pg.rs`): RP-001..007.
* HTTP + Keycloak (`crates/api/tests/reconcile_api_e2e.rs`): RE-001..009.
