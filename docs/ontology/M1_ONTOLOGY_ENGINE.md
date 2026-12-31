# Axiom ontology engine (M1)

Storage-independent core in `crates/ontology`, PostgreSQL implementation in
`crates/ontology-store-pg`, HTTP routes in `crates/api/src/ontology.rs` (behind the authenticate
layer). All sample data is synthetic.

## Model (`axiom.ontology/v1`)
- Object types, properties (classification, **markings**, `multi_valued` + `reducer`), shared
  properties, interfaces, link types (cardinality, assertion levels fact / inferred / predicted,
  **forward / inverse names**, **backing**), action types (**typed rules**, **submission
  criteria**), function contracts, business event types. `metrics` is reserved (must be empty).
- Data types: string, integer, decimal, boolean, date, timestamp, money, enum, **object_ref**,
  **struct** (flat, optional `main_field`).
- Draft -> published -> superseded versions; published versions are immutable (DB trigger);
  change-impact analysis between versions (dependencies include action rules and link backings).

## Validation highlights
- Action rules: a `function` rule must be alone; no edit after delete; no modify / link before the
  rule that creates an alias; no double create; every reference, property, link end and value
  source must exist and fit. `modifies` is derived from the rules (a declared value must match;
  the canonical form fills it).
- Many-to-many link types need a backing (`relationships` or a helper `object`); a foreign key
  must live on the "many" side; navigation names are unique per type and never shadow a property.
- Multi-valued values are lists of sourced values (`value, source_system, source_ref,
  recorded_at, assertion, approved_by, authority, markings`); reducers are deterministic and pick
  facts first, then inferred, never predicted.

## Security semantics (every read)
- Hidden = indistinguishable from missing (get, graph, path, events, sources, evidence).
- Traversal: depth <= 6, node cap <= 10,000, hidden objects never added nor expanded, edges only
  between visible endpoints, truncation computed over visible nodes only.
- Search matches visible (post-redaction) values only; LIKE metacharacters are literal.
- Counts are exact (keyset scan); a scan beyond 200,000 candidates fails (`TooLarge`) instead of
  returning a partial total. Accepted signal: the cap counts SQL prefilter candidates of the
  caller's own tenant, hidden ones included, so a caller can learn only that more than 200,000
  candidate rows match a type / text filter. It bounds work done before visibility is decided;
  counting visible rows only would make that work unbounded.
- Graph hops load at most 20,000 links each (`MAX_LINKS_PER_HOP`, hidden included, same kind
  of resource bound); a denser hub fails with `TooLarge` (422 `query_too_large`).
- Evidence (`GET /v1/evidence/{id}`) is returned only when the caller may see the evidence AND
  at least one object, event subject or link (both endpoints) citing it is visible; otherwise
  404, identical to a missing id. Evidence is decided with the `entity` read grants until the
  authorization owner adds an `evidence` resource type (request below).
- Markings: AND at object, property and value level. Derived outputs inherit the union of the
  markings of what the reader saw; removal needs `expand_access` on the marking plus a second
  approver. Scoped (agent) sessions see with user markings intersected with purpose markings.
- Event payload fields are withheld unless declared with a classification within the reader's
  clearance (no definition = all withheld).

## Storage (block C migrations)
- `20270102000001_ontology_engine.sql`: versions, evidence, entity source ids, relationship
  assertion / confidence / evidence / validity.
- `20270102000002_ontology_history_events.sql`: `entity_history` (trigger-captured, append-only,
  transaction-time reads), `business_events` (append-only, idempotent on source key, tenant
  composite FKs), one CURRENT relationship per (type, source, target) + validity check.
  All tables RLS enabled + forced via `axiom.apply_tenant_rls`.

## API write paths
- `POST /v1/ontology/drafts`: needs `create object_type`; body limit 1 MiB + envelope; parsed by
  the strict import path (`io::import`: unknown fields rejected, element caps, validation); a
  bare definition is wrapped in the `axiom.ontology/v1` envelope. Audited (`create_draft`).
  Concurrent drafts racing for a version number get 409 `conflict`, never 500.
- `POST .../versions/{v}/publish`: needs `update object_type`; audited.
- `POST /v1/demo/synthetic-dataset`: mounted ONLY for local deployment profiles
  (`AppState::with_profile`; staging, production, BYOC and an unset profile do not have the
  route). Needs `update object_type` (same as publish) plus `create entity`. Returns 409 when a
  published ontology other than the demo one exists (nothing written). Every write is audited:
  draft + publish of the demo version, each evidence record, object and link.
- Retention: `business_events` reference entities and evidence `ON DELETE RESTRICT`; deleting a
  referenced row is a 409 `conflict`. Retire an entity by closing its validity instead.

## Import / export
- Strict, size-capped JSON / YAML; canonical hash; optional `meta` block outside the hash.
- Partial export of selected types plus closure; any import becomes a change proposal with its
  impact (never applied directly); JSON Schema generated from the Rust types (`io::json_schema`).

## Benchmark (CI, shared runner)
10,000 objects / 100,000 links: load 3.4 s, exact counts 108 ms, depth-6 secure traversal
139 ms (661 visible nodes, 5,520 edges, not truncated). Evidence id `OM-005`.

## Open requests to other owners
- WS A (authorization): an `evidence` resource type in the default policy (read/list for the
  roles that read entities, same classification ceilings), so evidence reads stop borrowing the
  `entity` grants (PR #7 review item 7); the ontology code switches its resource type once it lands.
- WS A (API): RFC 7807 `application/problem+json` error bodies across the API (review item 9);
  the ontology routes use the shared `ApiError` and follow whatever the core API adopts.
- WS A (authorization): a first-class `expand_access` verb (today evaluated as `approve` on
  resource type `marking`); a scoped-session primitive on the principal; field obligations for
  property / value markings if the policy language should own them.
- INT (contracts v0.2): money, markings, assertion levels, struct / multi-valued types, link
  names + backing, action rules and criteria, event types.
