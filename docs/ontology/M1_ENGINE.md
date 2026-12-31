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
  returning a partial total.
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

## Import / export
- Strict, size-capped JSON / YAML; canonical hash; optional `meta` block outside the hash.
- Partial export of selected types plus closure; any import becomes a change proposal with its
  impact (never applied directly); JSON Schema generated from the Rust types (`io::json_schema`).

## Benchmark (CI, shared runner)
10,000 objects / 100,000 links: load 3.4 s, exact counts 108 ms, depth-6 secure traversal
139 ms (661 visible nodes, 5,520 edges, not truncated). Evidence id `OM-005`.

## Open requests to other owners
- WS A (authorization): a first-class `expand_access` verb (today evaluated as `approve` on
  resource type `marking`); a scoped-session primitive on the principal; field obligations for
  property / value markings if the policy language should own them.
- INT (contracts v0.2): money, markings, assertion levels, struct / multi-valued types, link
  names + backing, action rules and criteria, event types.
