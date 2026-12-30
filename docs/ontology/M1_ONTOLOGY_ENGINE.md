# M1 — Axiom ontology engine (implemented, pending M1 review)

Code: `crates/ontology` (Rust), `migrations/20261231000007_ontology_engine.sql` (PostgreSQL),
API: `crates/api/src/ontology_routes.rs`, UI: `apps/web`. Design input: the enterprise ontology
research on main (`docs/research/…`, connector manifests in `schemas/connectors/manifests/`).

| Capability | Where |
|---|---|
| Object type registry, property definitions, shared properties, interfaces | `model.rs` (`ObjectType`, `PropertyDef`, `Interface`), stored as a versioned technology-neutral JSON definition |
| Typed relationship definitions with cardinality (1:1, 1:n, n:1, n:m) and allowed assertion levels | `model.rs::LinkType`; enforced in `store::link` (endpoint types, cardinality with row locks, confidence for inferred/predicted) |
| Object and relationship instances | `axiom.entities`, `axiom.relationships` (M0 tables extended) |
| Schema validation (definitions and instances) | `validate.rs` |
| Stable ids + source-system ids | entity UUIDv7 + `axiom.entity_sources` (many source ids per entity, e.g. Salesforce Account + HubSpot company) |
| Versioning, draft/published | `axiom.ontology_versions`; trigger makes published/superseded immutable; one published version per tenant; definition SHA-256 checked on read |
| Provenance | `entities.provenance` (source, evidence id, ontology version, time); `relationships.provenance` (method, rule) |
| Temporal validity | `valid_from` / `valid_to` on entities and relationships; reads return current rows only |
| Classification and markings (resource permissions) | object-type default classification + markings, property-level classification; evaluated by `SecurityContext` using the central default-deny `authorize` |
| Action type definitions, function contracts | `ActionType` (target, modifies, approval, side effects), `FunctionContract` (inputs, output, reads, traverses, deterministic) |
| Dependency tracking, change impact analysis | `impact.rs` (`dependencies`, `dependents_of`, `impact` with breaking-change rules); API `GET /v1/ontology/versions/{v}/impact` |
| Security-aware graph queries | `store::secure_get/secure_search/secure_counts/secure_neighbors/secure_sources/secure_evidence`; raw reads are private; traversal filters at every hop; counts and search totals count visible objects only |

Business definitions are independent of PostgreSQL: the definition is a JSON document validated in
Rust; only `store.rs` knows SQL. Neo4j is not used (ADR-010).

## First use case (synthetic, multi-system)
`usecase.rs`: organisations, customers, contacts, contracts, invoices, opportunities, projects,
product usage, support tickets, risks across Salesforce / HubSpot / Gainsight (mappings per the
manifests) plus billing, delivery, support-desk and telemetry systems. Deterministic rules R1
(overdue = fact), R2 (renewal + health = inferred), R3 (delivery risk incl. transitive project
dependencies = inferred); predictions reported separately with confidence, never summed.
API `GET /v1/usecases/customer-exposure` answers: which customers have financial exposure, which
contracts are affected, which projects/dependencies contribute, which evidence supports it
(evidence ids → `GET /v1/evidence/{id}`), and what the caller is not authorised to see
(`not_visible_types`, `redacted_properties`) — computed only over the caller's visible objects.

## Known limits (M1)
- Secure reads scan up to 5,000 candidate rows and filter in Rust; pushing marking/classification
  predicates into SQL and pagination are next steps before large tenants.
- Action types and functions are defined and dependency-tracked; executing actions (with approval
  binding) is M2+ scope and not implemented.
- Evidence excerpts are synthetic; real connectors are M2 (not started, per directive).
