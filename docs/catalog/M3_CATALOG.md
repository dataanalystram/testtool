# M3 — Catalog and governance (workstream E)

The Axiom catalog inventories business data **and** AI infrastructure as one asset graph and
governs it. Crates: `crates/catalog` (storage-independent model and security semantics),
`crates/catalog-store-pg` (PostgreSQL), routes in `crates/api/src/catalog.rs`. Migration
`20270104000001_catalog.sql`.

## Model

| Area | What Axiom stores | Notes |
|---|---|---|
| Sources | `catalog_sources` (name, source system, connector id, classification) | discovered assets point back to their source |
| Assets | `catalog_assets`: database, schema, table, view, column, file, api, dashboard; model, agent, prompt, tool, workflow, evaluation_dataset; process | parent rules (column under table/view/file/api/evaluation set, ...); typed attributes per AI type; credential-like attribute keys refused |
| Versioning | `catalog_asset_versions` (append-only) | canonical snapshot + SHA-256 per real change; identical patches change nothing |
| Ownership | `catalog_owners`: technical owner (one), business owners, stewards | technical owner feeds owner-only policy conditions |
| Certification | draft / certified / deprecated + note + certifier | certified assets rank first in search |
| Tags | free tags + governed tags (`catalog_tag_policies`: allowed values, assigner roles) | Unity-Catalog-style tag policies |
| Classification | labels (built-in `pii`, `financial` = confidential; `pci`, `phi`, `credentials`, `trade_secret` = restricted; tenant labels) | effective classification = max(declared, every label); labels marked `propagate` flow downstream through lineage |
| Markings | own markings + effective markings (own ∪ upstream via lineage) | passed to the central policy as `axiom.markings`; derived data is never visible to someone who could not see its source |
| Glossary | glossary → category (≤ 5 levels) → term; typed relations (synonym, antonym, related, is_a, has_a, preferred_term, replaced_by, see_also, translation, valid_value, classifies); term ↔ asset links | symmetric relations stored once |
| Lineage | `catalog_lineage_edges` at table and column level, optional process asset + transformation text | dependency (upstream) and impact (downstream) analysis |
| Quality | declarative rules (not_null, unique, range, freshness, row_count, pattern; no free SQL) + append-only results with numeric metrics only | summary: passing / failing / critical / never run |
| Access requests | request → approver → time-boxed grant (≤ 90 days) | never self-approved: Rust check + DB trigger bound to the transaction's principal |
| Discovery | consumer of `connector.schema_discovered` events (payload `axiom.catalog.schema_discovered.v1`) | idempotent on `event_id`; complete snapshots soft-remove missing assets; classification hints attach `discovered` labels; never overwrites curated assets |

## Security semantics

* **Tenant isolation**: every table RLS enabled + forced with the restrictive guard
  (`axiom.apply_tenant_rls`), tenant-composite foreign keys, all access through the
  tenant-bound transaction (`TenantDb::begin_as`).
* **Authorisation**: every route takes a bound permit from the central enforcer on the shared
  resource types `catalog_asset` and `access_request`; asset writes are checked against the
  asset itself (effective classification, owner, markings). Catalog curation (glossary, tag
  policies, lineage, quality, sources, discovery) is authorised as catalog-asset curation.
* **Hidden == missing**: a hidden asset answers exactly like a missing id (identical 404 body,
  no audit write on reads, so no timing difference) on every asset route.
* **Lineage masking**: hidden assets are never returned, never expanded and never counted;
  an edge is returned only between visible assets; a hidden process is masked. Property tests
  LM-001..004 prove non-interference (rewiring anything that touches hidden assets cannot
  change the result) and completeness (result = BFS over the visible subgraph).
* **Field redaction**: description, attributes, tags, labels, owners, terms and quality are
  redactable by field rules; search skips hits that matched only on a field the caller may
  not see, and label/tag filters require visibility of those fields.
* **Derived information**: classification labels and markings propagate downstream through
  lineage, so derived assets (reports, models, agents) inherit the protection of their sources.
* **Audit**: every write appends an audit event in the business transaction; every denial is
  recorded in its own transaction.

## Discovery consumer contract (for workstream D)

```
EventEnvelope { event_type: "connector.schema_discovered", aggregate_type: "connector",
                payload_schema: "axiom.catalog.schema_discovered.v1", payload: SchemaDiscoveredV1 }
SchemaDiscoveredV1 { source_name, snapshot_id, complete,
  objects: [{ name, label?, kind?, primary_key[], fingerprint?,
              fields: [{ name, label?, data_type, nullable, custom, references[], classification_hints[] }] }] }
```

Qualified names: `<source>/<object>` (table) and `<source>/<object>/<field>` (column). Limits:
2,000 objects, 1,000 fields per object, 50,000 fields per event. The envelope's tenant must
equal the consuming tenant. HTTP entry point today: `POST /v1/catalog/discovery/events`;
an outbox/queue consumer calls the same `discovery::ingest`.

## API (all under the versioned API root)

`/v1/catalog/sources`, `/assets` (search: `q`, `type`, `domain`, `tag=k[=v]`, `label`,
`certified`, `limit`), `/assets/{id}` (GET/PUT/DELETE), `/assets/{id}/versions`,
`/certification`, `/owners`, `/tags`, `/labels`, `/lineage` (`direction`, `depth`, `level`),
`/impact`, `/quality`, `/quality-rules`, `/access-requests`; `/quality-rules/{id}/results`,
`/tag-policies`, `/labels/{name}`, `/glossaries`, `/glossaries/{id}/categories|terms`,
`/terms/{id}/relations|assets`, `/lineage`, `/lineage/{id}`, `/access-requests`,
`/access-requests/{id}/decision|cancel`, `/discovery/events`.

## Not yet done / follow-ups

* Grants from approved requests are records; compiling them into the central policy
  (delegated grants) is a request to the security workstream.
* A data-steward Keycloak role mapping is requested from the security workstream; tests use
  the ontology-admin role as steward.
* Persona/purpose policies, playbooks (bulk actions), metadata export: later milestones.
