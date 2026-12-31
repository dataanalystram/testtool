# Enterprise architecture research for Axiom

Status: research deliverable, branch `research/enterprise`. Reviewed 2026-12-30.
Scope: directive (2) §3–5 (goals, reference architectures, stack), §10–18 (connectors, Gainsight, other platforms, ontology, discovery, catalog, entity resolution, agents, MCP), §23 (UI).
Reconciled against the owner's own research note *Mother: end-to-end architecture, tech stack and build plan* (28 Dec 2026, "Mother doc" below).

Conventions
- **Fact** = stated in the cited public source, paraphrased. **Assumption** = our architectural inference; never treat as vendor fact.
- All vendor text is paraphrased. No vendor pages, crawl output, transcripts or video files are committed.
- Every source in this file is listed in `RESEARCH_REGISTER.md` with licence, security, performance and limitation notes.

---

## 1. What the three reference vendors actually do

### 1.1 Palantir Foundry Ontology

Facts (palantir.com/docs/foundry, reviewed 2026-12-30)
- The ontology maps datasets and models to **object types, properties, link types and action types**; object type ≈ dataset, object ≈ row, property ≈ column, link type ≈ join. (`/ontology/core-concepts/`)
- **Link types** are a single bidirectional definition with two sides, each with its own API name; a reverse link type is not created. Links between ontologies are not supported. (`/object-link-types/link-types-overview/`)
- Link storage: foreign-key properties back 1:1 and 1:N; **M:N needs a join-table dataset**; object-backed links extend many-to-one. Declared 1:1 cardinality is **not enforced**. (`/object-link-types/create-link-type/`)
- **Action types** are transactional edit definitions (rules + parameters + side effects such as notifications/webhooks). **Submission criteria** combine conditions on current user (IDs, groups, attributes), parameters and execution context (e.g. inside a Scenario) with all/any/none operators and per-root failure messages. Palantir warns against `NOT` conditions on group/marking membership because scoped tokens can make them pass. (`/action-types/overview/`, `/action-types/submission-criteria/`)
- **Object and property security policies** give row-, column- and cell-level read security independent of backing-dataset permissions; read-time only, not propagated to exports; granular policy comparison weight ≤ 10,000; a property may belong to at most one property policy; primary key may not be in a property policy. (`/object-permissioning/object-security-policies/`)
- **Interfaces** are abstract shapes (properties, link constraints, action constraints) with multi-inheritance; searchable interfaces ≤ 90 implementing object types, non-searchable ≤ 5,000. (`/interfaces/interface-overview/`)
- Lifecycle: every resource has a status (active / experimental / deprecated / example; object types can be *promoted*); ontology changes are saved through a review dialog with merge-conflict resolution; global branching produces **ontology proposals** reviewed like pull requests. (`/object-link-types/metadata-statuses/`, `/ontology-manager/save-changes/`, `/ontologies/review-ontology-proposals/`)
- Functions are semver-versioned and immutable once published. (`/functions/functions-versioning/`)
- Agent access (AIP Chatbot Studio): six tool types — action (auto-run **or confirm-first**), object query, function, update app variable, command, request clarification (+ legacy semantic search). (`/chatbot-studio/tools/`)
- Object Set Service limits: in-memory ≤ 100k objects, Search Around leaf limit 10M. (`/ontologies/oss-limitations/`)

### 1.2 Databricks Unity Catalog + Unity Ontology

Facts (docs.databricks.com/aws/en, pages last updated 23 Dec 2026)
- **Unity Ontology** = a shared context layer for agents combining **modeled knowledge** (metric views, domains, Pages, certification, curated Genie Agents) with **learned knowledge** (auto-generated snippets from metric views, dashboards, query history, Power BI). Modeled outranks learned; each snippet has an authority score from source, usage and freshness. Snippets inherit UC permissions of their source asset — except external-source snippets, which are visible to all account users. No CMK support. (`/unity-ontology`)
- Agents outside Databricks use 5 **MCP tools** (`ontology_search`, `ontology_get_asset_info`, `ontology_list_domains`, `ontology_create_page` → draft for human publish, `ontology_submit_feedback`), executing as the calling identity; a read-only MCP policy removes the two write tools. (`/agents/mcp-tools/unity-ontology`)
- **Domains** are governed-tag based, ≤ 5 levels, assets many-to-many; **Pages** are governed concept definitions with owner, synonyms, sources, related assets, draft→publish, certification. (`/uc-semantics/domains`, `/uc-semantics/pages`)
- **Metric view relationships** (Beta) are named, directed, carry declared cardinality, and are **metadata only — not enforced, not used by the optimiser**; ≤ 50 outbound / ≤ 100 inbound per view. (`/uc-semantics/metric-views/relationships`)
- Securables: metastore → catalog → schema → {table, view, metric view, volume, function, model, service (incl. MCP and agent services), secret, feature}; catalog/schema grants inherit to current and future children; metastore grants (except READ METADATA) do not. (`/data-governance/unity-catalog/securable-objects`)
- **ABAC**: governed tags + policies (row filter, column mask, GRANT, DENY-beta, service/guardrail-beta) attached at metastore/catalog/schema/table; DENY beats any grant; tagging is a security boundary. Context attributes can restrict data for agents acting on behalf of a user via OAuth apps. (`/abac/core-concepts`)
- **Lineage**: automatic, column-level where possible, permission-masked nodes; system tables retain 395 days; not preserved across renames; UDF lineage table-level only. (`/data-governance/unity-catalog/data-lineage`)

### 1.3 Atlan
Facts (docs.atlan.com architecture reference; see FINDINGS run 1): single-tenant Kubernetes per customer; metadata store Apache Atlas on Cassandra + Elasticsearch; Temporal replacing Argo for workflows; Keycloak; PostgreSQL; Iceberg/Polaris metadata lakehouse; customer-hosted connector runtime (Temporal worker + Dapr).

### 1.4 Others (brief)
- Celonis: Process Intelligence Graph layers business context over object-centric process data; OCEL 2.0 links events↔objects and objects↔objects with qualifiers.
- Edra (ContextOps): observe → synthesize → govern → deploy loop, measures coverage.
- OpenMetadata, DataHub, OpenLineage, OpenFGA, OPA, Temporal, OpenTelemetry, Iceberg, Arrow, DataFusion: evaluated as components in the register; see `TECH_RADAR_2026.md`.

---

## 2. Principles Axiom takes (assumptions, derived from the facts above)

1. **Ontology = schema + logic + action + security, versioned like code.** Palantir's status + proposal + semver pattern maps to our `ontology_version` / `change_proposal` tables (`ONTOLOGY_MODEL_PROPOSAL.md`).
2. **Two-tier knowledge with explicit precedence.** Databricks' modeled > learned ranking is the clearest public model of what directive §14 calls approved vs inferred. Axiom extends it to four epistemic states: observed, approved, inferred, predicted.
3. **Relationships are declared, typed and sourced; enforcement is our job.** Both vendors declare cardinality without enforcing it. Axiom should enforce what PostgreSQL can enforce cheaply (FK, uniqueness for 1:1, CHECK) and report the rest as data-quality findings.
4. **Permissions are evaluated per call as the end user, never as the agent.** Both vendors execute agent calls as the calling identity; Palantir adds confirm-first actions; Databricks adds read-only MCP policies. Axiom: agent identity is a *constraint on top of* the user, not a substitute (directive §17).
5. **Security policy lives on the semantic object, not only on the source table** (Palantir OSP) — but must also propagate to exports and caches, which Palantir explicitly does not do automatically.
6. **Agents write drafts, humans publish** (Databricks `ontology_create_page`, Palantir proposals). Axiom's `propose_action` / `request_approval` tools follow this.
7. **Single-tenant data plane with a shared control plane** (Atlan; Mother doc's per-customer server). Compatible with directive §9 BYOC.

---

## 3. Reconciliation with the Mother doc (28 Dec 2026)

| Topic | Mother doc | Directive (2) | This research | Status |
|---|---|---|---|---|
| Backend language | TypeScript/Node/Fastify (medium confidence) | Rust/Axum/Tokio/SQLx | Mother's own argument (I/O-bound server) is valid for the April pilot; directive mandates Rust for the platform | **Disagreement — the owner to decide in ADR-001** |
| Job/workflow engine | pg-boss (one maintainer, 5 advisories Dec 2026) | Temporal "when justified" | Temporal Rust SDK GA (Sep 2026) and Atlan's move to Temporal weaken Mother's exclusion; DBOS Rust 0.7 and apalis 1.5 are PG-native alternatives | **Open ADR question** (`TECH_RADAR_2026.md`) |
| Identity | Customer's own Microsoft/Google SSO; Keycloak rejected (9.6 CVE) | Keycloak | Keycloak is the directive; Mother's CVE concern argues for pinned patch levels and a WAF'd admin console, not for exclusion | Disagreement, flag to the owner |
| Graph DB | No Neo4j for April | Neo4j optional, storage-independent graph interface | Agree. Both Palantir (dataset-backed objects + search index) and Databricks (metadata-only relationships) avoid a graph engine as source of truth | **Agreement** |
| Atlan graph | "Removed its graph database in 2026 and moved to Cassandra" | — | Atlan still runs **Apache Atlas** (a graph-shaped metadata model) on Cassandra + ES; storage engine changed, graph modelling did not | **Correction to Mother doc** |
| Canonical schema | 11 shared ideas, schema only grows, mappings separate | §13 canonical entities, preserve vendor props | Compatible; Mother's "never rename/reuse" rule (from Microsoft CDM) adopted | Agreement |
| Agent DB access | Fixed read-only functions, no agent SQL | §18 no unrestricted SQL/Cypher | Agreement; matches Databricks MCP surface | Agreement |
| Approvals | Person decides every recommendation | §17 approval service | Agreement | Agreement |
| RDF/OWL/SHACL | Not used internally; export only | silent | Agree; neither Palantir nor Databricks expose RDF as core | Agreement |
| Model vendor | Claude via Vertex EU, no own abstraction layer | §17 model portability, multiple adapters | Disagreement: directive requires adapters; Mother rejects "a layer of our own" | Flag to the owner |

---

## 4. Gaps and what we could not establish
- Palantir crawl corpus held 187 pages (not 342 as first logged); interfaces, action-type rules and object security policies were read directly from live pages instead.
- Databricks hosted storage for Unity Ontology snippets is not documented publicly.
- Gainsight field-level types for Scorecards, Surveys and Success Plans are not in public docs (see `CONNECTOR_SCHEMA_RESEARCH.md`).
- Several Databricks features we rely on as design references are **Beta** (metric view relationships, DENY policies, identity/context attributes). Treat as moving targets.

## Sources
See `RESEARCH_REGISTER.md` (all URLs, reviewed 2026-12-30).
