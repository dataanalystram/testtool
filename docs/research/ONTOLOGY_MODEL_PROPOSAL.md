# Ontology model proposal for Axiom

Status: proposal for review by the owner. Reviewed sources 2026-12-30. Directive (2) §5 (Neo4j decision), §13 (ontology engine), §14 (discovery), §16 (entity resolution), §18 (agent tools).

**Did we read Palantir and Databricks carefully?** Yes, for the concepts below. Palantir: 187 locally crawled Foundry pages (object/link/property/value types, functions, action parameters, statuses, branching, OSS limits) plus live reads of interfaces, action types, submission criteria, object security policies and agent tools. Databricks: the core Unity Ontology pages (overview, Ontology Manager, MCP tools, external knowledge sources) plus UC semantics (domains, Pages, metric views, relationships, manage), certification, securable objects, ABAC core concepts and lineage. All pages say "last updated 23 Dec 2026". What we did **not** read: Palantir Ontology roles page and action *rules* page in full; Databricks metric-view YAML reference, ABAC quotas page, Unity Search, Workday people source and the Power BI connector subpage. Cells that depend on those say "not verified".

---

## 1. Citation keys (all reviewed 2026-12-30)

Palantir — prefix `https://www.palantir.com/docs/foundry/`
P1 `ontology/core-concepts/` · P2 `object-link-types/object-types-overview/` · P3 `object-link-types/properties-overview/` · P4 `object-link-types/shared-property-overview/` · P5 `object-link-types/link-types-overview/` · P6 `object-link-types/create-link-type/` · P7 `interfaces/interface-overview/` · P8 `action-types/overview/` · P9 `action-types/submission-criteria/` · P10 `functions/functions-versioning/` · P11 `functions/function-interfaces/` · P12 `object-permissioning/object-security-policies/` · P13 `object-link-types/mandatory-control-properties/` · P14 `object-link-types/metadata-statuses/` · P15 `ontology-manager/save-changes/` · P16 `ontologies/branching-ontology/` + `ontologies/review-ontology-proposals/` · P17 `object-link-types/value-types-overview/`, `value-types-versions/`, `value-types-permissions/` · P18 `object-link-types/required-properties/` · P19 `object-link-types/derived-properties/` · P20 `ontologies/oss-limitations/` · P21 `chatbot-studio/tools/` (redirected from `agent-studio/tools/`) · P22 `action-types/dropdown-security/`

Databricks — prefix `https://docs.databricks.com/aws/en/`
D1 `unity-ontology` · D2 `unity-ontology/ontology-manager` · D3 `agents/mcp-tools/unity-ontology` · D4 `unity-ontology/external-knowledge-sources/` · D5 `uc-semantics/` · D6 `uc-semantics/domains` · D7 `uc-semantics/pages` · D8 `uc-semantics/metric-views/` · D9 `uc-semantics/metric-views/relationships` · D10 `uc-semantics/metric-views/manage` · D11 `data-governance/unity-catalog/certify-deprecate-data` · D12 `data-governance/unity-catalog/securable-objects` · D13 `data-governance/unity-catalog/abac/core-concepts` · D14 `data-governance/unity-catalog/data-lineage`

Internal — M = the owner's *Mother* doc, 28 Dec 2026 (`work/specs/MOTHER_E2E_ARCHITECTURE_PDF.md`); DIR = directive (2).

Axiom cells are **proposals (assumptions)**, not facts.

---

## 2. Palantir vs Databricks Unity Ontology vs Axiom

Important framing fact: **Databricks has no object-type ontology.** Unity Ontology is a ranked *knowledge* layer (definitions, rules, trusted sources) over UC assets (D1, D5). Palantir's ontology is an *operational data model* of typed objects, links and actions over datasets (P1). Axiom needs both: Palantir's typed model for entities and actions, Databricks' authority-ranked knowledge model for definitions and provenance.

### 2.1 Entity / object type

| Dimension | Palantir | Databricks | Axiom proposal |
|---|---|---|---|
| Definition | Schema of a real-world entity or event; objects are instances, object sets are collections; backed by datasources or created by actions (P1, P2) | No equivalent. Nearest: UC table/view/metric view in `catalog.schema.object` namespace (D12) | `entity_type` row, tenant-scoped, backed by one or more connector source objects via mappings; instances in `entity` |
| Constraints / limits | Primary key + title key; time, boolean, float, array, struct, vector etc. not valid or discouraged as PK (P3) | n/a | PK = stable Axiom UUID; source natural keys kept in `entity_source_id` (unique per source system + object) |
| Versioning | Status active/experimental/deprecated/example, object types can be *promoted*; edits saved via review dialog with merge conflicts; branches + proposals (P14, P15, P16) | n/a (tables versioned by Delta, not semantically) | `ontology_version` (semver) + `change_proposal`; status enum copied from P14 incl. `promoted` |
| Permissions | Ontology roles; object security policies decouple instance visibility from datasource (P1, P12) | Table privileges via hierarchy (D12) | Definition: role grants on `entity_type`. Instances: PG RLS by tenant + entity security policy (§2.8) |
| How agents consume | Object query tool: filter, aggregate, traverse links over configured types/properties (P21) | Via snippets/asset info, not objects (D3) | MCP `search_entities`, `get_entity`, `get_relationships`; property allow-list per agent (DIR §17) |

### 2.2 Property, shared property, value type

| Dimension | Palantir | Databricks | Axiom proposal |
|---|---|---|---|
| Definition | Property = characteristic of an object type (P3). Shared property = metadata reused across types; data not shared (P4). Value type = semantic wrapper + constraints, e.g. email regex (P17) | Column + governed tags; metric view dimensions/measures (D8, D13) | `property_def` on entity type; `shared_property_type` for cross-type metadata; `value_type` with JSON-Schema constraints |
| Constraints / limits | Required properties validated at indexing (OSv2 only), arrays non-empty; struct no nesting; nested arrays unsupported in OSv2 (P3, P18) | Tags don't propagate table→column (D13) | Enforce required/enum/regex at write in Rust + PG CHECK where cheap; unknown source fields stored in `entity.ext` JSONB (M: never force custom fields) |
| Versioning | Value-type metadata editable; base type + constraints immutable — constraint change creates a new version; breaking changes → deprecate + new type (P17) | not documented | Copy P17 exactly: `value_type_version` immutable constraints |
| Permissions | Value types permissioned via spaces (Viewer can apply, Editor creates) (P17); property security policies (P12) | Column masks via ABAC (D13) | `property_def.sensitivity` + column-level policy; mask in API layer and PG view |
| How agents consume | Configured accessible properties to limit tokens (P21) | Agent metadata: synonyms, display names, formats on metric views (D8) | Agent sees only allow-listed properties; synonyms on `property_def` for retrieval |

### 2.3 Derived properties

| Dimension | Palantir | Databricks | Axiom proposal |
|---|---|---|---|
| Definition | Property computed from linked objects (aggregate/collect), beta (P19) | Metric view measures computed at query time (D8) | `derived_property` = declared function over relationships; results tagged `inferred`/computed, never `observed` |
| Constraints | ≤ 3 link levels; collect limit default 10, max 100; read-only, not editable by actions (P19) | MV can't be materialised if sources have RLS/masks/ABAC (D10) | ≤ 3 hops (match P19), computed under caller's permissions |
| Versioning / perms / agents | Inherits security of source (P19, P12) | Owner's rights for sources, caller's for row filters (D10) | Invoker rights always (no definer escalation) |

### 2.4 Interface (polymorphism)

| Dimension | Palantir | Databricks | Axiom proposal |
|---|---|---|---|
| Definition | Abstract shape: interface properties, link-type constraints, action-type constraints; multi-inheritance; not instantiable (P7) | No equivalent | `interface_type` + `entity_type_implements`; used for canonical concepts (e.g. `Party` implemented by Organisation, Person) |
| Constraints / limits | Searchable ≤ 90 implementing types; non-searchable ≤ 5,000; partial app support (P7) | — | Searchable flag; cap fan-out (start 100) for cross-type search |
| Versioning / permissions | Statuses apply; Ontology roles (P7, P14) | — | Same as entity types |
| How agents consume | Interface-based object sets (TS OSDK, Workshop) (P7) | — | `search_entities(interface=…)` |

### 2.5 Relationship / link type

| Dimension | Palantir | Databricks | Axiom proposal |
|---|---|---|---|
| Definition | One bidirectional link type between two object types, two named sides; self-links allowed; multiple distinct link types between same pair allowed (P5) | Metric-view relationship: named, **directed** source→target, ON/USING condition, metadata only (D9) | `relationship_type` with forward + inverse names, plain-sentence template (M: "Priya looks after Sunny Bakeries"), typed properties, temporal validity |
| Constraints / limits | 1:1 and 1:N via FK; M:N needs join-table dataset; 1:1 **not enforced**; no cross-ontology links (P5, P6) | Cardinality declared, **not enforced**, not used by optimiser; cycles/ambiguity stored, not resolved; ≤ 50 outbound / ≤ 100 inbound; SQL-only, renames break conditions (D9) | Enforce 1:1/N:1 with partial unique indexes on `relationship`; M:N in `relationship` table; violations become data-quality findings, not silent |
| Versioning | Statuses + proposals (P14, P16) | Lifecycle follows endpoints (dropped with source) (D9) | Versioned with ontology; relationship instances carry `valid_from/valid_to` + `recorded_at` (bitemporal, M: "what did we believe on 15 Nov") |
| Permissions | Ontology roles; link visibility follows object visibility (P1, P12) | MANAGE on source + SELECT on target to add (D9) | Traversal only through entities the caller can see (security-aware expansion, DIR §5) |
| How agents consume | Object query traverses links (P21); Search Around ≤ 10M leaf, in-memory ≤ 100k (P20) | Read from UC so tools choose same join (D9) | `get_relationships`, `find_paths(max_hops≤3 default)` with hub cut-offs (M benchmark) |

### 2.6 Action type

| Dimension | Palantir | Databricks | Axiom proposal |
|---|---|---|---|
| Definition | Transactional set of edits to objects/properties/links + side effects (notifications, webhooks) (P8) | No equivalent; nearest is Genie Code edits in Ontology Manager, **applied without separate confirmation and not undoable** (D2) | `action_type` with JSON-Schema parameters, preconditions, effects (on Axiom and/or external system via connector write), compensation |
| Constraints / limits | Submission criteria: current-user, parameter, execution-context conditions, all/any/none, per-root failure messages; no attachment/object-set params; avoid `NOT` on memberships (scoped tokens) (P9). Static dropdown filters can leak values (P22) | — | Policy evaluated server-side in Rust (OPA optional); `NOT`-membership rule banned by lint; dry-run mandatory |
| Versioning | With ontology (P16) | — | Versioned; executions pin the action version |
| Permissions | Editing action type separate from submitting it (P9) | — | Separate `define`, `propose`, `approve`, `execute` grants; four-eyes for high risk (DIR §17) |
| How agents consume | Action tool: **auto-run or confirm-first** (P21) | — | Default `approval_required`; modes read-only / dry-run / approval-required / delegated (DIR §17); LLM never authorises |

### 2.7 Function

| Dimension | Palantir | Databricks | Axiom proposal |
|---|---|---|---|
| Definition | Code logic taking objects/object sets; usable in actions and apps (P1); function interfaces define contracts (P11) | UC function (UDF, procedure, model) securable (D12) | `function_def` registered Rust/WASM or SQL, deterministic, typed I/O (JSON Schema) |
| Versioning | Semver, immutable releases; breaking = major (P10) | Model versions; UDF versioning not documented | Semver immutable (copy P10) |
| Permissions | Ontology/project permissions | `EXECUTE` (D12) | `execute` grant; runs as invoker |
| Agents | Function tool, latest or pinned version (P21) | Via MCP/UC services (D12) | Exposed only via allow-listed tools; version pinned in agent definition |

### 2.8 Security policies (instance level)

| Dimension | Palantir | Databricks | Axiom proposal |
|---|---|---|---|
| Definition | Object security policy (row) + property security policy (column) = cell-level; mandatory control properties carry per-row markings (P12, P13) | ABAC on governed tags: row filter, column mask, GRANT, DENY (beta), service policies; attached metastore→table (D13) | PG RLS (tenant + policy predicate) + column masking in views + API redaction; tags on `property_def`/`entity_type` drive policies |
| Constraints / limits | Read-time only, not propagated to exports; granular weight ≤ 10,000; one property policy per property; PK not in property policy (P12) | DENY beats all grants; tagging is a security boundary; row filter ≤ 6 column expressions, mask ≤ 3 (D13) | Propagate markings to exports/caches/embeddings (fix Palantir's stated gap); audit every tag change |
| Agents | Policies apply to agent queries as user | Context attributes can restrict OAuth-app/agent access vs direct user (D13) | Effective permission = user ∩ agent scope ∩ purpose (DIR §17) |

### 2.9 Business definitions, metrics, knowledge provenance

| Dimension | Palantir | Databricks | Axiom proposal |
|---|---|---|---|
| Definition | Descriptions/metadata on types; no separate glossary object found in pages read | **Pages**: governed concept (owner, synonyms, description, body, related assets, sources) (D7). **Metric views**: measures separated from dimensions (D8). **Learned snippets**: metric definitions, authoritative sources, business rules (D1) | `glossary_term` (Page-like) + `metric_def` + `knowledge_claim` with epistemic state (§5) |
| Constraints | — | Pages: no CMK, globally replicated — no PII (D7); domains ≤ 5 levels (D6) | Tenant-local storage only (stricter than D7) |
| Versioning / lifecycle | Statuses (P14) | Draft → publish by Page manager/curator; certified/deprecated system tag (D7, D11); suggestions batched, accepting one clears others (D7) | Draft → review → approved; certification; full version history per term (directive §14 requires version history) |
| Permissions | — | Inherited from domain; MANAGE DISCOVER / MANAGE DOMAIN / MANAGE PAGES; MANAGE PAGES granted to all users by default (D6, D7) | Least privilege default: publish requires explicit steward grant |
| Ranking / conflicts | not documented | Modeled > learned; authority = source, usage, freshness; certification/popularity/author; unresolved → agent may ask (D1) | approved > observed > inferred > predicted, then certification, freshness; unresolved conflicts surfaced, never silently resolved (M: "unknown is allowed") |
| Agents | Ontology context retrieval with citations (P21) | MCP `ontology_search`, `get_asset_info`, `list_domains`, `create_page` (draft), `submit_feedback`; runs as caller; read-only policy strips writes (D3) | MCP `search_glossary`, `explain_fact` (returns value + sources + disagreements), `propose_definition` (draft only), `submit_feedback` |

### 2.10 Ontology management, health, lineage

| Dimension | Palantir | Databricks | Axiom proposal |
|---|---|---|---|
| Tooling | Ontology Manager: review edits, errors/warnings, merge (P15); branches/proposals (P16) | Ontology Manager: domain map, 30-day health (needed/retrieved/cited), review queue of Genie suggestions with reasons, admin source monitor (D2) | Ontology Studio = Palantir-style editing + proposals **plus** Databricks-style health and AI review queue |
| Lineage | not covered in pages read | Auto column-level lineage, masked nodes for no-BROWSE users, 395-day system tables, lost on rename (D14) | OpenLineage-shaped `lineage_edge`; survives renames via stable IDs (fix D14 limitation) |

---

## 3. Adopt / adapt / reject

**Adopt (copy the pattern)**
1. Object type / property / link type / action type / function / interface vocabulary (P1, P7).
2. Bidirectional relationship type with two named sides (P5).
3. Resource status enum incl. `promoted` and deprecation-with-replacement (P14).
4. Branch → proposal → review → merge for ontology changes (P16).
5. Immutable semver for functions; immutable constraint versions for value types (P10, P17).
6. Submission-criteria style action preconditions with per-condition failure messages, and the ban on `NOT`-membership conditions (P9).
7. Object + property policies → cell-level security (P12).
8. Modeled-over-learned precedence and per-item authority signals (D1).
9. Agent writes as drafts for human publish; read-only policy removes write tools (D3).
10. Every agent call executes as the calling identity (D3, P21).

**Adapt (change it)**
1. Cardinality: both vendors declare but don't enforce (P6, D9) → Axiom enforces what PG can, reports the rest.
2. Security propagation: Palantir policies are read-time only (P12) → Axiom propagates labels to exports, caches and vector indexes.
3. Glossary storage: Databricks Pages are globally replicated without CMK (D7) → Axiom keeps all definitions in the tenant's data plane.
4. Knowledge states: Databricks has 2 tiers (D1) → Axiom has 4 (observed, approved, inferred, predicted) per DIR §14.
5. Health metrics (D2) → measured on Axiom agents and on "questions we could not answer" (M).
6. Derived properties (P19) → invoker rights only, tagged computed.
7. Lineage (D14) → keyed by stable IDs so renames keep history.

**Reject**
1. AI-applied ontology edits without confirmation and without undo (D2 warns this is how Genie Code behaves in Ontology Manager).
2. Knowledge visible to all users regardless of source ACL (D1/D4 external-source snippets).
3. `MANAGE PAGES` granted to all users by default (D7).
4. Unresolved-ambiguity relationships stored silently (D9) — Axiom flags them.
5. Ontology bound to one storage engine (Foundry datasets/OSS; Delta/UC) — DIR §13 requires storage independence.

---

## 4. Metamodel → PostgreSQL (sketch, PostgreSQL 18)

All tables carry `tenant_id uuid not null` with RLS `USING (tenant_id = current_setting('axiom.tenant')::uuid)`. Definition tables are versioned by `ontology_version_id`.

```sql
-- definitions
ontology_version(id, tenant_id, semver, status, created_by, created_at, parent_id)
change_proposal(id, tenant_id, base_version_id, title, status /*draft|in_review|approved|merged|closed*/, author, reviewers jsonb, diff jsonb)
value_type(id, tenant_id, api_name, base_type) ; value_type_version(id, value_type_id, version, constraints jsonb /*immutable*/)
entity_type(id, tenant_id, ontology_version_id, api_name, display_name, plural, status /*experimental|active|promoted|deprecated|example*/, replaced_by, title_property, description, sensitivity)
shared_property_type(id, tenant_id, api_name, value_type_version_id, description)
property_def(id, entity_type_id, api_name, value_type_version_id, shared_property_type_id null, required bool, sensitivity, synonyms text[])
interface_type(id, tenant_id, api_name, searchable bool) ; interface_extends(child_id, parent_id) ; entity_type_implements(entity_type_id, interface_id, property_map jsonb)
relationship_type(id, tenant_id, api_name, source_type_id, target_type_id, forward_name, inverse_name, cardinality /*1:1|1:N|N:1|N:M*/, sentence_template, properties_schema jsonb, status)
action_type(id, tenant_id, api_name, version, params_schema jsonb, preconditions jsonb, effects jsonb, risk_class, approval_policy, compensation jsonb)
function_def(id, tenant_id, api_name, semver, io_schema jsonb, runtime, digest)
glossary_term(id, tenant_id, domain_id, name, synonyms text[], definition, owner, status, certification, sources jsonb)
metric_def(id, tenant_id, api_name, expression, dimensions jsonb, owner, status)
security_policy(id, tenant_id, target_kind /*entity_type|property_def*/, target_id, predicate jsonb, markings text[])

-- instances (observed facts + resolved entities)
entity(id uuid pk, tenant_id, entity_type_id, props jsonb, ext jsonb, security_labels text[], created_at, updated_at, deleted_at)
entity_source_id(entity_id, source_system, source_object, source_key, unique(tenant_id, source_system, source_object, source_key))
relationship(id, tenant_id, relationship_type_id, source_entity_id, target_entity_id, props jsonb, valid_from, valid_to, recorded_at, epistemic_state, evidence_id)
  -- 1:1 / N:1 enforced with partial unique index on (relationship_type_id, source_entity_id) where valid_to is null
knowledge_claim(id, tenant_id, subject_kind, subject_id, predicate, value jsonb, epistemic_state /*observed|approved|inferred|predicted*/, confidence numeric, source_refs jsonb, reasoning_summary, approved_by, approved_at, valid_from, valid_to, recorded_at)
evidence(id, tenant_id, kind, hash, uri, captured_at, producer)
outbox(id, tenant_id, aggregate, aggregate_id, event_type, payload jsonb, created_at, published_at)   -- DIR §5 transactional outbox
graph_projection(id, tenant_id, engine, version, built_from_outbox_id, status)                       -- DIR §5 projection versioning
```

Indexes: `relationship (tenant_id, source_entity_id, relationship_type_id)` and `(tenant_id, target_entity_id, relationship_type_id)`; GIN on `entity.props` only for declared searchable properties. Mother's benchmark warns one link-storage safety rule made a lookup ~500× slower (M) — re-run that benchmark before freezing the `relationship` constraints.

## 5. Observed / approved / inferred / predicted

| State | Meaning | Who creates | Enters authoritative ontology? |
|---|---|---|---|
| observed | Value read from a source system, with source ref | Connector | Yes, as a fact attributed to its source; conflicts kept side by side (M) |
| approved | Definition, mapping or merge confirmed by an authorised human | Steward via proposal | Yes |
| inferred | Deterministic rule or AI suggestion (mapping, relationship, duplicate) with evidence, confidence, reasoning, impact (DIR §14) | Discovery engine / agent | **No** until approved |
| predicted | Model output about the future (risk, churn) | Outcome engine | Never as fact; shown labelled, with model + version |

Rule (DIR §14, §16): no inferred relationship or merge becomes approved automatically; sensitive/high-impact merges always need human review.

## 6. Storage-independent graph query interface (Rust)

```rust
pub trait GraphStore: Send + Sync {
    async fn get_entity(&self, ctx: &AuthzCtx, id: EntityId) -> Result<Option<Entity>>;
    async fn neighbors(&self, ctx: &AuthzCtx, id: EntityId, q: &NeighborQuery) -> Result<Page<Edge>>;      // types, direction, as_of, limit
    async fn find_paths(&self, ctx: &AuthzCtx, from: EntityId, to: EntityId, q: &PathQuery) -> Result<Vec<Path>>; // max_hops<=3 default, hub cutoff
    async fn subgraph(&self, ctx: &AuthzCtx, seeds: &[EntityId], q: &ExpandQuery) -> Result<Subgraph>;
    async fn lineage(&self, ctx: &AuthzCtx, node: NodeRef, dir: Direction, depth: u8) -> Result<Subgraph>;
}
```
- `AuthzCtx` carries tenant, user, agent, purpose; every implementation must filter before returning (security-aware traversal). Hidden nodes return as masked placeholders (D14 pattern) only where policy allows existence to be known.
- Implementations: `PgGraphStore` (recursive CTE + petgraph in memory for path/cycle analysis) now; `AgeGraphStore` / `Neo4jGraphStore` later as **projections** fed from `outbox`, rebuildable, versioned in `graph_projection` (DIR §5; M: PostgreSQL stays the original).
- Triggers to add a graph engine: M's three signals (any-hop connection need, tuned link feature > 0.5 s, two paying customers want free exploration).

## 7. Canonical entities (initial)
DIR §13 list, introduced only when a connector maps to it (M: schema only grows, never rename/reuse). First wave aligned to Gainsight/Salesforce/HubSpot: **Organisation (Customer as role), Person, Contract, Subscription, Opportunity, SupportTicket, Task, Product, Employee/User, Risk, Outcome, Evidence, Agent, Action**. Vendor objects map via `entity_type_mapping` (vendor schema ↔ canonical ↔ tenant customisation kept separate, DIR §10). Known trap list from M (e.g. HubSpot "annual revenue" = customer's own revenue) becomes mapping tests.

## 8. Open questions for the owner
1. Bitemporal relationships from day one, or `valid_*` only? (M wants "what did we believe on date X" in April.)
2. OPA/Rego vs Rust-native policy for action preconditions.
3. Whether `knowledge_claim` replaces Mother's two add-only tables or sits beside them.
