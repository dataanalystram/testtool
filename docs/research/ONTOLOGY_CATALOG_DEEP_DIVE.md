# Ontology & catalog deep dive: Palantir Foundry, Databricks Unity Catalog, Atlan → Axiom

Status: research input for workstream C (crates/ontology, M1) and workstream J (apps/web), plus M3 catalog (E). Sources read 31 Dec 2026 (Databricks pages say "last updated Dec 23, 2026"). Every URL is in `ONTOLOGY_SOURCES.md`; citation keys below (`P*`, `D*`, `A*`, `V*`) point there.

**Extends, does not repeat** `ONTOLOGY_MODEL_PROPOSAL.md` (adopt 10 / adapt 7 / reject 5). That doc covered object/property/value/link/action/function/interface types, statuses, branching, object security policies, Unity Ontology knowledge ranking, Pages, metric views at concept level, certification and lineage limits. This doc adds what it marked "not verified" (Palantir action **rules**, Databricks **metric-view YAML grammar**), adds **Atlan** (not covered before), adds **UI behaviour** for all three, **8 official videos**, and maps everything onto the code that exists: `ontology/m1-engine @ cc8d0ef` (`model.rs`, `io.rs`, format tag `axiom.ontology/v1`) and `frontend/shell-v1` (`modules/registry.ts`, `ontology/OntologyCanvas.tsx`, `graph/GraphView.tsx`).

Legend: **Verified** = read in the cited primary source. **(video)** = said in an official vendor video, timestamp given. **Unverified** = inferred or not found in a primary source; treat as hypothesis.

---

## 1. What is new since the proposal (one-paragraph summary)

1. Palantir action types are a **list of typed rules** (create/modify/delete object, create/delete link, function rule, interface rules, notification, webhook before/after, schedule), each property fed from parameter / object-parameter property / static / current user / current time, compiled into **one edit per object** with explicit invalid combinations (P23). Our `ActionType.modifies: Vec<String>` + `side_effects: Vec<String>` is too loose to validate or dry-run.
2. Palantir **markings** are mandatory, conjunctive (AND), inherited along folder hierarchy *and* data dependencies, and removable only with a separate "Expand Access" permission (P24). Our `ObjectType.markings` already says "readers need each marking"; propagation and the remove-permission are missing.
3. Palantir DevCon 5 (V1, V2) adds **struct properties with per-value metadata, multi-valued properties with reducers, struct main fields, object-backed link types, derived properties used for entity resolution, scenarios (persistent sandbox → submit → approve → merge) and transactions (all-or-nothing multi-action)**. These line up almost exactly with Axiom's observed/inferred/approved model and multi-source conflicts.
4. Databricks **metric view YAML 1.1** is a complete, small grammar: `version, comment, source, parameters, filter, joins, fields (alias dimensions), measures (window, partition/LOD), materialization` with `display_name`, `format`, `synonyms` (≤10) per field/measure (D15). It is the best public model for Axiom `metric_def`.
5. Databricks **governed tags**: account-level, allowed-value lists (≤500), ASSIGN permission, inheritance catalog/schema → children *except columns*, system tags (`system.certification_status`, `class.*`), beta lineage-based tag propagation, and an explicit warning that tag data is plain text and may be globally replicated (D16).
6. **Atlan** models everything as typedef-based **assets** (class hierarchy rooted at `Asset`), makes **lineage edges first-class `Process` assets**, has opt-in **tag propagation** (lineage, parent→child, term→linked assets), **personas** (team scope, union of grants, deny wins) vs **purposes** (tag-scoped policies that cover future assets), **metadata vs data policies**, a glossary (**Glossary = access boundary → Category → Term**) with 8 term-relationship kinds incl. custom two-label relationships, and an Iceberg/Polaris **metadata lakehouse** (A1–A12).

---

## 2. Concept-by-concept comparison (new rows only; see proposal §2 for the rest)

| Concept | Palantir Foundry | Databricks Unity Catalog | Atlan | Axiom today (m1-engine) | Axiom recommendation |
|---|---|---|---|---|---|
| Base type system | Object/link/action/interface/query types; metadata API returns maps keyed by apiName (`objectTypes`, `actionTypes`, `queryTypes`, `interfaceTypes`; per-object `linkTypes`, `implementsInterfaces2`, `sharedPropertyTypeMapping`) (P25) | Securables `catalog.schema.object` (proposal D12) | Typedefs = classes; `Table` inherits `Asset`; `Asset` carries certificates, announcements (A1) | `OntologyDefinition{shared_properties, interfaces, object_types, link_types, action_types, functions, event_types}` | Keep. Arrays sorted by `api_name` in canonical export (diff-friendly); api_name unique per kind (validate) |
| Complex property | Struct property (fields grouped; shows grouped in action forms) (V1 12:31–13:47) | Columns; MAP not allowed in MV joins (D15) | Custom metadata sets (runtime-typed) (A1) | `DataType` = string/integer/decimal/boolean/date/timestamp/money/enum | Add `struct{fields, main_field}` (§4.2) |
| Multi-valued + provenance | Every property can have multiple values from different sources/securities; **reducer** picks one (e.g. most recent) for display; others on hover (V1 15:21–16:24) | — | — | Not modelled; `SourceMapping` per type | Add `multi_valued` + `reducer` (most_recent / highest_authority / approved_first); each value keeps source, recorded_at, assertion — matches our conflict model |
| Per-value security | Derived properties give **sub-cell** security (each array element its own marking) (V1 21:08) | Column masks / row filters via ABAC (proposal D13) | Data-policy masking (A8) | `PropertyDef.classification` | Property markings + per-value labels later; v1: property-level `markings` |
| Link backing | FK (1:1, 1:N), join dataset (M:N) (proposal P5/P6); **object-backed link types**: link implemented by an intermediate object (employee→venture via venture-staffing) (V1 23:08–24:17) | MV joins `on`/`using`, `cardinality` default `many_to_one`, nested joins, `rely` (D15) | Process asset between assets = lineage edge (A1, A5) | `LinkType{source,target,cardinality,allowed_assertions}` | Add `backing: foreign_key{property} | join{object/table} | object{object_type, source_link, target_link}` and `forward_name/inverse_name` |
| Action logic | Rules list; function rule must be the only rule; interface rules; notification (content from pre-edit state, sent after edits), webhook before/after edits, schedule rule; one edit per object, invalid combos: delete before add/modify, modify before add, create twice (P23) | No equivalent | Playbooks: filter rule → bulk action (A9 video) | `modifies: Vec<String>`, `side_effects: Vec<String>`, `requires_approval` | Typed `rules` + value sources (§4.3); validator rejects invalid combos; webhooks only via connector write with phase |
| Atomicity | **Transactions**: composed functions all succeed or none are written (V2 14:41–16:12) | Transactions emit lineage per read/write even if rolled back (D14) | — | Not modelled | Action execution = one PG transaction + outbox; lineage/audit written only on commit (avoid Databricks gap) |
| What-if sandbox | **Scenarios**: persistent sandbox using real actions/functions on non-live data; submit → admin edits → approve & merge triggers side effects (V2 2:46–6:15) | — | — | Change proposals are for *schema* only | Reserve `scenario` (instance-data branch) for M7; schema proposals stay as is |
| Mandatory controls | Markings: AND across markings, inherited via hierarchy + data dependencies, apply/remove "immediately" downstream; removing needs Expand Access; scoped sessions narrow markings per session (P24) | Governed tags + ABAC; DENY beats grants (D13, D16) | Purposes (tag → policies, incl. future assets); explicit deny wins (A7, A8) | `classification` + `markings` on object type; property `classification` | Keep AND semantics; add propagation to derived data and `expand_access` permission separate from owner; scoped sessions → agent "purpose" scope |
| Tags | — (markings instead) | Governed tags, ≤1,000/account, ≤500 values each, ASSIGN permission, inheritance except columns, system tags, beta propagation via lineage; tag data plain text, may be globally replicated (D16) | Tags with propagation (lineage, parent→child, term→assets), **disabled by default**; over-propagation pitfall; branding (icon/colour) (A1, A5, A3) | none | Governed tags with allowed values + assign grant; propagation opt-in per tag; exclude derived/calculated fields by default; tag values must not hold PII; tenant-local only |
| Teams & views | Ontology roles (not re-read; P1) | Workspace bindings | **Persona**: users+groups+policies+view prefs; union of grants, deny wins; user picks one active persona for display (A6) | — | Persona = role bundle + default view; never relaxes RLS |
| Glossary | Descriptions on types only | Pages (proposal D7); MV synonyms (D15) | Glossary (access boundary) → Category (no access control) → Term; relations: related, recommended, synonym, antonym, translated, valid-values-for, classifies/classified-by, custom (two labels, term↔any asset) (A2, A3) | none in M1 | `glossary_term` + typed `term_relation` enum incl. custom with two labels; term ↔ object type/property links |
| Metrics | Derived properties (aggregate over links) | Metric views (YAML, SQL expressions, certified, lineage + usage, search boost) (D15, V4) | Metric = stricter term (formula, sources, refresh, owner, certification draft→verified→deprecated); **one term per distinct formula**; link at column level (A3) | none | `metric_def` (§4.5) + glossary term per metric |
| Lineage | Data lineage app (not re-read) | Auto column-level; UI one level, expand; edge → details panel; masked nodes; default 1-year range; lost on rename; impact analysis beta with owners (D14) | Assets + Process assets; SQL parsing / API crawl / API ingest; opens 1 up + 1 down, expand-all, column view, impact report table/CSV, export image, process shows SQL (A5, V7) | `impact.rs` exists (ontology-level) | `lineage_edge` modelled as process node with transformation detail; stable IDs; masked nodes |
| Metadata as data | API + OSDK (P25) | System tables (lineage 395 days) (D14) | Metadata lakehouse: Iceberg + Polaris REST, per-tenant bucket, gold tables e.g. `GLOSSARY_DETAILS`, `LINEAGE_ADJACENCY_LIST` (A10, A11) | PG tables | Later (M8+): read-only Iceberg/Parquet export of catalog metadata per tenant; not M1 |
| AI assets | Agent tools over ontology (proposal P21) | Model services in lineage (D14), `ai.*` system tags (D16) | AI models, versions, apps registered as assets with lifecycle + risk; request-access not supported on AI assets (A12) | `contracts` AgentTool | Register agents/models as catalog assets with owner, risk, lineage to the data they read |
| Agent write safety | Scenarios + approval (V2) | Genie edits applied without confirmation, no undo (proposal D2) | MCP `manage_access_control`: every change must name its current target and is refused on mismatch (A13) | `requires_approval` | Adopt "name the current target" = optimistic concurrency (`expected_version`) on every agent write |

---

## 3. Adopt / adapt / reject (delta to the proposal's 10/7/5)

**Adopt**
- A11. Typed action rules + value sources + one-edit-per-object compilation with rejected combinations (P23).
- A12. Struct property with main field; multi-valued property with reducer (V1).
- A13. Object-backed link types (V1).
- A14. Transactions for multi-step actions (V2).
- A15. Markings: conjunctive, inherited along data dependencies, separate permission to remove (P24).
- A16. Glossary hierarchy and typed term relationships incl. custom two-label relations (A2).
- A17. Metric-view grammar shape: fields/measures, display_name, format, synonyms ≤10, window, LOD partition, filter, parameters (D15).
- A18. "Name the current target" on every mutating agent/API call (A13).

**Adapt**
- B8. Metric expressions: Databricks uses raw SQL strings (D15) → Axiom uses a restricted, parsed expression language over ontology properties and link paths (no raw SQL: storage independence and injection safety). Joins become link traversals.
- B9. Tag propagation: Databricks (beta) and Atlan propagate along lineage; Atlan warns of over-propagation (A3) → Axiom propagates **security** labels always (derived data inherits, like P24) but **descriptive** tags only when opted in per tag, never onto calculated fields by default.
- B10. Personas: Atlan display prefs follow the selected persona while permissions are a union (A6) → Axiom shows the user which persona view is active and never lets a view widen access.
- B11. Lineage retention/rename: both vendors lose lineage on rename or after a window (D14) → stable IDs, retention per tenant policy.
- B12. Scenarios (V2) → Axiom M7 "simulation" over a copy-on-write instance branch, merged only through approvals; side effects fire only on merge.

**Reject**
- R6. Plain-text, globally replicated tag values (D16) — Axiom keeps tags in the tenant data plane.
- R7. Category-level structure presented as if it were an access boundary — Atlan explicitly says categories are not enforced (A3); Axiom UI must label the boundary that actually enforces.
- R8. Lineage/audit events persisted for rolled-back transactions (D14) — write only on commit.
- R9. Free-text custom metadata for categorical values (Atlan pitfall, A3) — enumerations only.

---

## 4. Concrete model changes for `crates/ontology` (C)

Field names below follow `model.rs` @ `cc8d0ef` (snake_case serde). All additions are **optional with serde defaults**, so existing `axiom.ontology/v1` documents stay valid; bump to `axiom.ontology/v1.1` only if C prefers explicit versioning (Databricks pattern: `version` is the *spec* version, not the author's revision, D15). Keep the author's revision in the store (`ontology_version.semver`), not in the document hash.

### 4.1 Element lifecycle and docs (small, high value)
`status: experimental|active|deprecated|example` (+ `replaced_by`) on object/link/action/interface/function (proposal P14); `synonyms: [..]` (≤10, ≤255 chars, mirrors D15) and `description` on every element — agents retrieve on these.

### 4.2 Properties
```yaml
data_type:
  kind: struct
  fields:
    - { api_name: street, data_type: { kind: string } }
    - { api_name: city,   data_type: { kind: string } }
  main_field: street          # optional; UI/filters treat the struct as this field (V1 16:32)
multi_valued: true            # values from several sources kept side by side
reducer: most_recent          # most_recent | approved_first | highest_authority | none (V1 15:53)
markings: [pii]               # property-level, AND semantics (P24)
```
Each stored value carries `{source_system, source_ref, recorded_at, assertion: fact|inferred|predicted, approved_by?}` — this is where `Assertion` (already in `model.rs`) belongs for properties, not only links. Validation: struct depth ≤1 (Palantir: no nested structs, proposal P3), `main_field` must exist, reducer requires `multi_valued`.

### 4.3 Action types: typed rules
```yaml
action_types:
  - api_name: reassign_account_owner
    target: account
    requires_approval: true
    parameters:
      - { api_name: account, data_type: { kind: object_ref, object_type: account } }   # new DataType variant
      - { api_name: new_owner, data_type: { kind: object_ref, object_type: person } }
    rules:
      - kind: modify_object
        object: { from_parameter: account }
        set:
          owner_id:  { from_object_parameter: { parameter: new_owner, property: person_id } }
          updated_by: { current_user: true }
          updated_at: { current_time: true }
      - kind: notify
        recipients: { from_object_parameter: { parameter: new_owner, property: email } }
        template: owner_changed            # content rendered from pre-edit state (P23)
      - kind: webhook
        connector: crm_write               # only through a registered connector manifest
        phase: after_edits                 # before_edits | after_edits (P23)
    submission_criteria:                   # proposal P9; per-condition failure message
      - { all: [ { current_user_in_group: account_managers } ], message: "Only account managers can reassign" }
```
Rule kinds: `create_object | modify_object | create_or_modify_object | delete_object | create_link | delete_link | function | notify | webhook` (+ interface variants later). Validator (`validate.rs`): `function` must be the only rule; reject delete-before-add/modify, modify-before-add, create-twice on one object (P23); `modifies` becomes **derived** from rules (keep the field for v1 compatibility, computed on export). Execution: one PG transaction, outbox event, audit on commit only (A14, R8). `side_effects` → replaced by `notify`/`webhook` rules.

### 4.4 Link types
```yaml
link_types:
  - api_name: account_owner
    source: account
    target: person
    forward_name: owner          # account.owner
    inverse_name: owned_accounts # person.owned_accounts
    cardinality: many_to_one
    backing: { kind: foreign_key, property: owner_id }
    allowed_assertions: [fact]
  - api_name: person_venture
    source: person
    target: venture
    cardinality: many_to_many
    backing: { kind: object, object_type: venture_staffing, source_link: staffing_person, target_link: staffing_venture }  # V1 23:08
    allowed_assertions: [fact, inferred]
```
Validation: FK property exists on the "many" side; `object` backing requires both helper links to exist and point at the helper type; M:N without backing is rejected.

### 4.5 Metrics (new top-level `metrics`, or separate doc `axiom.metric/v1`)
Shape follows D15 so analysts recognise it; expressions are Axiom's restricted language, not SQL.
```yaml
metrics:
  - api_name: account_revenue
    comment: Recognised revenue by account
    source: invoice                      # object type, not a table
    filter: "status = 'posted'"
    parameters: [ { name: fx_rate, data_type: decimal, default: 1 } ]
    fields:
      - { name: region,  expr: "account.region", display_name: Region, synonyms: [territory] }   # link path, not join
      - { name: month,   expr: "date_trunc('month', issued_at)" }
    measures:
      - { name: revenue, expr: "sum(amount) * fx_rate", display_name: Revenue, format: { type: currency, currency_code: EUR } }
      - { name: revenue_t7d, expr: "sum(amount)", window: [ { order: month, range: trailing 7 day, semiadditive: last } ] }
      - { name: avg_rev_per_account, expr: "avg(revenue_per_acct)", partition: { include: [account_id], outer_aggregate: avg } }
    glossary_term: revenue                # one term per distinct formula (A3)
    certification: draft                  # draft | certified | deprecated (D11/D16, A3)
```
Rules copied from D15: `fields` or `measures` required; ≤10 synonyms; a measure with `partition` cannot also have `window`; parameters with defaults must come last. Runs under invoker rights (proposal §2.3).

### 4.6 Interfaces and shared properties
Add `extends: [..]` (multi-level, multi-inheritance; V1 8:40) and on object types an explicit `implements` map `{interface: {interface_prop: local_prop}}` (mirrors Palantir `implementsInterfaces2` and `sharedPropertyTypeMapping`, P25). Keep the list form accepted on import for v1 compatibility.

### 4.7 Markings & classification semantics (security.rs)
- Reader must hold **all** markings on type + property + value (AND) (P24).
- Derived data (functions, metrics, exports, embeddings) inherits the union of input markings unless an approved, audited "remove marking" step exists; removal needs `expand_access` on the marking, not ownership (P24).
- Agent sessions run with a declared marking subset ("scoped session", P24) = user ∩ agent purpose.

### 4.8 Import/export (`io.rs`) — keep what C built, add:
1. Keep strict mode (unknown fields rejected, size/element caps, canonical hash) — stricter than any vendor surveyed; good.
2. Export envelope stays `{format, definition}`; add optional sibling `meta: {ontology_semver, exported_at, source_tenant_alias}` **outside** the hashed definition so round-trip hash stays stable (`import` must then accept `meta`; today it rejects unknown top-level keys).
3. Partial export/import (selected types + their closure) like Palantir `loadMetadata` taking lists of type names (P25); import of a partial doc is a *proposal diff*, never a direct overwrite.
4. Import produces a change proposal (proposal P16), not an applied change — matches Atlan's "structure first, then content, then links" sequencing (A3) and avoids Genie-style unreviewed edits (proposal D2).
5. Provide a JSON Schema for `axiom.ontology/v1.x` generated from the Rust types (schemars) so the Studio editor and CI can validate YAML before upload. **Unverified** whether C already planned this.

---

## 5. Catalog (M3) recommendations (E, consumed by J)

| Area | Recommendation | Basis |
|---|---|---|
| Asset model | One `catalog_asset` table with `asset_type` (dataset, column, metric, glossary_term, ontology_type, agent, model, dashboard, process) and typed JSONB attributes; `Process` assets are lineage edges carrying transformation text | A1, A5 |
| Certification | `certification: draft|certified|deprecated` + reason + steward; certified boosts search rank and shows in lineage | D16, V4 4:15/6:50, V6 10:35 |
| Ownership | Native owner = hands-on operator; accountable owner as custom metadata; ownership at asset/table level, not per column | A3 |
| Domains | Asset belongs to exactly one domain; taxonomy via glossary categories | A3; proposal D6 (≤5 levels) |
| Custom metadata | Named sets of typed attributes; categorical attributes must be enums; optional badges surfaced on asset header | A1, A9 |
| Access | Persona (team) + purpose (tag-scoped, covers future assets) policies, metadata policy vs data policy, explicit deny wins; all compiled down to Axiom's authorization crate (A-owned) | A6, A7, A8 |
| Requests | "Request access" from asset page creates an approval item with reason | V6 24:00 |
| Bulk ops | Playbooks = saved filter + bulk action (e.g. tag columns named `*email*` as PII), executed as proposals | A9 (video) |
| Metadata export | Later: per-tenant read-only Parquet/Iceberg export of catalog + lineage | A10, A11 |

---

## 6. UI patterns → Axiom frontend modules (J)

Module ids from `apps/web/src/modules/registry.ts` (frontend/shell-v1). Macro-style constraints (keyboard-first, splits, Cmd+K, right-click, dense) from `UX_MACRO_BRIEF.md` apply to every row.

| Vendor pattern (verified) | Source | Axiom module | What to build |
|---|---|---|---|
| Object Explorer home: global search over object types, properties, objects, saved explorations; type-ahead shows type/property hits first; "Search for…" opens full results; keyword search limited to first 250 types | P26 | `entity-explorer` | Cmd+K-style search box: type/property suggestions first, then objects; full results page with facet filters; cap + tell user when type list truncated |
| Object type **groups** in side nav, favourites group pinned at top | P26 | `entity-explorer`, `ontology-studio` | Group types by domain; star to favourite; `g` then digit to jump |
| Group **graph**: types in a group and links to other groups; click link symbol → list link types; click node → preview or start exploration | P26 | `ontology-studio` (`OntologyCanvas.tsx`) | Schema graph per domain; edge click opens link-type list in right split; node click opens preview drawer |
| Object type **preview** (description, properties, linked types) before "Start exploration" | P26 | `entity-explorer` | Hover/space-bar preview pane (Macro split) |
| Explorations: saved, reopen with latest results; compare sets; **bulk actions** on result set; open set in analysis app; export | P30 | `entity-explorer` → `approvals` | Save query as view; bulk action creates one approval with diff, never direct writes |
| Workshop: apps read only from object layer; actions for writeback; events system | P27 | all module pages | Every module page is an object-set view + action buttons routed through approvals |
| Quiver: canvas mode vs graph mode (card dependencies); search-around replaces joins; write back via action | P28 | `executive-overview`, `financial-intelligence` | Analysis cards with a "dependencies" toggle; link traversal picker instead of join UI |
| Vertex: system graph of cause and effect, simulate | P29 | `risk-intelligence` (later) | Out of scope for M1; note for M4/M6 |
| Lineage tab → "See lineage graph"; **one level** by default; `+` on node expands; edge click → **Lineage details** panel; column click shows column lineage; filter assets by notebooks/jobs/pipelines/queries; time range (default 1 year); unauthorised nodes shown **masked** | D14 | `data-lineage`, `knowledge-graph` (`GraphView.tsx`) | Same defaults: 1 hop up/down, expand per node, details split on edge click, masked node style for no-permission, time-range menu |
| Atlan lineage: opens **1 upstream + 1 downstream**, `+` expand, **Expand all**, "View columns" dropdown, **Impact report** as table + download, **export as image**, side panel shows clicked asset's metadata, clicking a process shows its SQL | V7 0:26–1:53 | `data-lineage` | Add expand-all (with node cap), impact report table + CSV, PNG/SVG export, process/edge node showing transformation |
| Catalog Explorer: find + manage; AI-generated comments; Insights tab (usage); request access; certification badge (check mark) / deprecated icon | D17, D16, V6 | `data-catalog` | Asset 360 tabs: Overview · Schema/Properties · Lineage · Usage · Policies · Activity; AI-suggested descriptions marked "suggested" until accepted |
| Discover page organised by **domains**, curated items vs algorithmic ones marked with a sparkle | V6 34:35 | `data-catalog` home | Domain tiles; "curated" vs "suggested" marker |
| Tag assignment dialog: **Governed** vs Other sections, lock icon on governed tags, toggle to show system tags | D16 | shared `ui` tag picker | Same grouping; system tags hidden by default |
| Atlan persona switcher on Assets page ("<persona>'s assets"), remembered per browser | A6 | shell header | View switcher; must state that permissions are unchanged |
| Glossary: Glossary → Category → Term tree; term page with README, related terms by relationship type; bulk upload with template exported from the app | A2, A3, A4 | `business-glossary` | Left tree, term page with typed relations panel, "Download import template" button |
| Governance center: connections, personas/purposes, domains, forms, workflows, playbooks, policy center, README templates, requests, tags, badges, custom metadata, options lists | V8 | `security`, `administration`, `data-catalog` settings | Use as the admin information architecture checklist |
| Metric view editor: `<>` toggles YAML; Genie generates YAML; UI authoring "without writing YAML" was planned | D15, V4 23:55 | `business-glossary`/metrics page | Form view + YAML view of the same doc; validation errors inline from server |
| Scenarios: sandbox board, "submit for approval", admin can keep editing, then "approve and merge" | V2 2:46–5:57 | `workflows`, `approvals` | Simulation banner; approval shows diff and side effects that will fire on merge |

---

## 7. Video notes (8 analysed; transcripts via Hark video analyzer, no downloads)

| # | Video (official channel) | Key moments | Takeaways for Axiom |
|---|---|---|---|
| V1 | **Deep Dive: Advanced Ontology, DevCon 5** (Palantir Developers, 11 Mar 2026) https://www.youtube.com/watch?v=_b2qsKz_Ifk | 3:29 four design principles: domain-driven design, don't repeat yourself (rule of three), open/closed, covariance/contravariance; 7:28 interfaces, multi-inheritance ("Foundry ontology is multi-inheritance", 8:20), multi-level; 12:31 structs; 15:21 "every property can have multiple values" + reducers; 16:32 struct main fields; 17:52 derived properties keep data normalised; 20:40–22:12 row → cell → sub-cell security, entity resolution via derived properties; 23:08 object-backed link types | Model the real world, not the source tables (warns against "click map all of my properties", 9:06) → Studio should not auto-mirror connector schemas as object types. Adopt struct/multi-value/reducer and object-backed links (§4.2, §4.4) |
| V2 | **Product Launch: Ontology Foundations, DevCon 5** (Palantir Developers, 9 Mar 2026) https://www.youtube.com/watch?v=dz20P3j3GMc | 2:58 scenarios = persistent sandbox not touching production; 4:15 submit for admin approval; 5:16 admin edits further, approve & merge triggers outbound calls; 9:05 object security policies per role (admin/nurse/patient); 11:19 voice-agent guardrails: network control, export controls by an information security officer, model geo-restriction, identity verification tools; 14:41 transactions | Scenarios + approvals + transactions are the agent safety pattern; side effects fire only on merge; per-role object policies on one reusable object type |
| V3 | Palantir Ontology Overview (Palantir, 17 Nov 2025) https://www.youtube.com/watch?v=YDAxITCNcko | **Transcript blocked (source_blocked)**; not analysed | — |
| V4 | **Introduction to Unity Catalog Metrics** (Databricks, DAIS 2025, 7 Jul 2025) https://www.youtube.com/watch?v=gMCFWSTgUoQ | 4:15 certify metric views so search finds the certified one among "100 columns revenue"; 6:50 lineage shows where a metric is used (dashboard, notebook, pipeline), certification gets search boost and appears in lineage; 15:00 "it is right now in YAML but all the expressions … are in SQL": source, joins, dimensions, measures; 18:15 composed measure (ratio of measures), trailing 7-day window measure; 23:55 UI authoring without YAML in progress; 25:15 query plan visible | Metric = governed, certified, lineage-tracked asset; composed + window measures needed in v1 grammar |
| V5 | **Unlocking Data Intelligence: A Beginner's Guide to Unity Catalog** (Databricks, 7 Jul 2025) https://www.youtube.com/watch?v=MEvGX-E_H2U | 6:50 and 9:01 access controls, lineage and monitoring "in one place"; 29:55 demo: user sees masked phone numbers, inspects policy: catalog-wide ABAC rule matching tag `SSN`, applies masking function unless in admins group | Policy explainability: users can see *which* tag-based rule masked a value — build "why can't I see this?" into entity/catalog pages |
| V6 | **AI-Powered Data Discovery and Curation With Unity Catalog** (Databricks, 7 Jul 2025) https://www.youtube.com/watch?v=YT3ldxhBwgA | 10:35 certified/deprecated tags surfaced in search and authoring, influence ranking; 24:00 request access from asset with message; certified + usage boosts search; 34:35 Discover page by business domains, curated by humans or algorithms (sparkle) | Search ranking = certification + usage; domain-first discovery home |
| V7 | **Atlan Product Tour: Mastering Data Lineage & Impact Analysis** (Atlan, 11 Dec 2025) https://www.youtube.com/watch?v=YDgYgEtm0f8 | 0:26 opens one level up/down; 0:43 expand all; 0:50 column-level via "view columns"; 1:11 impact report table + download; 1:31 export image; 1:53 processes are assets showing SQL | Lineage UX checklist (§6) |
| V8 | **Atlan Product Tour: Mastering the Governance Center** (Atlan, 11 Dec 2025) https://www.youtube.com/watch?v=AgCpP5vXJM0 | 0:29 personas/purposes; 0:46 "a purpose is tied to a tag"; 1:20 forms tied to governance workflows; 2:08 playbooks: filter rules + bulk actions (PII tag on columns containing "email"); 2:40 README templates; 3:26 badges; 3:43 custom metadata; 4:07 options lists | Admin IA; playbooks as proposal-backed bulk ops |
| V9 | **What Does Atlan Do? The Context Layer for Enterprise AI** (Atlan, 30 Jun 2026) https://www.youtube.com/watch?v=GhtLIRsbUV8 | 1:53 catalog >30 days behind becomes "a liability"; 2:29 "A data catalog is an index. What enterprises need is a world model"; 4:46 glossary in same graph as assets, certification travels with linked assets; 5:12 MCP server exposes governed graph; 5:31 Iceberg-native context lakehouse | Freshness is a first-class signal: show "last verified" on every definition and asset; expose catalog via MCP with policies applied |

Counted: 8 transcripts analysed (V1, V2, V4–V9); 1 blocked (V3).

---

## 8. Visual references (official, link only — not committed)

| Caption | URL |
|---|---|
| Object Explorer home (search A, groups B–D, preview E) | https://www.palantir.com/docs/resources/foundry/object-explorer/home_general.png |
| Object type group graph | https://www.palantir.com/docs/resources/foundry/object-explorer/home_object_type_group_graph.png |
| Object type preview | https://www.palantir.com/docs/resources/foundry/object-explorer/home_object_type_preview.png |
| Vertex system graph (notional data) | https://www.palantir.com/docs/resources/foundry/vertex/vertex_overview-system_graph.jpg |
| Workshop module example | https://www.palantir.com/docs/resources/foundry/workshop/overview-object-apps-workshop-module.png |
| Quiver overview | https://www.palantir.com/docs/resources/foundry/quiver/quiver-overview.png |
| Marking inherited along file hierarchy | https://www.palantir.com/docs/resources/foundry/security/marking-file-inheritance.png |
| Scoped session picker | https://www.palantir.com/docs/resources/foundry/security/scoped_session_login_example.png |
| UC lineage overview | https://docs.databricks.com/aws/en/assets/images/uc-lineage-overview-96ca9004e65531e65b9dfdb4f30473d6.png |
| UC lineage details panel | https://docs.databricks.com/aws/en/assets/images/uc-lineage-details-598f25ffcce29065c3f5e9117f01e62d.png |
| UC column lineage | https://docs.databricks.com/aws/en/assets/images/uc-column-lineage-c8dfa626d400501fd428b1606ad74e7c.png |
| Governed tag assignment dialog | https://docs.databricks.com/aws/en/assets/images/assign-governed-tags-26c797aeffc17392f5fd1cf05172d39e.png |
| System tags list | https://docs.databricks.com/aws/en/assets/images/system-tags-9bedb7f5e51e6b016cd8c5a8f816aa1c.png |

Atlan docs pages read did not expose image URLs in fetched text; use the product-tour videos (V7, V8) as visual reference. **Unverified**: Atlan screenshot URLs.

---

## 9. Top 10 recommendations

**For C (ontology engine)**
1. Replace `ActionType.modifies/side_effects` with typed `rules` + value sources; validator enforces function-rule exclusivity and the three invalid combinations; derive `modifies` (§4.3, P23).
2. Add `struct` DataType with optional `main_field`, plus `multi_valued` + `reducer`, storing per-value source/recorded_at/assertion (§4.2, V1).
3. Add `forward_name/inverse_name` and `backing` (foreign_key | object-backed) to `LinkType`; reject M:N without backing (§4.4, V1).
4. Markings: AND semantics across type/property/value, inheritance into derived outputs, `expand_access` to remove, agent scoped sessions (§4.7, P24).
5. `io.rs`: allow an unhashed `meta` sibling, partial export by type list, import → change proposal (never direct apply), and a generated JSON Schema (§4.8).
6. Add `metrics` (D15-shaped, restricted expression language, link paths instead of joins, certification, one glossary term per formula) — or reserve the key now and implement in M3 (§4.5).

**For J (frontend)**
7. Entity Explorer = Object Explorer pattern: grouped types + favourites, type-ahead (types/properties first), preview split, saved explorations, bulk actions that become one approval (§6, P26).
8. Lineage and Knowledge Graph share one graph component behaviour: 1 hop up/down default, per-node `+`, expand-all with cap, edge → details split, column toggle, masked nodes, time range, impact table + CSV, image export (§6, D14, V7).
9. Catalog asset 360 with certification badge + search boost, request access, "why is this masked?" policy explainer, domain-first discover home, governed-vs-other tag picker (§6, V5, V6, D16).
10. Glossary tree (glossary → category → term) with typed relation panel and an app-exported import template; metric pages with form ⇄ YAML toggle and inline server validation (§6, A2–A4, D15).

---

## 10. Gaps and unverified items
- Palantir Ontology roles page and object-sets page returned 404 at the URLs tried; ontology permission details rely on the proposal's earlier reading (P1, P12).
- Palantir ontology export: only the public API metadata shape (`OntologyFullMetadata`) was verified (P25); no public file export format was found. Ontology Manager's own export/import format is **unverified**.
- Atlan typedef inheritance below `Asset` (e.g. `Catalog`/`SQL` intermediate types) not verified beyond "`Table` inherits from `Asset`" (A1).
- Unity Catalog "Unity Ontology" pages were not re-read; proposal D1–D4 stand.
- V3 transcript unavailable (blocked); not used.
