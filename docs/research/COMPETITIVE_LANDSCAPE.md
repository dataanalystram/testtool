# Wigmore Axiom ("Mother") — Competitive & Architectural Landscape

**Date:** 30 Dec 2026 · **Scope:** 70+ players (counting each YC/seed company) and 9 open standards/projects across 8 groups · **Sources:** `LANDSCAPE_SOURCES.md` (IDs `S01`…`S190`).
**Extends, does not repeat:** `MOTHER_E2E_ARCHITECTURE_PDF.md` §"The market, and who else is in it" (Outlit, FunnelStory/Odie/Velaris, Gainsight, ZoomInfo, Agentwork, Graphlit, YC company-brain table) and `rx/FINDINGS_RUN1.md` (Palantir / Databricks / Atlan / Celonis / Edra internals). Those players appear here only with *new* facts.

### Reading rules
- **Fact** sentences end with a source ID. Most sources were read as search excerpts (marked **E** in the sources file); two were fetched in full (S08 Snowflake, S46 Databricks). Re-check any number before putting it in front of a customer or investor.
- **Inference** is marked `▲ Inference:` — my judgement, not a vendor claim.
- **Threat** = threat to Axiom's *first wedge* (revenue/customer intelligence across SaaS tools with governed actions and evidence) **and** to the long-term platform thesis. Scale: 🔴 High · 🟠 Medium · 🟢 Low.
- Axiom recap (from the directive): connectors → schema discovery → ontology → catalog/lineage → entity resolution → governed agents/actions → measured outcomes with independently inspectable evidence; PostgreSQL-first, Rust, BYOC, no vendor lock-in.

---

## 1. Executive summary (one page)

1. **The category became real in 2026, and every platform now ships an "ontology/context layer + MCP + agent governance" stack.** Microsoft (Fabric IQ ontology + Agent 365, S01–S07, S175), Snowflake (Business Ontology + Cortex AI Gateway, 3 Nov 2026, S08), Databricks (Unity Ontology, open-sourced 16 Dec 2026, S46), Google (Knowledge Catalog context graph, S17), Salesforce (Agent Memory + Agent Identity, 3 Dec 2026, S25), Palantir (user-scoped Ontology MCP, 3 Dec 2026, S41), SAP, ServiceNow and Oracle all have a version. "We give agents business context" is no longer a differentiator.
2. **The converged reference architecture is now visible** (§4): governed definitions ranked above learned context; context permissions inherited from data permissions; MCP for read, a policy gateway for every tool call; agents propose, stewards approve; evals measure accuracy per domain; open formats (Apache Ossie, ODCS, RDF/OWL) for portability. Axiom should adopt this pattern, not invent a new one.
3. **Open source is commoditising the "draft an ontology from metadata" step.** NVIDIA Auto Ontology (Apache-2.0, Postgres + pgvector, MCP; v1.5.0 on 22 Dec 2026, S177–S180), Unity Ontology in Unity Catalog OSS (S46), OpenMetadata 2.1 (S98), Malloy Publisher skills (S63) and Apache Ossie (S51) are all free. Axiom cannot charge for that step.
4. **What is still mostly unclaimed (§7):** (a) *instance-level* fact adjudication across rival SaaS systems, with a record of who settled each fact and a saved copy of the evidence; (b) action receipts that an auditor or insurer can check; (c) measuring outcomes (did the action move the KPI?); (d) a small BYOC footprint that runs on the customer's own Postgres, not on a warehouse they have to buy; (e) an operational ontology over SaaS *applications* (Gainsight, HubSpot, Salesforce, Skilljar) with write-actions, where most catalogs index warehouses and BI.
5. **Top 5 threats (§8):** Salesforce Agent Memory/Identity · Databricks Unity Ontology OSS + Unity Gateway · Microsoft Fabric IQ + Process IQ (Celonis) + Agent 365 · Snowflake Business Ontology + Cortex AI Gateway · GTM-native context graphs (ZoomInfo GTM Context Graph, Outlit) ahead of Palantir at the top end.

---

## 2. Landscape map

```
                       WHO DECIDES / PROVES                     ┌───────────────────────────────┐
  L6  Assurance &      AIUC-1 (cert+insurance) · Credo AI ·      │  Axiom's claim lives across   │
      governance       Collibra AI Command Center · ServiceNow   │  L2–L6 for ONE domain first   │
                       AI Control Tower · Microsoft Agent 365    │  (revenue/customer), with     │
  ───────────────────────────────────────────────────────────── │  evidence at every layer      │
  L5  Agent runtime    AWS AgentCore (Policy/Cedar, Gateway) ·   └───────────────────────────────┘
      & action gateway Snowflake Cortex AI Gateway · Databricks Unity Gateway · Palantir AIP Agent SDK ·
                       Workato Enterprise MCP · Glean MCP Gateway · Zenity/Noma/Lakera/Prompt (security)
  ─────────────────────────────────────────────────────────────────────────────────────────────────
  L4  Process &        Celonis Context Model/Apollo · UiPath Maestro · Workato AIRO/Live Process Graph ·
      outcome          Appian process+data fabric · Edra (ContextOps) · Interloom · Ontora/Sona8 (YC)
  ─────────────────────────────────────────────────────────────────────────────────────────────────
  L3  Context /        Glean Enterprise Graph · Salesforce Agent Memory · WRITER Enterprise Brain · Hebbia ·
      memory           Zep/Graphiti · Mem0 · Letta · cognee · Contextual AI · Stash · YC "company brains"
                       (Hyper, Hyperspell, Almanac, Glen, Memory Store) · Agentwork · Uvi · Modern Relay
  ─────────────────────────────────────────────────────────────────────────────────────────────────
  L2  Ontology /       Palantir Ontology · Fabric IQ Ontology · Snowflake Business Ontology · Unity Ontology ·
      knowledge graph  SAP Knowledge Graph · ServiceNow KG · Neo4j · Stardog · Graphwise · RelationalAI ·
                       TopQuadrant · metaphactory · Timbr · NVIDIA Auto Ontology · Collate Ontology Studio
  ─────────────────────────────────────────────────────────────────────────────────────────────────
  L1  Semantic /       dbt MetricFlow · Cube · AtScale · Malloy/Credible · Looker LookML · Snowflake Semantic
      metrics          Views · Databricks Metric Views · Tableau Semantics · Apache Ossie (exchange format)
  ─────────────────────────────────────────────────────────────────────────────────────────────────
  L0  Catalog /        Unity Catalog (+OSS) · Snowflake Horizon (+Select Star) · Google Knowledge Catalog ·
      lineage          Collibra · Alation · Atlan · OpenMetadata/Collate · DataHub · Oracle catalog-of-catalogs
  ─────────────────────────────────────────────────────────────────────────────────────────────────
      Data planes      Snowflake · Databricks · Fabric/OneLake · BigQuery · Oracle · Data 360 · BDC · RaptorDB
                       ▲ Axiom deliberately sits on the CUSTOMER'S Postgres + SaaS APIs, not a warehouse.
```

▲ Inference: the hyperscalers and data clouds own L0–L1 and are now pushing up into L2, L3 and L5. Specialists survive by being neutral across platforms (Atlan, Collibra, Glean, Celonis), being very deep in one domain (Hebbia, ZoomInfo, Outlit), or being open (OpenMetadata, DataHub, NVIDIA).

---

## 3. Player profiles

Format per player: **What** · **Architecture** (storage; graph vs relational; ontology model; agent access) · **Security/deploy** · **Pricing signal** · **Traction (dated)** · **Learn/adopt** · **Axiom differs** · **Threat**.

### (a) Ontology / semantic platforms

**A1. Palantir AIP / Foundry Ontology** — 🔴 (top end) / 🟠 (Axiom's mid-market wedge)
- What: an operational ontology that binds data, logic, actions and security; agents act through action types. (Internals: FINDINGS_RUN1.)
- New in Dec 2026: *user-scoped* Ontology MCP servers in MCP Hub that use the Foundry permissions customers already manage (3 Dec 2026, S41). Agents sign in with OAuth auth-code (on behalf of a user) or client-credentials (as a service user). Markings can still exclude data, and every agent action through Ontology MCP is recorded (S42, third-party). Agent SDK + Agent Manager GA: agents written in TypeScript are published as versioned Foundry resources (15 Dec 2026, S41).
- Pricing: no public list price. AWS Marketplace lists a "Foundry Unit" at $100,000/month (S43). Use is metered in compute-seconds, and AIP tokens are converted into compute-seconds (S45, 3P). The GSA perpetual licence is $141,015.42 per core, unchanged since 2013 (S44, 3P).
- Traction: Q3 2026 revenue $2.313B, +96% y/y; US commercial $984M, +148%; 212 deals ≥$1M in the quarter (S40).
- Learn: (1) treat the agent as an MCP client of the ontology, with a *user-scoped* server so the caller's permissions apply without a second permission system; (2) version agents as governed artifacts; (3) log every agent action against ontology objects.
- Differs: Palantir needs a full platform programme (▲ Inference: a $250k+/yr entry point plus forward-deployed engineers). Axiom is BYOC on Postgres, resolves facts across rival SaaS tools, and keeps an evidence snapshot per fact.

**A2. Microsoft Fabric IQ (Ontology) + Microsoft IQ + Agent 365** — 🔴
- What: Fabric IQ = Ontology (preview) + semantic model + graph engine + data agent + operations agent (S03). The ontology defines entity types, properties, relationships, rules and metrics, and *binds* them to OneLake data. It stores definitions and bindings and is not itself a query engine (S01).
- Architecture: Power BI DAX measures carry into the ontology's context; business rules are written in natural language (S04, S07). The Ontology Agent runs Discover → Draft → Validate → Apply and queries in DAX, KQL, SQL or GQL (S05). NL2Ontology turns questions into structured queries (S01). Agents reach it as an Ontology MCP server, through Copilot Studio via Agent 365, or as a Foundry IQ knowledge source (S02, S04). At Ignite (Nov 2026) Microsoft added namespaces, inheritance, reusable properties and NL rules (S07), plus "Microsoft IQ" business plugins (S06). Process IQ brings Celonis' Context Model and Apollo natively into Fabric (16 Dec 2026, S128).
- Governance: Agent 365 governs MCP servers, including those behind third-party gateways, and local and shadow agents (S175). Third-party agents (Agentforce, Claude, OpenAI, Google) sync into the registry, each with its own Entra Agent ID (S176).
- Pricing: ontology still preview. Agent 365 / M365 E7 GA from 1 May 2026 (S191); Agent 365 registry is a core capability included with a Microsoft cloud subscription (S192, 3P); no ontology price found.
- Learn: Discover→Draft→Validate→Apply is the right shape for the ontology-proposal UX; bind ontology to data rather than copy; carry existing BI measures in rather than redefine them; give each agent its own directory identity.
- Differs: Fabric-centric, with data bound to OneLake. ▲ Inference: customers whose operational truth sits in SaaS tools (Gainsight, HubSpot, Skilljar) rather than Fabric are under-served, and Microsoft does not adjudicate rival-source facts.

**A3. Snowflake — Semantic Views, Horizon Context, Business Ontology, Cortex Agents, Cortex AI Gateway** — 🔴
- What (fetched, S08, 3 Nov 2026): Business Ontology governs the *official meaning* of a term, Semantic Views *calculate* it, and Cortex Sense *infers* what is not defined. Human-approved ontology definitions take precedence over competing inferences. Every change is logged, so "what did net revenue mean in Q2 and who signed off" is a lookup. Definitions can be migrated from a third-party catalog in one guided CoCo session and arrive marked as drafts for owners to approve.
- Cortex AI Gateway (S08): one policy front door for agents' MCP tool calls, with identity propagated and every call authorised before it runs (public preview), abuse detection over whole agent trajectories (private preview), observability kept in the customer's own account (GA), cost attribution and hard caps (GA), and Cortex Sandboxes for agent code (private preview).
- Horizon Context: metadata connectors for Postgres, SQL Server, Tableau, Power BI and dbt; an OpenLineage API; built on Select Star (S09, S13, S15). Semantic View Autopilot GA (3 Feb 2026, S10). Composable and caller's-rights semantic views (preview, 11 Dec 2026, S14). Managed MCP server GA with OAuth and RBAC (4 Nov 2025, S11). Native Apps can ship agents and MCP servers (GA, 7 Aug 2026, S12).
- Learn: copy the three-way split *meaning / calculation / inference* with a precedence rule; the "who signed off on Q2" audit lookup; cost caps per agent; keep observability in the customer's account (matches BYOC).
- Differs: needs Snowflake as the data plane. Its "definition" is about the *term* (what revenue means), not about *which system is right* for a given customer record. ▲ Inference: that per-record adjudication is Axiom's gap to fill.

**A4. Databricks — Unity Catalog, Unity Ontology (open source), Metric Views, Unity Gateway** — 🔴
- What (fetched, S46, 16 Dec 2026): Genie Ontology renamed to Unity Ontology and built into Unity Catalog. It holds *modeled* knowledge (Domains, Pages, Metric Views) and *learned* Ontology Snippets. OntoRank scores authority, and governed definitions win. Learned snippets inherit the permissions of the assets they came from, and revoking a table access immediately hides the derived context. Agents use the MCP tools `ontology_search`, `ontology_submit_feedback` and `ontology_create_page` (draft for steward review). There is an Ontology Management API for ontology-as-code, import/export in RDF, OWL, OKF and Ossie ("coming soon"), and an initial open-source implementation on a branch of Unity Catalog OSS. Databricks claims Genie with the ontology answered 91% of questions correctly vs 45% and 58% for two frontier agents (vendor benchmark with Turing, S46).
- Also: cross-engine ABAC enforced through the Iceberg REST scan APIs (Beta, S48); Business Semantics GA, with Metric Views being open-sourced into Spark (S49); UC OSS 0.8.0 adds OPA authorization and S3-compatible storage (S47).
- Learn: this is the clearest public design of a governed context layer. **Adopt nearly verbatim:** the modeled vs learned tiers, the authority score, ACL inheritance for derived context, and the agent feedback and draft-page loop.
- Differs: governed inside the lakehouse catalog. ▲ Inference: it does not settle conflicts between operational SaaS systems at the record level, and it records no outcome measurement or action receipts.

**A5. Google — Looker semantic layer, Knowledge Catalog, Gemini Enterprise, BigQuery** — 🟠
- Knowledge Catalog ingests LookML, BigQuery Graph, dbt MetricFlow, Snowflake Semantic Views, Databricks Metric Views and SAP CSN into a single context graph "without moving data or rewriting business logic" (GA, 29 Oct 2026, S17). A Looker-managed MCP server is built in (S16). Looker agents are published into Gemini Enterprise over A2A (S19). BigQuery federated query keeps IAM and row-level security, because queries run with the user's credentials (S18).
- Learn: ingest other vendors' semantic models rather than compete with them. Axiom should *read* MetricFlow, Semantic Views, Metric Views and Ossie, not ask customers to redefine metrics.
- Differs: Google-cloud-centric; analytics-first, not action-first.

**A6. AWS — Bedrock AgentCore, Neptune, Quick Suite, AWS Context** — 🟠
- AgentCore Policy GA (3 Mar 2026): Cedar policies, authored in natural language or in Cedar, are attached to a Gateway that intercepts each agent→tool call outside the agent's code (S20). Agent/workload identity: Cedar can match `originIdentity` so one agent can be allowed or denied even when several share an IAM role (S23). AgentCore, AWS Context and AWS Quick store their graphs in Neptune (S21). Quick builds a *per-user* knowledge graph (S24) and launched with 50+ connectors (S22).
- Learn: **Cedar** (open source, Rust) is a strong fit for Axiom's action-authorisation engine. It is written in Rust, analysable, and lets security teams author policy outside the agent.
- Differs: AWS-only runtime; its graph is personal context, not a governed enterprise ontology.

**A7. Salesforce — Data 360, Tableau Semantics, Agentforce, Agent Memory, Agent Identity** — 🔴 (most direct for the revenue wedge)
- Agent Memory (GA 3 Dec 2026): built on Data 360, it adds a knowledge graph plus a shared, governed memory that captures facts, preferences and learnings as agents work. Context Assembly applies permissions on each request. It is open to Agentforce and to Claude, ChatGPT, Copilot and Gemini through APIs, SDKs and MCP (S25). Agent Identity gives each agent its own identity with Scoped Access, bounded by the employee it acts for. GA for third-party agents acting for employees on 8 Dec 2026 (S25, S26).
- Architecture: Data 360 runs on Apache Iceberg. Data lake objects map to data model objects, which form the canonical Customer 360 model (S28). Memory can read data in place in Snowflake, Databricks, AWS and Microsoft (S26).
- Pricing: Agent Memory is metered in Flex Credits; Agent Identity is included in the platform (S26). Data 360 lists at $500 per 100k Flex Credits or $240 per 1k profiles per year (S27, 3P).
- Learn: give each agent its own identity, capped at the human it acts for, and a cross-agent memory that remembers what customers already said. Both are now baseline expectations.
- Differs: strongest where Salesforce is the main system (already flagged in the PDF). Axiom's case is neutrality *between* Salesforce, Gainsight, HubSpot, Zendesk and Skilljar, plus settled facts and evidence.

**A8. SAP — Business Data Cloud, Knowledge Graph, Joule Agents** — 🟢 (unless the customer is SAP-heavy)
- The SAP Knowledge Graph structures 7.3M data fields and 452k tables into an explicit ontology (S29). It is "a semantic map, not another data store", meaning it maps business objects, APIs and data products rather than replicating data (S31). Customer-specific KG extension is planned for GA in Q1 2027 (S30). SAP Reltio is mentioned in the BDC context for entity profiles (S32).
- Learn: an ontology over APIs and data products, used as a *routing map* that tells an agent which API to call and how to read the result, keeps the ontology small and points agents at the right action endpoints. Axiom's connector ontology should model API capabilities, not only objects.

**A9. ServiceNow — RaptorDB, Workflow Data Fabric, Knowledge Graph, data.world, AI Control Tower** — 🟠
- RaptorDB is a column-store database for high-volume workflow transactions; together with Workflow Data Fabric it provides "contextual intelligence" (S33). WDF reaches external data zero-copy, and WDF tables join the Enterprise Graph (S36). The Context Engine launched at Knowledge 2026 (S34). AI Control Tower discovers, observes, governs, secures and measures AI across 30+ third-party integrations (S35). data.world was acquired in 2025 (S33 context).
- Learn: pairing the *system of action* with governance and *measurement* of AI value. ServiceNow already sells "measure" as one of its five AI Control Tower pillars.
- Differs: ITSM/CMDB-centred; customer and revenue SaaS data is peripheral.

**A10. Oracle — AI Database 26ai, Agent Engine, Private Agent Factory, Autonomous AI Lakehouse** — 🟢
- Agent Engine (GA, 26 Oct 2026) runs agent workflows *inside the database*, with transactional consistency and governance, and supports Open Agent Specification (S37). Private Agent Factory 26.10 adds Deep NL2SQL with a Business Knowledge Graph and shows users the SQL for review (S38). The lakehouse offers a "catalog of catalogs" across Unity, Glue and Polaris (S39).
- Learn (strong for Axiom's Postgres-first choice): agent state, tool results and memory can live *in the same transactional DB as the data*. Combined with an outbox and durable workflows, this gives exactly-once action semantics and a single audit trail. ▲ Inference: replicate the idea in Postgres (pgvector + Apache AGE or SQL graph + DBOS/Temporal), not Oracle's product.

### (b) Semantic layers & exchange formats

| # | Player | What / architecture | Agent access | Deploy & licence | Traction / pricing (dated) | Learn / differ | Threat |
|---|---|---|---|---|---|---|---|
| B1 | **dbt MetricFlow** | Metric definitions compiled to multi-dialect SQL; reference implementation for OSI (S52) | dbt Semantic Layer APIs/MCP | Apache-2.0 since 14 Oct 2025 (S52); dbt Core ≥1.12 reads OSI docs (S53) | — | Read MetricFlow definitions; do not re-model | 🟢 |
| B2 | **Cube** | Semantic layer (Cube Core OSS) + Cube Agentic Analytics (GA 29 Oct 2025) (S54, S55) | MCP + APIs | Core open source; Cloud commercial | Series B $25M, Feb 2024 (S56) | Semantic Model Agent drafts models; customer-facing embedded analytics | 🟢 |
| B3 | **AtScale** | Universal semantic layer; ACE computes metrics; CoModel drafts SML (YAML, open) with human review; Canary attests AI accuracy (S58) | MCP (`list_models`, `run_query`, `get_outbound_queries` returns exact SQL) | Self-hosted; priced by deployed metrics (3P) | Largest equity round, led by Snowflake Ventures, 18 Dec 2025 (S57); #1 BIRD-Interact 55.61% (S59) | **Lesson:** the LLM *picks* the metric and the engine *computes* it. AtScale's own analysis shows an ontology alone barely helped (57.9→59.2%) while a semantic layer reached 92.9% (S60, vendor). Return the SQL as evidence | 🟢 |
| B4 | **Timbr** | SQL-native ontology = virtual KG over existing DBs; relationships replace JOINs; does not store data (S61) | MCP `query_data`/`ask_question`/`generate_sql`; RLS and masking enforced (S62) | Self-hosted; on request | — | Closest "ontology-in-SQL" analogue to Axiom's Postgres approach; differs: no actions or entity resolution | 🟠 |
| B5 | **Malloy / Credible** | Malloy = semantic + query language (Looker founder); Publisher serves models over MCP + REST (S64) | 5 MCP tools + 30 agent skills open-sourced Jul 2026 (S63) | MIT; Linux Foundation project (S65) | — | Shipping *skills* alongside tools; models as code | 🟢 |
| B6 | **Apache Ossie (ex-OSI)** | Vendor-neutral YAML/JSON semantic model exchange; v1 spec 27 Jan 2026 (S50); Apache Incubator, renamed Jul 2026 (S51) | n/a (format) | Apache-2.0 | 54 vendors in the working group (S09) | **Adopt** as Axiom's metric/semantic import-export format | — |

### (c) Knowledge graphs / ontology tools

| # | Player | Architecture | Agent access | Deploy | Traction (dated) | Learn / differ | Threat |
|---|---|---|---|---|---|---|---|
| C1 | **Stardog** | RDF/SPARQL; query-time reasoning; *virtual graphs* over 20+ sources left in place; SQL endpoint for BI (S66) | Voicebox NL→SPARQL; MCP server (S66) | Cloud + self-managed | ~$29.3M raised (S70, 3P) | Virtualisation over copying; differs: regulated-industry KG, no SaaS-action layer | 🟢 |
| C2 | **Graphwise** (Ontotext GraphDB + PoolParty) | RDF; materialised inference at write time (S66); GraphDB 12, GraphRAG 2.0 (2 Dec 2026, S69) | MCP | Self-managed/cloud | Oakley Capital majority stake 19 Aug 2026; 200+ customers (S67); valued >€200M per press sources (S68, 3P) | Taxonomy+KG governance tooling; PE ownership → mid-market push | 🟢 |
| C3 | **RelationalAI** | Relational KG + reasoners (rules, graph, GNN predictive, optimisation) running *inside* the customer's Snowflake account as a Native App (S71, S72) | Cortex Agent custom tools | In-account (Snowpark Container Services) | $22.5M from Snowflake & AT&T Ventures, Dec 2025 (S71); ~$25.2M ARR 2024 (S73, 3P) | **Running inside the customer's account** inherits their controls (matches BYOC); prescriptive reasoning (optimisation) is a step past "answering" | 🟠 |
| C4 | **TopQuadrant** (TQ Data Foundation, ex-TopBraid EDG) | RDF named graphs per collection; OWL/SKOS/**SHACL** validation; sandboxed change workflows with approval; full change log (S75) | MCP (S75) | Self-hosted/cloud | Renamed 18 Feb 2026 (S74) | **Adopt** sandbox→review→merge for ontology changes; SHACL-style shape validation | 🟢 |
| C5 | **metaphactory** (Digital Science) | Model→Map→Access: ontology editor, R2RML mappings, Ontopic virtualisation over Snowflake/Databricks/BigQuery (S76); semantic-layer *governance agent* flags schema drift and recommends mapping fixes (6.1/6.2, S77) | metis agents; SPARQL | Self-hosted | 6.2 on 15 Dec 2026 (S77) | **Schema snapshots + drift detection that re-checks mappings** is exactly Axiom's schema-discovery need | 🟢 |
| C6 | **Neo4j** (Aura Agent, MCP for Aura) | Labelled property graph; Aura Agent auto-builds agents from the graph schema/ontology; hosted MCP per instance (S78, S79) | Hosted MCP: get schema, read/write Cypher (S79) | Aura cloud; self-managed | >$200M revenue in 2024; $100M GenAI investment (S80, 3P) | GraphRAG retrieval patterns; differs: graph DB vendor, not governance or actions | 🟠 |
| C7 | **Kumo** → NVIDIA | Relational foundation model (KumoRFM-2) predicts directly over multi-table data, keeps temporal order, needs no feature engineering (S81) | NL predictive queries | — | Reported acquired by NVIDIA ~3 Jun 2026, >$400M (S82, 3P) | ▲ Use as a *risk/propensity* engine behind Axiom's churn/expansion signals instead of hand-built ML | 🟢 |
| C8 | **NVIDIA Auto Ontology** | Drafts an ontology from schemas, metadata and query history; reconciles definitions; serves via MCP/CLI/API; Ossie export (S177). Internals: Postgres + pgvector catalog, nine read-only MCP tools, LangGraph text-to-SQL (S180, 3P) | MCP (read-only) | Apache-2.0; Docker/Helm; v1.5.0 22 Dec 2026 (S178) | ~10k GitHub stars within 3 weeks (S180, 3P) | **Commoditises Axiom's "propose ontology" step.** Its stack (Postgres + pgvector) is close to Axiom's; consider using it *as a component* | 🟠 |

### (d) Catalogs & governance

| # | Player | What's new (dated) | Architecture / agent access | Deploy | Traction | Learn / differ | Threat |
|---|---|---|---|---|---|---|---|
| D1 | **Collibra** | AI Command Center (May 2026); Guardian Agents + **Agent Contracts** GA, which supervise each agent action against contract rules in real time (4 Dec 2026, S83); MCP Gateway runtime enforcement, tools classified read/write and internal/external (S85); deterministic "governed context compiler" (S84); acquired trail ML (5 Oct 2026, S86); verified connector in Claude marketplace (S187) | Collibra Knowledge Graph; MCP server | SaaS | Gartner-tier incumbent | **Adopt:** classify each tool by read/write and internal/external; per-agent contracts | 🟠 |
| D2 | **Alation** | AIOS (14 Jul 2026, S87); +Ontologies and AI Governance (17 Sep 2026, S88); Console in Claude, Copilot and Codex, with proposed catalog changes reviewed in MCP Apps cards (preview, S89) | Hosted MCP, OAuth per user; Agent Studio with evals | SaaS | $340M raised total; >$1.7B val in 2022 (S90, 3P) | "Review the proposed change inside the agent host" UX | 🟢 |
| D3 | **Atlan** (adds to run 1) | Context Agents draft descriptions, terms, metrics and ontology with confidence scores; experts certify; MCP usage grew 58× (S91); Trident shared context workspace + open **AI Registry** spec, Apache-2.0 (28 Oct 2026, S92); moved its data platform to DuckDB on S3, ~40% lower cost (S93) | Metadata lakehouse; MCP | Single-tenant SaaS / customer-hosted runtime (run 1) | Gartner MQ Leader (3 Dec 2026, S94); ~$206M raised, $750M val May 2024 (S95, 3P) | Confidence score on every generated fact; DuckDB-on-object-storage for metadata analytics | 🟠 |
| D4 | **OpenMetadata / Collate** | OM 2.0 "Open Context Layer" (25 Aug 2026, S96); OM 2.1 adds MCP graph tools `sparql_query`, `entity_neighborhood` (S98); Collate 2.1 Ontology Studio with typed relationships bound to data, memories → proposed terms → reviewer approval (S97); ODCS contract reviewers (S98 context) | Knowledge graph + MCP | Apache-2.0 OSS + SaaS | Collate ~$14.8M raised (S99, 3P) | **Free, self-hostable competitor for Axiom's catalog layer.** Possibly embed rather than rebuild | 🟠 |
| D5 | **DataHub** | MCP built into Core 1.10 (10 Dec 2026, S100); Cloud Context GA with **domain-scoped context + persistent Context Evals** (28 Oct 2026, S101) | Event-driven metadata graph; MCP | Apache-2.0 OSS + Cloud | $35M Series B, $65M total (May 2025, S102) | **Adopt** "start with one domain, prove accuracy with evals, then expand", which matches the PDF's narrow-wedge plan | 🟠 |
| D6 | **Unity Catalog OSS** | 0.8.0 adds OPA authorization and S3-compatible storage (S47); Unity Ontology branch (S46) | REST/OpenAPI; Iceberg REST | Apache-2.0; LF AI & Data sandbox (S103) | — | ▲ Could serve as an *optional* catalog backend for Axiom customers on lakehouses | 🟠 |
| D7 | **Select Star** → Snowflake | Agreement to acquire team and tech, 24 Nov 2025 (S15); now the basis of Horizon Context (S13) | Metadata connectors, lineage | Folded into Snowflake | — | Shows independent catalogs get absorbed by data clouds | 🟢 |

### (e) Context layers / memory for agents

| # | Player | Architecture | Agent access | Deploy / pricing | Traction (dated) | Learn / differ | Threat |
|---|---|---|---|---|---|---|---|
| E1 | **Glean** | Enterprise Graph (people, projects, permissions) + hybrid index across 250+ apps (S105); MCP server + MCP Gateway with tool search (S107) | MCP host & server | Per-seat Core Suite or Full Consumption (Core Usage + Model Hub) (S106) | $300M ARR 28 May 2026 (S104); ~ $400M ARR, Databricks held informal talks (18 Dec 2026, S105, 3P) | Permission-aware retrieval at scale; differs: documents and people, not governed structured facts or actions | 🟠 |
| E2 | **WRITER** | Palmyra models + graph-based RAG; Enterprise Brain = governed context + team Agent Memory (9 Sep 2026, S112) | Agent Builder | SaaS | $1.9B val (Nov 2024), no later priced round (S113, 3P) | Marketing/revenue teams; content-centric | 🟢 |
| E3 | **Contextual AI** | RAG 2.0 + Agent Composer orchestration (26 Jan 2026, S114) | — | — | Google DeepMind licensed tech and hired 20+ researchers incl. CEO (May 2026, S115, 3P) | Talent acqui-licensing of context startups | 🟢 |
| E4 | **Hebbia** | Matrix grid over documents; firm knowledge graphs with every connection traced to source; autonomous agents (private beta, 2 Dec 2026); Matrix inside Claude, ChatGPT and Copilot (S116) | Headless API + MCP | Finance/legal SaaS | $130M (Jul 2024), no new priced round (S117, 3P) | **Distribute inside other hosts**; cite every cell | 🟢 |
| E5 | **Zep / Graphiti** | Bi-temporal KG: each fact carries when it became true and when it stopped (S108, S111) | SDK/MCP | Graphiti OSS; Zep cloud | ~$7.4M raised (S108, 3P) | **Adopt bi-temporal validity** (valid_from/valid_to + recorded_at) for settled facts | 🟢 |
| E6 | **Mem0** | Extracted facts + vector + optional graph memory | SDK | Apache-2.0 core | $24M Seed+A (28 Oct 2025, S110) | Personalisation memory; not governed enterprise truth | 🟢 |
| E7 | **Letta** (MemGPT) | Agent harness with OS-style tiered memory | SDK | Apache-2.0 | $10M seed (Sep 2024, S111, 3P) | — | 🟢 |
| E8 | **cognee** | Self-improving KG memory from documents, Slack, Notion | SDK | Apache-2.0; enterprise deploys in customer's cloud (S111) | $7.5M seed (19 Feb 2026, S109); 70+ companies (S109) | BYOC enterprise option validates Axiom's model | 🟢 |
| E9 | **Edra** (adds to run 1) | ContextOps: reverse-engineers executable instructions from tickets and logs; tracks *executable coverage* and proposes updates when it drops (S121) | — | SaaS | $30M Series A, Sequoia (Mar 2026, S120); EQT Ventures ~$10M (16 Nov 2026, S121, S122) | **Adopt "coverage" as a north-star metric**; ex-Palantir FDE founders = strong services DNA | 🟠 |
| E10 | **Stash** (two projects) | Fergana Labs Stash: capture agent traces → reusable knowledge/skills, MIT (S123). Strands Stash (AWS Strands): file-system workspace for agent context, open source (1 Dec 2026, S124) | MCP / filesystem | OSS | — | "Agents learn from experience" is now free infrastructure | 🟢 |
| E11 | **Graphlit** (closed) | Temporal KG, 50+ integrations, durable agents (S119) | — | — | Wound down Jul 2026, offline 5 Oct 2026; "product worked, business didn't" (S118, S119) | Already in the PDF; still the clearest warning | — |

### (f) Process / outcome / orchestration

| # | Player | Architecture | Agent access | Deploy | Traction (dated) | Learn / differ | Threat |
|---|---|---|---|---|---|---|---|
| F1 | **Celonis** (adds to run 1) | Context Model GA: a living operational twin from structured, unstructured and tacit data; Task Mining and *Agent Mining* (captures agents' actions); entities for roles, metrics, risks, constraints, process models (S126). Apollo "AI harness" GA (S125). Ikigai Labs (decision intelligence) acquisition (May 2026, S127) | Agent Tools MCP asset: search, process KPIs, trigger external actions, **write decisions back** (S129) | SaaS; zero-copy on Fabric; **Process IQ inside Microsoft Fabric** (Dec 2026, S128) | Last priced val $13B (2022, S130, 3P) | **Agent Mining = treating agents as process actors whose actions are mined and measured.** Axiom should log agent actions as OCEL events | 🔴 (via Microsoft) |
| F2 | **UiPath** | Maestro orchestrates agents, robots, people and APIs (BPMN/Case/Flow, long-running) | Model-agnostic | **Agentic stack on every self-hosted option** incl. GKE and Rancher (7 Dec 2026, S131) | ARR $1.998B, +12% (Q3 FY27, S132) | Self-hosted agentic is a buyer requirement in regulated enterprise | 🟢 |
| F3 | **Workato** | AIRO multi-agent builder; Live Process Graph; Enterprise AI Control Plane; AI Registry; Agent Evals (23 Sep 2026, S134); Enterprise MCP with **Verified User Access**, where actions inherit the user's identity (S135) | MCP gateway/registry | SaaS iPaaS | FY26 ARR +35% (S133) | ▲ Most likely *execution partner or competitor* for SaaS write-actions | 🟠 |
| F4 | **Appian** | Process models give deterministic structure; data fabric = unified metadata model mapping fragmented data to shared business terms; external agents query it with row- and field-level security (S136) | MCP (bidirectional) | Cloud/self-managed | Q2 2026 revenue $203.3M, +19% (S137, 3P) | "Deterministic process around probabilistic AI" | 🟢 |

### (g) YC / seed startups, 2025–26 (context layer, company brain, revenue intelligence)

▲ Inference across the group: at least 20 funded startups now pitch a "context layer / company brain", most of them ingesting Slack, Gmail, Notion and Jira. Very few do *governed structured facts with actions and evidence*. Funding is small ($1M–$20M).

| # | Company | Pitch (dated) | Why it matters to Axiom | Threat |
|---|---|---|---|---|
| G1 | **Kaelio / ktx** (YC S25) | Open-source context layer for data agents: Markdown wiki for knowledge + YAML metric definitions, joins and grain (S138) | Wiki+YAML as the human-editable context format | 🟢 |
| G2 | **Ontora** (YC) | AI agents interview every employee continuously and turn it into a living context layer (26 Oct 2026, S139) | Tacit knowledge capture; complements system data | 🟢 |
| G3 | **Sona8** (YC) | Workflow maps from interviews and screen recordings as an agent context layer (S146) | Same | 🟢 |
| G4 | **Hyper**, **Hyperspell**, **Almanac**, **Memory Store**, **Glen** (YC) | Company brains that dedupe and keep conflict-free context across tools; Glen shares agent session history org-wide (S140, S143, S142, S147, S144) | Crowded; differ on governance and actions | 🟢 |
| G5 | **Clean** (YC) | Revenue intelligence for agents and sellers: predicts B2B transactions from thousands of signals (9 Dec 2026, S141) | Same buyer as Axiom's wedge | 🟠 |
| G6 | **Trace** (YC S25) | Org knowledge graph + workflow orchestration; $3M seed (26 Feb 2026, S145) | — | 🟢 |
| G7 | **Graphify Labs** (YC S26) | Code knowledge-graph control plane; runs fully air-gapped on-prem (S148) | Air-gapped demand signal | 🟢 |
| G8 | **Interloom** | Context Graph of how experts resolve cases; $16.5M seed (Mar 2026, S149) | Decision traces as context | 🟢 |
| G9 | **Solid** | Auto-generates, tests and maintains semantic models / context graph; $20M seed (19 Feb 2026, S150) | Directly overlaps "automatically propose ontology" | 🟠 |
| G10 | **Cirql One** | Business context layer extracted from SAP as "Business Data Products"; €5M (30 Apr 2026, S151) | ERP-specific extraction wedge | 🟢 |
| G11 | **Uvi** | Context reasoning layer with permissions carried through context; $7.5M (14 Oct 2026, S152) | — | 🟢 |
| G12 | **ScopedLayer** | Serves each agent only the slice of governed definitions it may see; $1.1M (Nov 2026, S153) | Per-agent context scoping | 🟢 |
| G13 | **Modern Relay** | Context graph on customer infrastructure + open-source Omnigraph DB; $3M (Apr 2026, S154) | Customer-owned infra positioning | 🟢 |
| G14 | **SageOx** | Shared context of decisions/intent for human+agent teams; $15M seed (6 May 2026, S155) | — | 🟢 |
| G15 | **Tribal AI** | "Metadata-native" agents that map a system of record's objects, automations, permissions and dependencies; $10M (20 May 2026, S156) | **Closest to Axiom's SaaS schema-discovery + action layer** | 🟠 |
| G16 | **Outlit** (adds to PDF) | Customer Context Graph resolves identities and accounts with source evidence; "action contracts" before an agent touches CRM or billing (S157, S158); SOC 2 claim is a vendor statement with no public trust centre found (S159, 3P) | Closest rival in the wedge (per PDF) | 🔴 |
| G17 | **ZoomInfo GTM Context Graph** (adds to PDF) | 16 patented linkages resolve CRM, marketing, warehouse and third-party records to one company, keep subsidiaries linked through M&A, and tie calls and emails to contacts (3 Dec 2026, S160) | **Entity resolution at GTM scale with external reference data**: Axiom cannot match its reference data | 🔴 |
| G18 | **Agentwork** (adds to PDF) | EU-hosted company brain that notifies the right people when a Drive policy conflicts with a Teams message; €4.1M (2 Dec 2026, S161) | **Closest to "settled facts via human adjudication"**, but on documents, not records | 🟠 |

### (h) Agent governance / security / assurance

| # | Player | What (dated) | Learn / differ | Threat |
|---|---|---|---|---|
| H1 | **Credo AI** | Registry treats agents, MCP servers and platforms as first-class records linked to use cases (17 Nov 2026, S168); Agent Governor installs governance-as-code into the agent *harness* (Claude Code hooks first; research preview 14 Jul 2026, S169); maps AIUC-1 to agents (S170) | Partner: Axiom should *export* its evidence into Credo/Collibra-style registries | 🟢 (partner) |
| H2 | **Zenity** → F5 | $125M Series C (3 Aug 2026, S163); F5 to acquire (announced 3 Dec 2026, ~$700M reported, S162, S167, 3P) | Security layer consolidates into network/security vendors | 🟢 |
| H3 | **Noma Security** | $100M Series B (31 Jul 2025, S164); agent access control | — | 🟢 |
| H4 | **Lakera** → Check Point | Completed 22 Oct 2025, ~$201.8M (S165) | Runtime prompt-injection guard as a buyable component | 🟢 |
| H5 | **Prompt Security** → SentinelOne | Agreement 5 Aug 2025 (S166) | Same | 🟢 |
| H6 | **AIUC / AIUC-1** | Standard for agents: 5,000+ adversarial scenarios; quarterly re-testing; 12-month certificate; Schellman and Coalfire auditors (S171–S174); first AIUC-1-backed agent insurance (ElevenLabs, 12 Feb 2026, S173); $40M Series A (15 Sep 2026, S171); next revision 15 Jan 2027 (S172) | **Design Axiom's evidence bundles to map to AIUC-1 controls** so customers' agents built on Axiom certify faster. Never *claim* AIUC-1 without assessment (directive §2.11) | — (enabler) |
| H7 | **Microsoft Agent 365** | Registry for Microsoft and third-party agents, Entra Agent IDs, MCP server governance incl. third-party gateways (S175, S176) | Axiom agents should register in customers' Agent 365 / Entra rather than invent identity | 🟠 |

### Open-source standards & projects implementing ontology + agents

| Standard / project | Status (dated) | Use in Axiom |
|---|---|---|
| **Apache Ossie** (OSI) | Incubating; spec 0.1.x, 0.3.0.dev (S50, S51) | Import/export metrics and semantic models |
| **ODCS v3.2.0** (Bitol, LF AI & Data, graduated 28 Jul 2026) | Adds *context for AI systems* (what agents may do, what is verified), synonyms, deprecation (8 Sep 2026, S181, S182) | Data contracts per connector object; carry "agent may / must never" into the action gateway |
| **LinkML 1.12** | Released 8 Oct 2026 (S183) | Author the core ontology in LinkML → generate JSON Schema, SQL DDL, SHACL, Pydantic, RDF |
| **OCEL 2.0/2.1** | 2.1.0pre5, 1 Oct 2026; qualified event-object and object-object links; SQLite/JSON/XML/CSV (S184); Rust4PM support (S185) | Log every agent action and business event as OCEL for outcome measurement and process mining (pm4py is AGPL, so use the format, not necessarily the library) |
| **Unity Ontology (UC OSS branch)** | Initial OSS release 16 Dec 2026 (S46) | Reference design; possible interop target |
| **NVIDIA Auto Ontology** | Apache-2.0, v1.5.0 (S178) | Candidate component for ontology drafting |
| **OpenMetadata 2.1 / DataHub 1.10** | Apache-2.0 (S98, S100) | Candidate catalog substrate; MCP tools reference |
| **Cedar** (via AWS AgentCore) | Open-source policy language (S20) | Action authorisation engine (Rust-native) |
| **Atlan AI Registry spec** | Apache-2.0 (S92) | Registry format for skills/agents/metrics artifacts |

---

## 4. The converged reference architecture (what everyone is building)

▲ Inference, synthesised from S08, S41, S46, S20, S83–S85, S91, S101, S125:

```
 sources ──► connectors (incremental, deletes, schema describe)
          ──► metadata graph (catalog + lineage)  ◄── query logs / BI defs / tickets (bootstrap)
          ──► ONTOLOGY  [ modeled (approved, owned, versioned) ▸ outranks ▸ learned (confidence, provenance) ]
                 │  bound to data in place; ACLs inherited; bi-temporal
          ──► semantic/metric engine (deterministic compute, returns SQL as evidence)
          ──► MCP read tools (search, get, explain)  +  MCP write tools (draft, feedback)
          ──► ACTION GATEWAY (agent identity ≠ user; Cedar-style policy; contracts; approvals; cost caps)
          ──► systems of record  ──► receipts / traces in customer account ──► evals & outcome metrics
```

What almost nobody in the list ships end to end, and Axiom should:
- record-level adjudication across rival systems, with who settled each fact;
- an evidence snapshot of what the agent saw;
- outcome attribution, i.e. the KPI change after an action.

---

## 5. Comparison table (capabilities, as publicly documented)

Legend: ● documented · ◐ partial/preview · ○ not found in sources read (≠ absent).

| Player | Ontology w/ relationships | Governed > learned precedence | MCP read | Agent write-back / drafts | Action gateway / policy | Agent identity | Record-level conflict adjudication | Evidence snapshot / receipts | Outcome measurement | Self-host / BYOC | OSS core |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Palantir | ● | ● | ● (S41) | ● | ● actions+perms | ● OAuth user/service | ◐ | ◐ action log | ◐ | ◐ (Apollo) | ○ |
| Microsoft Fabric IQ + A365 | ● | ◐ | ● (S02) | ◐ | ● A365 | ● Entra Agent ID | ○ | ○ | ◐ ops agents | ○ | ○ |
| Snowflake | ● (Bus. Ontology, preview) | ● (S08) | ● | ◐ draft migration | ● AI Gateway | ◐ identity propagation | ○ | ◐ observability in account | ○ | ○ | ○ (Ossie) |
| Databricks | ● | ● OntoRank | ● | ● create_page/feedback | ● Unity Gateway | ◐ | ○ | ◐ provenance | ○ | ◐ UC OSS | ● (UC OSS) |
| Google | ● context graph | ◐ | ● | ○ | ◐ | ◐ IAM | ○ | ○ | ○ | ○ | ○ |
| AWS | ◐ (Neptune graphs) | ○ | ● | ○ | ● Cedar Policy | ● workload identity | ○ | ◐ CloudWatch | ○ | ○ | ◐ Cedar |
| Salesforce | ● KG in Data 360 | ◐ | ● | ● memory capture | ● Scoped Access | ● Agent Identity | ◐ unify profiles | ○ | ◐ | ○ | ○ |
| SAP | ● (SAP-managed) | ○ | ◐ | ○ | ◐ | ○ | ○ | ○ | ○ | ○ | ○ |
| ServiceNow | ● KG | ○ | ◐ (MCP registry) | ○ | ● Control Tower | ◐ | ○ | ○ | ● "measure" | ○ | ○ |
| Oracle | ◐ Bus. KG | ○ | ● | ○ | ◐ in-DB governance | ○ | ○ | ◐ SQL shown | ○ | ● on-prem | ○ |
| Celonis | ● Context Model | ○ | ● | ● write decisions back | ◐ orchestration | ○ | ○ | ◐ Agent Mining | ● process KPIs | ○ | ○ |
| Collibra | ● KG | ● certified | ● | ○ | ● MCP Gateway, contracts | ◐ | ○ | ◐ | ○ | ○ | ○ |
| Atlan | ● | ● certify | ● | ● Context Agents | ○ | ○ | ○ | ○ | ○ | ◐ | ◐ AI Registry spec |
| OpenMetadata/Collate | ● Ontology Studio | ● reviewer | ● | ● proposals | ○ | ○ | ○ | ○ | ○ | ● | ● |
| DataHub | ◐ | ◐ | ● | ◐ | ○ | ◐ OAuth user | ○ | ○ | ● context evals | ● | ● |
| Glean | ● Enterprise Graph | ○ | ● | ○ | ● MCP Gateway | ◐ | ○ | ○ | ○ | ◐ | ○ |
| Neo4j | ● | ○ | ● | ● Cypher write | ○ | ○ | ○ | ○ | ○ | ● | ◐ |
| NVIDIA Auto Ontology | ● | ● certified terms | ● read-only | ○ | ○ | ◐ user perms | ○ | ◐ SQL+rows | ◐ eval harness | ● | ● |
| Outlit | ● customer graph | ○ | ● | ○ | ● action contracts | ○ | ◐ | ● source evidence | ◐ | ○ | ○ |
| ZoomInfo | ● GTM graph | ○ | ◐ | ○ | ○ | ○ | ● entity linkage | ◐ source per fact | ○ | ○ | ○ |
| Agentwork | ◐ | ○ | ◐ | ○ | ○ | ○ | ● asks owner (docs) | ○ | ○ | ○ (EU-hosted) | ○ |
| **Axiom (target)** | ● | ● | ● | ● | ● Cedar-style | ● | **●** | **●** | **●** | **●** | ◐ (formats) |

---

## 6. The 10 strongest lessons (adopt these)

1. **Tier knowledge, rank by authority, and let governed definitions win.** Databricks OntoRank (S46), Snowflake's "human-approved definitions take precedence over Cortex Sense inferences" (S08), and Atlan's confidence scores with expert certification (S91, S94) converge on the same rule. *Adopt:* every Axiom fact carries `tier ∈ {settled, certified, learned, raw}`, `authority`, `certified_by`, `certified_at`, `confidence`, `evidence_ref`. Retrieval orders by tier first.
2. **Context inherits data permissions, and losing access removes the derived context immediately.** Databricks learned snippets inherit source ACLs (S46); Palantir runs *user-scoped* MCP on Foundry permissions (S41); Salesforce Context Assembly checks permissions per request (S25). *Adopt:* derived facts and embeddings carry the source ACL set; Postgres RLS on `tenant_id + acl`; nightly re-validation on revocation; tests prove "revoke → disappears".
3. **Put policy outside the agent, at an action gateway, with a separate agent identity.** AWS AgentCore Policy/Cedar intercepts every tool call (S20, S23); Snowflake Cortex AI Gateway authorises every MCP call before it runs (S08); Collibra classifies tools read/write and internal/external with per-agent contracts (S83, S85); Salesforce Agent Identity is capped at the employee (S25); Entra Agent ID (S176). *Adopt:* Cedar (Rust crate) policies; agent principals distinct from human principals; action classes; dry-run → approve → execute; per-agent cost and rate caps.
4. **Agents propose, stewards approve: make the write-back loop first-class and keep the ontology as code.** Examples: `ontology_create_page` and `ontology_submit_feedback` (S46); Collate memories → proposed terms → reviewer (S97); TopQuadrant sandboxed change workflows (S75); Alation reviews changes inside the agent host (S89); metaphactory governance agent (S77). *Adopt:* every ontology, mapping or fact change is a PR-like change request with diff, reviewer, SHACL/LinkML validation and audit. Expose `propose_*` MCP tools; never auto-merge.
5. **Bootstrap from exhaust so day one is never empty.** Atlan Context Agents read SQL history, BI formulas and lineage (S94); NVIDIA drafts from schemas and query history (S177); Snowflake migrates catalogs into drafts in one session (S08); Edra reverse-engineers instructions from tickets (S121); metaphactory snapshots schemas and flags drift (S77). *Adopt:* connector describe → snapshot → LLM-drafted ontology with confidence → human certify. Re-snapshot on schedule and alert on drift that breaks mappings.
6. **Measure accuracy continuously, per domain, and sell the number.** DataHub domain-scoped Context Evals (S101), AtScale Canary attestation (S58), Edra executable coverage (S121), Workato Agent Evals (S134), the Databricks 91% claim (S46). *Adopt:* per-domain golden sets (questions + expected facts + expected actions), run on each release and nightly. Publish precision and recall for entity resolution (the PDF already notes Minro's ~80% match rate needs a person in the loop).
7. **Compute numbers deterministically: the LLM picks, the engine computes, and the SQL is the evidence.** AtScale (S58–S60: semantic layer 92.9% vs ontology-only 59.2%, vendor analysis), Timbr (S62), Malloy (S64), Oracle Deep NL2SQL shows the SQL (S38), NVIDIA returns answer + SQL + rows (S180). *Adopt:* no free-form LLM arithmetic; metrics are typed definitions compiled to SQL. Every answer stores the query text, parameters and result hash in the evidence bundle.
8. **Interoperate through open formats so the customer owns their context.** Ossie (S50, S51), ODCS 3.2 with its "context for AI" section (S181), RDF/OWL import and export (S46), OCEL 2.x (S184), OpenLineage (S09), Atlan AI Registry (S92). *Adopt:* LinkML as the source of truth for the core ontology → generate SQL DDL, JSON Schema, SHACL and RDF. Ossie for metrics, ODCS for connector contracts, OCEL for action and event logs. A one-click export is a sales argument against platform lock-in.
9. **Treat agents as process actors and close the loop to outcomes.** Celonis Agent Mining and write-back of decisions (S126, S129), ServiceNow "measure" (S35), Fabric operations agents act against business goals (S03). *Adopt:* each action emits an OCEL event linked to objects (account, contact, renewal). Each recommendation has a declared KPI and evaluation window, with a control group where possible. Report "actions → KPI change" with uncertainty, never as causal certainty.
10. **Distribute inside the hosts people already use, stay neutral, and sell an outcome to a narrow first customer.** Hebbia inside Claude, ChatGPT and Copilot (S116); Collibra in the Claude marketplace (S187); Celonis inside Fabric as Process IQ (S128); Glean as MCP host and server (S107). Business warnings: Graphlit closed though its product worked (S118, S119); Contextual AI was licence-hired by DeepMind (S115). *Adopt:* ship Axiom as a remote MCP server + Claude/Copilot connector from day one, priced on an outcome (accounts covered, risk caught) for one ICP. Register Axiom agents in the customer's Agent 365 / Entra (S175) rather than as a parallel identity silo.

Bonus (deployment): self-hosted agentic is a real buyer requirement. UiPath ships agentic on every self-hosted option (S131); RelationalAI runs inside the customer's account (S71); cognee enterprise deploys in the customer's cloud (S111); Graphify runs air-gapped (S148). This supports Axiom's BYOC design.

---

## 7. White space for Axiom

Ranked by ▲ Inference of defensibility × buyer pain.

1. **Settled facts across rival SaaS systems, at the record level.** Platforms govern *what a term means* (Snowflake, Databricks, Collibra). ZoomInfo resolves *which company is which* (S160). Agentwork asks a person when *documents* conflict (S161). None of the sources describe a governed, bi-temporal record of *which system's value for this account's renewal date is correct, who decided, on what evidence, valid from when*. This is the PDF's stated difference, and the scan still supports it. ⚠ It narrowed in December 2026 (Agentwork, ZoomInfo, Salesforce Agent Memory), so move fast.
2. **Evidence-grade action receipts.** Insurers and auditors now price agent risk (AIUC-1 + insurance, S171, S173). Collibra contracts and Snowflake observability log *that* something happened. An *independently inspectable bundle* (inputs seen, the policy decision, an approval, the API request and response, before/after state, a hash chain) that maps to AIUC-1 and ISO 42001 controls is not described by any player read. It could make Axiom the easiest base for agents that can be certified.
3. **Outcome attribution.** Only Celonis (process KPIs) and ServiceNow ("measure") approach it. Recommendation → action → KPI change in a declared window, by account, is open ground for revenue teams.
4. **A small BYOC footprint on the customer's own Postgres.** Every major platform needs its own data plane: Snowflake, Databricks, OneLake, Data 360, BDC. Mid-market companies that run on SaaS tools with no warehouse are under-served. Risk: Unity Catalog OSS, OpenMetadata and NVIDIA Auto Ontology are self-hostable too, so Axiom's edge must be the *operational* layer (actions + adjudication + evidence), not the catalog.
5. **An operational ontology over SaaS *application* APIs with write actions.** Catalogs index warehouses and BI. SAP models APIs, but only SAP's. Workato and Tribal AI (S156) are the nearest. An ontology that models each connector's objects *and* its action capabilities (create CTA, update field, post timeline), with ODCS contracts and Cedar policy, sits between iPaaS and catalogs.
6. **Implementation and migration verification** (directive goal). No player read sells "verify a SaaS implementation or migration and prove it is complete". Axiom's idea of diffing a file snapshot against the live load (PDF idea 2) fits here.

---

## 8. Competitive risks & top 5 threats

### Top 5 threats (to Axiom specifically)
1. **Salesforce Agent Memory + Agent Identity (Dec 2026)** 🔴. It reaches straight into customer/revenue context, is GA, is open to Claude, ChatGPT and Copilot over MCP, includes a knowledge graph, and is metered on credits customers already buy (S25, S26). *Counter:* neutrality across Gainsight, HubSpot, Zendesk and Skilljar; record-level adjudication; evidence; BYOC. Read Data 360 where it exists, rather than fight it.
2. **Databricks Unity Ontology, open source, + Unity Gateway** 🔴. A free, open, well-designed governed context layer with MCP read and write and RDF/OWL/Ossie import and export (S46), backed by a company the press reported was in talks to buy Glean (S105, 3P). *Counter:* interoperate (export to and import from Unity Ontology). Differentiate on SaaS operations, actions and evidence, not on the catalog.
3. **Microsoft Fabric IQ + Process IQ (Celonis) + Agent 365** 🔴. Ontology, process context, agent registry, identity and MCP governance come in one bundle that is often already licensed (S01–S07, S128, S175, S176). *Counter:* register Axiom agents in Agent 365 / Entra; publish Axiom context as a Microsoft IQ plugin. Sell what Microsoft lacks: SaaS-record truth and receipts.
4. **Snowflake Business Ontology + Cortex AI Gateway** 🔴. It makes "approved definitions with owner and audit" and "one policy door for agents" table stakes inside Snowflake accounts, and Glean is already a gateway customer (S08). *Counter:* same as #2. Axiom must not depend on Snowflake, and should read Semantic Views and Ossie when the customer has them.
5. **GTM-native context graphs: ZoomInfo GTM Context Graph & Outlit** 🔴 for the first wedge. ZoomInfo has 16 patented linkages plus external reference data on 100M+ companies (S160). Outlit is MCP-native with action contracts (S157, S158). *Counter:* do not compete on external enrichment. Win on internal settled truth across the customer's own tools, measured accuracy, evidence, and EU/BYOC.

*Honourable mention:* Palantir is 🔴 if Axiom moves up-market. Its user-scoped Ontology MCP + Agent SDK (S41) is the most complete governed-action stack, and it is growing 96% y/y (S40).

### Other risks
- **Commoditisation by open source:** NVIDIA Auto Ontology, Unity Ontology OSS, OpenMetadata 2.1, DataHub 1.10, Malloy skills, Stash. Any feature that is "LLM drafts ontology / answers via MCP" is worth $0 by mid-2027 (▲).
- **Bundling:** hyperscalers include context and governance in existing licences (Agent 365 registry is a core capability, S192, 3P).
- **Consolidation:** security startups were absorbed (Lakera, Prompt, Zenity → F5; S162). Catalogs too (Select Star → Snowflake; data.world → ServiceNow). Context startups were acqui-licensed (Contextual AI → DeepMind). ▲ Axiom's partner landscape will keep shifting under it.
- **Crowded seed market:** 20+ funded "company brain / context layer" startups (§3g). Buyer confusion lengthens sales cycles.
- **Standards churn:** the next MCP revision is due 30 Mar 2027 (PDF/run 1); Ossie is still 0.x (S51); AIUC-1 changes every quarter (S172). Build adapters, not hard couplings.
- **Data-access dependency:** SaaS vendors' terms (Gainsight bars use for building competing products, per the PDF) and each vendor's own agent-memory features may restrict API use.
- **Business-model risk:** Graphlit (S118, S119). Working technology is not enough; the PDF's "test who will pay before building much" still holds.
- **Benchmark marketing:** vendors publish self-run accuracy numbers (Databricks 91%, AtScale 92.9%). ▲ Buyers will expect a number from Axiom too, so build the eval harness early and publish its method.

---

## 9. What changed in the last 8 weeks (beyond the PDF's table)

| Date (2026) | Event | Implication for Axiom |
|---|---|---|
| 3 Nov | Snowflake Business Ontology + Cortex AI Gateway (S08) | Governed-definition audit and agent gateway become table stakes |
| 17 Nov | Microsoft Ignite: Fabric IQ namespaces/inheritance, Microsoft IQ plugins, Agent 365 MCP governance (S06, S07, S175) | Plan Agent 365 / Entra registration |
| 17 Nov | OpenMetadata 2.1 / Collate 2.1 Ontology Studio (S97, S98) | Free OSS ontology + MCP graph tools |
| 24 Nov–22 Dec | NVIDIA Auto Ontology 1.3 → 1.5 (S178) | Evaluate as a drafting component |
| 2 Dec | Celonis Context Model & Apollo GA (S125) | Agent Mining idea → OCEL logging |
| 3 Dec | Salesforce Agent Memory GA / Agent Identity (S25) | Top threat #1 |
| 3 Dec | Palantir user-scoped Ontology MCP (S41) | Model for scoped MCP design |
| 3 Dec | ZoomInfo GTM Context Graph adopters (S160); F5→Zenity (S167) | Wedge competition; security consolidation |
| 4 Dec | Collibra Guardian Agents + Agent Contracts GA (S83) | Per-agent contracts pattern |
| 10 Dec | DataHub Core 1.10 built-in MCP; UC OSS 0.8.0 (S100, S47) | OSS catalogs MCP-native |
| 15 Dec | Palantir Agent SDK GA; metaphactory 6.2 (S41, S77) | — |
| 16 Dec | Databricks Unity Ontology open-sourced (S46); Microsoft Process IQ with Celonis (S128); Agent 365 Connected Platforms (S176) | Top threats #2 and #3 |

---

## 10. Gaps and caveats (stated plainly)
- Most facts come from **search excerpts**, not full-page reads (see sources file). Two pages were fetched in full: S08 (Snowflake) and S46 (Databricks). Priority re-checks before external use: Palantir MCP Hub details (S42, third-party), Salesforce pricing (S26, S27), Kumo/NVIDIA deal value (S82), F5/Zenity value (S167), Glean ~$400M ARR (S105). All are third-party.
- **No pricing found** for: Fabric IQ ontology, Snowflake Business Ontology, Unity Ontology, Collibra/Alation/Atlan AI modules, Celonis Context Model, Outlit.
- **"○ not found" ≠ absent** in the comparison table. It means the sources read did not document the capability.
- **Not covered in depth** (time/fragility): IBM watsonx.data/Orchestrate, Informatica (now Salesforce), Denodo, Dremio, Starburst, eccenca, Fluree, Velaris/FunnelStory/Odie (covered in the PDF), Gainsight's own agent connection.
- Stash: two different open-source projects use the name (Fergana Labs; AWS Strands). A third, unrelated "Stash" is a developer-ticket tool (docs.usestash.com). The brief's "Stash" may mean any of these; all are 🟢.
- Threat ratings are judgements (▲) for Axiom's current wedge and BYOC thesis; they will change if Axiom moves up-market or vertical.
