# Landscape sources — Wigmore Axiom competitive research

Compiled 30 Dec 2026 (Europe/Dublin). Every fact in `COMPETITIVE_LANDSCAPE.md` carries one of these IDs.

**How to read the "Read" column**
- **F** = page fetched and read in full during this run.
- **E** = read through a search-result excerpt of the page (not the full page). Treat specifics (numbers, GA status) as "likely, re-check before quoting externally".
- **3P** = third-party page (analyst, blog, aggregator), not the vendor. Weaker; used only where no vendor source was found.

Dates are the page's publish/update date as returned, not necessarily the event date (event date given in the landscape doc where it differs).

## (a) Ontology / semantic platforms (hyperscalers, suites)

| ID | Source | URL | Date | Read |
|---|---|---|---|---|
| S01 | Microsoft Learn — What is Ontology (preview), Fabric IQ | https://learn.microsoft.com/en-us/fabric/iq/ontology/overview | 2026-10-16 | E |
| S02 | Microsoft Learn — Agent integration options for Ontology (MCP server listed) | https://learn.microsoft.com/en-us/fabric/iq/ontology/concepts-agent-integration | 2026-09-29 | E |
| S03 | Fabric blog — Introducing Microsoft Fabric IQ (Ignite 2025) | https://community.fabric.microsoft.com/blog/fbc_fabricupdatesblogs/from-data-platform-to-intelligence-platform-introducing-microsoft-fabric-iq/5172484 | 2025-11-18 | E |
| S04 | Fabric blog — Fabric IQ semantic layer; Ontology MCP; Copilot Studio via Agent 365 | https://community.fabric.microsoft.com/blog/fbc_fabricupdatesblogs/fabric-iq-the-semantic-layer-powering-trusted-ai-agents-at-enterprise-scale/5190739 | 2026-06-02 | E |
| S05 | Microsoft Learn — Use the Ontology Agent (Discover→Draft→Validate→Apply; DAX/KQL/SQL/GQL) | https://learn.microsoft.com/en-us/fabric/iq/ontology/how-to-use-ontology-agent | 2026-11-09 | E |
| S06 | Fabric blog — Microsoft IQ / business plugins (Ignite 2026) | https://community.fabric.microsoft.com/blog/fbc_fabricupdatesblogs/microsoft-fabric-is-fueling-frontier-transformation/5422989 | 2026-11-16 | E |
| S07 | Fabric blog — Ignite 2026 ontology updates (namespaces, inheritance, NL rules) | https://community.fabric.microsoft.com/blog/fbc_fabricupdatesblogs/bringing-trusted-fabric-iq-context-to-wherever-people-and-agents-work/5423049 | 2026-11-17 | E |
| S08 | Snowflake PR — Business Ontology + Cortex AI Gateway (Expedition 2026) | https://www.snowflake.com/en/news/press-releases/expedition-2026-business-ontology-ai-gateway | 2026-11-03 | **F** |
| S09 | Snowflake blog — Horizon Context (metadata connectors, OpenLineage, OSI 54 vendors) | https://www.snowflake.com/en/blog/horizon-context-governed-context/ | 2026-06-02 | E |
| S10 | Snowflake PR — Semantic View Autopilot GA | https://www.snowflake.com/en/news/press-releases/snowflake-delivers-semantic-view-autopilot-as-the-foundation-for-trusted-scalable-enterprise-ready-AI/ | 2026-02-03 | E |
| S11 | Snowflake docs — managed MCP server GA (OAuth, RBAC) | https://docs.snowflake.com/en/release-notes/2025/other/2025-11-04-cortex-agents-mcp | 2025-11-04 | E |
| S12 | Snowflake docs — Native Apps: Cortex Agents & MCP servers GA | https://docs.snowflake.com/en/release-notes/2026/other/2026-08-07-native-apps-agents-mcp-ga | 2026-08-07 | E |
| S13 | VentureBeat — Horizon Context & Cortex Sense; built on Select Star | https://venturebeat.com/data/ai-agents-keep-giving-confident-wrong-answers-the-context-layer-is-enterprise-ais-next-production-problem | 2026-06-02 | E/3P |
| S14 | MyOrgLab — composable & caller's-rights semantic views (preview) | https://www.myorglab.com/updates/snowflake-composable-callers-rights-semantic-views-preview | 2026-12-11 | E/3P |
| S15 | Snowflake blog — agreement to acquire Select Star | https://www.snowflake.com/en/blog/snowflake-acquire-select-star | 2025-11-24 | E |
| S16 | Google docs — Looker-managed MCP server | https://docs.cloud.google.com/looker/docs/mcp | 2026-12-03 | E |
| S17 | Google blog — Knowledge Catalog ingests LookML, BigQuery Graph, MetricFlow, Snowflake SV, Databricks Metric Views, SAP CSN | https://cloud.google.com/blog/products/data-analytics/expanded-semantic-model-support-in-knowledge-catalog | 2026-10-29 | E |
| S18 | Google docs — Gemini Enterprise BigQuery connector (federated query keeps IAM/RLS) | https://docs.cloud.google.com/gemini/enterprise/docs/connectors/connect-bigquery | 2026-12-16 | E |
| S19 | Google blog — Looker agents published to Gemini Enterprise via A2A | https://cloud.google.com/blog/products/business-intelligence/integrating-looker-and-gemini-enterprise | 2026-08-11 | E |
| S20 | AWS What's New — Policy in AgentCore GA (Cedar, gateway intercept) | https://aws.amazon.com/about-aws/whats-new/2026/03/policy-amazon-bedrock-agentcore-generally-available | 2026-03-03 | E |
| S21 | AWS Neptune FAQ — AgentCore, AWS Context, AWS Quick store graphs in Neptune | https://aws.amazon.com/neptune/faqs | n.d. | E |
| S22 | AWS News — Quick Suite launch (50+ connectors) | https://aws.amazon.com/blogs/aws/reimagine-the-way-you-work-with-ai-agents-in-amazon-quick-suite/ | 2025-10-09 | E |
| S23 | AWS AgentCore release notes — agent/workload identity, originIdentity in Cedar | https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/release-notes.html | n.d. | E |
| S24 | AWS Quick docs — personal knowledge graph | https://docs.aws.amazon.com/quick/latest/userguide/knowledge-graph.html | n.d. | E |
| S25 | Salesforce — Agent Identity & Agent Memory | https://www.salesforce.com/news/stories/agent-identity-business-context | 2026-12-03 | E |
| S26 | TechTarget — Agent Memory metered by Flex Credits; Identity in platform | https://www.techtarget.com/news/salesforce-its-all-about-the-agent-governance/876231 | 2026-12-02 | E/3P |
| S27 | CalculateForce — Data 360 pricing ($500/100k Flex Credits; $240/1k profiles/yr) | https://calculateforce.com/intelligence/salesforce-data-cloud-pricing | 2026-11-06 | E/3P |
| S28 | Salesforce blog — Data 360 semantic layer on Apache Iceberg; DLO→DMO | https://www.salesforce.com/blog/semantic-layer-ai-agents-data-360/ | 2026-05-28 | E |
| S29 | SAP Architecture Center — Business AI Platform (KG: 7.3M fields, 452k tables) | https://architecture.learning.sap.com/docs/ref-arch/5hj89h | 2026-11-24 | E |
| S30 | SAP TechEd 2026 news guide — customer-specific Knowledge Graph GA Q1 2027 | https://www.sap.com/topics/events/teched/innovation-news-guide-2026 | 2026-10-27 | E |
| S31 | SAP Community — KG is a semantic map, not a data store | https://community.sap.com/t5/data-and-ai-professionals-blog-posts/what-sap-knowledge-graph-adds-to-sap-business-data-cloud/ba-p/14516204 | 2026-11-04 | E |
| S32 | SAP News — BDC lakehouse/data fabric; SAP Reltio | https://news.sap.com/2026/10/sap-lakehouse-new-data-fabric-innovations-sap-bdc-autonomous-enterprise | 2026-10-29 | E |
| S33 | ServiceNow 10-K FY2025 — RaptorDB, Workflow Data Fabric, AI Control Tower | https://www.sec.gov/Archives/edgar/data/1373715/000137371526000007/now-20251231.htm | 2026-01-29 | E |
| S34 | ServiceNow PR — Knowledge 2026 data foundation (Context Engine, RaptorDB Pro) | https://newsroom.servicenow.com/press-releases/details/2026/ServiceNow-launches-the-real-time-data-foundation-that-puts-autonomous-AI-to-work-across-the-enterprise/default.aspx | 2026-05-06 | E |
| S35 | ServiceNow PR — AI Control Tower expanded (30+ integrations) | https://newsroom.servicenow.com/press-releases/details/2026/ServiceNow-expands-AI-Control-Tower-to-discover-observe-govern-secure-and-measure-AI-deployed-across-any-system-in-the-enterprise/default.aspx | 2026-05-05 | E |
| S36 | ServiceNow docs — WDF + Knowledge Graph (zero-copy) | https://www.servicenow.com/docs/r/intelligent-experiences/knowledge-graph/workflow-data-fabric-in-knowledge-graph.html | 2026-09-10 | E |
| S37 | Oracle blog — AI Database Agent Engine GA (in-database agent runtime, Open Agent Spec) | https://blogs.oracle.com/database/introducing-oracle-ai-database-agent-engine | 2026-10-26 | E |
| S38 | Oracle blog — Private Agent Factory 26.10 (Deep NL2SQL, Business Knowledge Graph) | https://blogs.oracle.com/database/private-ai-agents-end-to-end-new-ways-to-get-deploy-and-scale-oracle-private-agent-factory | 2026-12-09 | E |
| S39 | Oracle PR — Autonomous AI Lakehouse, "catalog of catalogs" | https://www.oracle.com/news/announcement/ai-world-oracle-introduces-autonomous-ai-lakehouse-2025-10-14/ | 2025-10-14 | E |
| S40 | Palantir Q3 2026 earnings release (SEC) | https://www.sec.gov/Archives/edgar/data/1321655/000132165526000045/a2026q3ex991pressrelease.htm | 2026-11-02 | E |
| S41 | Palantir docs — December 2026 announcements (user-scoped Ontology MCP; Agent SDK GA) | https://www.palantir.com/docs/foundry/announcements/2026-12 | 2026-12-01 | E |
| S42 | Foundry News — MCP Hub details (OAuth grants, markings, actions logged) | https://foundrynews.org/posts/palantirs-mcp-hub-lets-outside-ai-agents-use-your-ontology-within-foundry | 2026-12-21 | E/3P |
| S43 | AWS Marketplace — Palantir Platform, Foundry Unit $100,000/month | https://aws.amazon.com/marketplace/pp/prodview-a5m5xespbqyci | n.d. | E |
| S44 | Foundry News — GSA price list unchanged since 2013 ($141,015.42/core perpetual) | https://foundrynews.org/posts/palantir-hasnt-raised-its-government-software-list-price-in-13-years | 2026-12-14 | E/3P |
| S45 | Nucleo — Foundry metered in compute-seconds; AIP tokens converted | https://nucleolabs.ai/blog/palantir-aip-pricing-foundry-cost-mid-cap | 2026-10-27 | E/3P |
| S46 | Databricks blog — Introducing Unity Ontology (open source in UC OSS; MCP; OntoRank) | https://www.databricks.com/blog/introducing-unity-ontology-open-governed-context-layer-enterprise-ai | 2026-12-16 | **F** |
| S47 | Unity Catalog 0.8.0 release (OPA auth, S3-compatible storage) | https://github.com/unitycatalog/unitycatalog/releases/tag/v0.8.0 | 2026-12-10 | E |
| S48 | Databricks blog — cross-engine ABAC via Iceberg REST scan APIs | https://www.databricks.com/blog/introducing-cross-engine-abac | 2026-06-02 | E |
| S49 | Databricks blog — UC Business Semantics GA; Metric Views to Spark OSS | https://www.databricks.com/blog/redefining-semantics-data-layer-future-bi-and-ai | 2026-04-02 | E |
| S190 | NVIDIA blog — Agent Toolkit / Agent Knowledge Foundation (Auto-Ontology) | https://blogs.nvidia.com/blog/enterprise-platforms-agent-toolkit | 2026-10-21 | E |

## (b) Semantic layers and standards

| ID | Source | URL | Date | Read |
|---|---|---|---|---|
| S50 | Snowflake blog — OSI v1 spec finalized (Apache-2.0) & members | https://www.snowflake.com/en/blog/open-semantic-interchanges-specs-finalized/ | 2026-01-27 | E |
| S51 | Apache Ossie — OSI enters Apache Incubator | https://ossie.apache.org/updates/ossie-enters-apache-incubator | 2026-07-10 | E |
| S52 | dbt Labs — MetricFlow open-sourced Apache-2.0 | https://www.getdbt.com/blog/dbt-labs-affirms-commitment-to-open-semantic-interchange-by-open-sourcing-metricflow | 2025-10-14 | E |
| S53 | dbt docs — OSI documents in dbt Core ≥1.12 (OSI 0.1.0/0.1.1) | https://docs.getdbt.com/docs/build/osi-semantic-models | 2026-07-23 | E |
| S54 | Cube blog — Cube Agentic Analytics GA | http://cube.dev/blog/cube-agentic-analytics | 2025-10-29 | E |
| S55 | Cube blog — Cube Core stays open source | https://cube.dev/blog/cube-core-and-cube | 2026-05-14 | E |
| S56 | PitchBook — Cube Series B $25M (Feb 2024) | https://pitchbook.com/profiles/company/163032-58 | 2026-05-13 | E/3P |
| S57 | AtScale PR — largest equity round, led by Snowflake Ventures | http://atscale.com/press/atscale-strategic-equity-financing-led-by-snowflake | 2025-12-18 | E |
| S58 | AtScale PR — AtScale for AI (CoModel, Canary, ACE) | https://www.atscale.com/press/atscale-for-ai | 2026-10-15 | E |
| S59 | AtScale PR — #1 BIRD-Interact (55.61%) | https://www.atscale.com/press/atscale-bird-interact-benchmark-leader | 2026-12-03 | E |
| S60 | AtScale blog — ontology 57.9→59.2% vs semantic layer 92.9% (vendor analysis) | https://www.atscale.com/blog/does-ontology-improve-ai-accuracy | 2026-12-22 | E |
| S61 | Timbr docs — virtual KG over SQL, does not store data | https://docs.timbr.ai/doc/docs/platform | n.d. | E |
| S62 | Timbr — MCP server (query_data, ask_question, generate_sql; RLS/masking) | https://timbr.ai/ai-ml/mcp | 2026-05-14 | E |
| S63 | Credible — open-sourced agent skills + MCP tools in Malloy Publisher | http://www.credibledata.com/blog/posts/open-sourcing-skills | 2026-07-14 | E |
| S64 | GitHub — malloydata/publisher (MIT; MCP + REST) | https://github.com/malloydata/publisher | n.d. | E |
| S65 | Credible FAQ — Malloy MIT, Linux Foundation project | https://www.credibledata.com/faq | n.d. | E |
| S181 | Bitol — ODCS v3.2.0 release (AI context, synonyms, deprecation) | https://github.com/bitol-io/open-data-contract-standard/releases/tag/v3.2.0 | 2026-09-08 | E |
| S182 | Bitol — graduated LF AI & Data | https://bitol.io/bitol-graduates | 2026-07-28 | E |
| S183 | LinkML v1.12.0 release | https://github.com/linkml/linkml/releases/tag/v1.12.0 | 2026-10-08 | E |
| S184 | OCEL 2.1 specification (pre5) | https://www.ocel-standard.org/2.0/ocel20_specification.pdf | 2026-10-01 | E |
| S185 | OCEL tool support (pm4py AGPL; Rust4PM) | https://ocel-standard.org/tool-support/overview | n.d. | E |

## (c) Knowledge graph / ontology tools

| ID | Source | URL | Date | Read |
|---|---|---|---|---|
| S66 | ToolsForData — GraphDB vs Stardog (MCP servers; materialized vs query-time reasoning) | https://toolsfordata.com/compare/graphwise-graphdb-vs-stardog | 2026-12-04 | E/3P |
| S67 | Graphwise — Oakley Capital majority stake; 200+ customers | https://graphwise.ai/news/the-investment-will-accelerate-the-growth-of-the-leading-provider-of-ai-knowledge-platforms | 2026-08-19 | E |
| S68 | Capital.bg — deal values Graphwise >€200M (sources) | https://www.capital.bg/en/business/2026/08/26/4949749_a_top_3_deal_for_a_bulgarian_it_company_the_sale_of/ | 2026-08-26 | E/3P |
| S69 | PRNewswire — GraphDB 12, GraphRAG 2.0 | https://www.prnewswire.com/news-releases/graphwise-launches-major-upgrades-across-its-context-platform-to-help-enterprises-scale-reliable-hallucination-free-ai-302954461.html | 2026-12-02 | E |
| S70 | PitchBook — Stardog raised $29.3M | https://pitchbook.com/profiles/company/162646-21 | n.d. | E/3P |
| S71 | RelationalAI — $22.5M from Snowflake Ventures & AT&T Ventures | https://www.relational.ai/post/relationalai-launches-genai-powered-decision-intelligence-system-on-the-snowflake-ai-data-cloud | 2025-12-11 | E |
| S72 | RelationalAI — Rel App, reasoners, post-training (Summit 2026) | https://www.relational.ai/post/relationalai-closes-the-ai-value-gap-with-new-agentic-decision-intelligence-capabilities-for-the-snowflake-ai-data-cloud | 2026-06-02 | E |
| S73 | akta.pro — RelationalAI ~$150M raised, $25.2M ARR 2024 | https://akta.pro/company-profiles/00002j4/relationalai | n.d. | E/3P |
| S74 | TopQuadrant — TQ Data Foundation launch | https://www.topquadrant.com/resources/topquadrant-launches-enterprise-context-platform-to-build-trusted-ai | 2026-02-18 | E |
| S75 | ToolsForData — TQ Data Foundation (RDF named graphs, SHACL, workflows, MCP) | https://toolsfordata.com/tools/tq-data-foundation/ | 2026-11-03 | E/3P |
| S76 | metaphactory 6.0 (Ontopic virtualization, Model–Map–Access) | https://www.metaphacts.com/metaphactory-6-0 | 2026-07-14 | E |
| S77 | metaphactory 6.2 (semantic layer agent, mapping agent) | https://metaphactory.com/evolve-your-semantic-layer-through-ai-assisted-modeling-mapping-and-governance-with-metaphactory-6-2 | 2026-12-15 | E |
| S78 | Neo4j — Aura Agent GA (ontology-driven agent construction, hosted MCP) | https://neo4j.com/blog/agentic-ai/neo4j-launches-aura-agent | 2026-02-03 | E |
| S79 | Neo4j — MCP for Aura (hosted, no extra cost) | https://neo4j.com/blog/genai/introducing-mcp-for-aura | 2026-07-21 | E |
| S80 | SiliconANGLE — Neo4j $100M GenAI investment; >$200M revenue in 2024 | https://siliconangle.com/2025/10/02/neo4j-launches-agent-builder-mcp-server-startup-program-backed-100m-investment/ | 2025-10-02 | E/3P |
| S81 | PRNewswire — KumoRFM-2 | https://www.prnewswire.com/news-releases/kumo-launches-kumorfm-2-the-first-foundation-model-to-outperform-machine-learning-on-enterprise-data-scaling-to-500-billion-rows-302741975.html | 2026-04-14 | E |
| S82 | PitchBook (M&A 03-Jun-2026) + WinBuzzer (reported >$400M, NVIDIA) | https://pitchbook.com/profiles/company/484812-19 ; https://winbuzzer.com/2026/06/07/nvidia-kumo-ai-deal-targets-enterprise-predictions-xcxwbn/ | 2026-06-07 | E/3P |
| S177 | NVIDIA Auto Ontology README (MCP/CLI/API, Ossie portability) | https://github.com/NVIDIA/auto-ontology/blob/main/README.md | n.d. | E |
| S178 | NVIDIA Auto Ontology v1.5.0 release | https://github.com/NVIDIA/auto-ontology/releases/tag/v1.5.0 | 2026-12-22 | E |
| S180 | Bardak.ai — Auto Ontology internals (Postgres+pgvector, 9 read-only MCP tools) | https://bardak.ai/posts/nvidia-auto-ontology | 2026-11-08 | E/3P |

## (d) Catalogs / governance

| ID | Source | URL | Date | Read |
|---|---|---|---|---|
| S83 | Collibra — Guardian Agents + Agent Contracts GA | https://www.collibra.com/blog/collibra-guardian-agents-real-time-oversight-for-autonomous-ai-now-generally-available | 2026-12-04 | E |
| S84 | Collibra — governed context compiler (deterministic extraction) | https://www.collibra.com/blog/a-single-governed-source-of-truth-for-every-ai-agent-and-platform-introducing-collibra-s | 2026-07-28 | E |
| S85 | Collibra — MCP governance + MCP Gateway runtime enforcement | https://www.collibra.com/blog/gain-control-of-your-mcp-ecosystem-with-ai-command-center | 2026-11-16 | E |
| S86 | trail ML — acquired by Collibra | https://www.trail-ml.com/blog/collibra-acquires-trail-ml-to-automate-ai-governance-from-policy-to-production | 2026-10-05 | E |
| S187 | Collibra — verified connector in Claude marketplace | https://www.collibra.com/blog/collibra-now-in-the-claude-marketplace | 2026-12-07 | E |
| S87 | Alation PR — AIOS launch | https://www.alation.com/news-and-press/alation-launches-aios-intelligence-operating-system | 2026-07-14 | E |
| S88 | Alation PR — AIOS expansion (Ontologies, AI Governance) | https://www.alation.com/news-and-press/alation-launches-aios-tm-expansion-with-six-products-that-accelerate-ai-transformation | 2026-09-17 | E |
| S89 | Alation blog — Console preview (hosted MCP, OAuth, MCP Apps review cards) | https://www.alation.com/blog/ai-context-layer-from-data-work | 2026-12-10 | E |
| S90 | StoragesServer — Alation $340M total, $1.7B+ 2022 valuation | https://www.storagesserver.com/news/alation-builds-ai-agent-operating-system-370816.html | 2026-07-16 | E/3P |
| S91 | Atlan — Snowflake Summit 2026 (Context Agents, Context Engineering Studio, MCP growth) | https://atlan.com/snowflake-summit-2026-announcements/ | 2026-06-02 | E |
| S92 | Atlan — Context Conference 2026 (Trident; open AI Registry spec Apache-2.0) | https://atlan.com/know/context-conference-2026-recap | 2026-10-28 | E |
| S93 | DuckDB blog — Atlan moved platform to DuckDB on S3 (~40% cost cut) | https://www.duckdb.org/2026/12/01/atlan-metadata-platform-duckdb | 2026-12-01 | E |
| S94 | BusinessWire — Atlan Leader, 2026 Gartner MQ Metadata Mgmt | https://www.businesswire.com/news/home/20261203157290/en | 2026-12-03 | E |
| S95 | EM360 — Atlan ~$206M raised, $750M val (May 2024) | https://em360tech.com/solution-providers/atlan | 2026-12-28 | E/3P |
| S96 | OpenMetadata 2.0 — Open Context Layer for agents | https://open-metadata.org/blog/announcing-openmetadata-2-0-the-open-context-layer-for-ai-agents | 2026-08-25 | E |
| S97 | Collate 2.1 — Ontology Studio | http://www.getcollate.io/blog/announcing-collate-21 | 2026-11-17 | E |
| S98 | OpenMetadata 2.1 — MCP graph tools (sparql_query, entity_neighborhood) | https://open-metadata.org/blog/announcing-openmetadata-2-1-your-business-definitions-in-the-context-graph | 2026-11-17 | E |
| S99 | SiliconANGLE — Collate $14.8M raised (PitchBook) | https://siliconangle.com/2026/04/30/openmetadata-maker-collate-launches-ai-analytics-chat-driven-dashboards/ | 2026-04-30 | E/3P |
| S100 | DataHub — MCP server built into Core 1.10 | https://datahub.com/blog/datahub-core-1-10-mcp-server/ | 2026-12-10 | E |
| S101 | DataHub PR — Cloud Context GA (domain-scoped context, Context Evals) | https://datahub.com/news/datahub-cloud-context-general-availability | 2026-10-28 | E |
| S102 | DataHub PR — $35M Series B ($65M total) | http://datahub.com/news/series-b-announcement | 2025-05-21 | E |
| S103 | Databricks answers — UC OSS Apache-2.0, LF AI & Data sandbox | https://answers.databricks.com/unity-catalog-really-open-source | 2026-10-28 | E |

## (e) Context layers / memory for agents

| ID | Source | URL | Date | Read |
|---|---|---|---|---|
| S104 | Glean PR — $300M ARR | https://www.glean.com/press/glean-surpasses-300m-arr-unrivaled-enterprise-context-fuels-ai-adoption | 2026-05-28 | E |
| S105 | Dealroom — Glean ~ $400M ARR; informal Databricks talks | https://dealroom.co/news/183144-databricks-held-informal-talks-to-buy-glean-as-arr-nears-400m/ | 2026-12-18 | E/3P |
| S106 | Glean docs — Full Consumption pricing (Core Usage + Model Hub) | https://docs.glean.com/glean-full-consumption-pricing | n.d. | E |
| S107 | Glean docs — MCP server + MCP Gateway | https://docs.glean.com/administration/platform/mcp/about | n.d. | E |
| S108 | 451 Research on Zep — Graphiti bi-temporal KG; $7.4M raised | https://www.getzep.com/downloads/451Research_Reprint_ZepSoftware_10APR2026.pdf | 2026-04-10 | E/3P |
| S109 | cognee — $7.5M seed | https://www.cognee.ai/cognee-raises-seven-million-five-hundred-thousand-dollars-seed | 2026-02-19 | E |
| S110 | Mem0 — $24M Seed+Series A | https://mem0.ai/series-a | 2025-10-28 | E |
| S111 | Mnemoverse — Mem0/Zep/Letta/Cognee comparison (Letta $10M seed; cognee pricing, BYOC enterprise) | https://mnemoverse.com/docs/library/ai-memory-solutions-2026-q3 | 2026-07-21 | E/3P |
| S112 | WRITER — Enterprise Brain | https://writer.com/blog/enterprise-brain-press-release | 2026-09-09 | E |
| S113 | PreIPOData — Writer $1.9B val (Nov 2024), no later priced round | https://preipodata.com/research/writer | 2026-11-21 | E/3P |
| S114 | Contextual AI — Agent Composer | https://contextual.ai/blog/introducing-agent-composer | 2026-01-26 | E |
| S115 | Aperture Tracker — Google DeepMind licence + hire of 20+ Contextual AI researchers | https://www.aperturetracker.com/companies/contextual-ai | 2026-05-19 | E/3P |
| S116 | Hebbia — Dec 2026 release (knowledge graphs, autonomous agents beta) | http://www.hebbia.com/blog/whats-new-december-disclosure-2026 | 2026-12-02 | E |
| S117 | PreIPOData — Hebbia $130M (Jul 2024), no new priced round | https://preipodata.com/research/hebbia | 2026-11-21 | E/3P |
| S118 | Graphlit — sunset page | https://www.graphlit.com/legal/sunset | 2026-07-03 | E |
| S119 | Kirk Marple (X) — Graphlit offline; "product worked, business didn't" | https://x.com/KirkMarple/status/2107536317144023314 | 2026-10-06 | E |
| S120 | TechCrunch — Edra $30M Series A (Sequoia) | https://techcrunch.com/2026/03/18/two-palantir-veterans-just-came-out-of-stealth-with-30-million-and-a-sequoia-stamp-of-approval/ | 2026-03-19 | E |
| S121 | Edra PR — EQT Ventures investment; ContextOps | http://www.edra.ai/news/eqt-ventures-investment | 2026-11-16 | E |
| S122 | eu.vc — EQT amount $10M | https://www.eu.vc/p/edra-10m-eqt-enterprise-ai-workflows | 2026-11-16 | E/3P |
| S123 | GitHub — Fergana-Labs/stash (MIT; agent experience → skills) | https://github.com/Fergana-Labs/stash | 2026-02-12 | E |
| S124 | Strands Agents — Strands Stash (open source agent context workspace) | https://strandsagents.com/blog/introducing-strands-stash | 2026-12-01 | E |

## (f) Process / outcome / orchestration

| ID | Source | URL | Date | Read |
|---|---|---|---|---|
| S125 | Celonis PR — Enterprise AI Platform (Context Model GA, Apollo GA) | https://www.celonis.com/news/press/celonis-unveils-enterprise-ai-platform-for-reinventing-business-operations | 2026-12-02 | E |
| S126 | Celonis — The Context Model (Task Mining, Agent Mining) | https://www.celonis.com/news/article/the-context-model-the-missing-piece-of-the-enterprise-ai-tech-stack | 2026-12-02 | E |
| S127 | Celonis PR — Context Model launch; Ikigai Labs acquisition | https://www.celonis.com/news/press/celonis-launches-the-context-model-to-eliminate-enterprise-ais-operational-blind-spots-agrees-to-acquire-ai-decision-intelligence-leader-ikigai-labs | 2026-05-12 | E |
| S128 | Computer Weekly — Microsoft Process IQ with Celonis | https://www.computerweekly.com/news/366655906/Celonis-and-Microsoft-tie-up-could-presage-strategic-counterweight-to-ERP-giants | 2026-12-16 | E |
| S129 | Celonis developer — Agent Tools (MCP) asset; write-back | https://developer.celonis.com/mcp-server-asset/overview | 2026-12-09 | E |
| S130 | PreIPOData — Celonis $13B val (Aug 2022) | https://preipodata.com/research/celonis | n.d. | E/3P |
| S131 | UiPath PR — Automation Suite 2.2610 agentic on every self-hosted option | https://www.uipath.com/newsroom/uipath-brings-enterprise-agentic-ai-to-all-self-hosted-options-with-automation-suite | 2026-12-07 | E |
| S132 | UiPath Q3 FY2027 results (ARR $1.998B, +12%) | https://ir.uipath.com/news/detail/485/uipath-reports-third-quarter-fiscal-2027-financial-results | 2026-12-03 | E |
| S133 | Workato PR — FY26 ARR +35% | https://www.businesswire.com/news/home/20260227618624/en/Workato-Reports-Record-Momentum-Defining-the-Future-of-Orchestration-for-the-Agentic-Era | 2026-02-27 | E |
| S134 | Workato PR — AIRO, Live Process Graph, AI Registry, Agent Evals | https://www.businesswire.com/news/home/20260923682171/en/Workato-Unveils-AIRO-as-the-New-Face-of-Its-Control-and-Execution-Platform-for-Enterprise-AI-Supported-by-New-Enterprise-AI-Capabilities-Across-the-Platform | 2026-09-23 | E |
| S135 | Workato — Enterprise MCP (Verified User Access) | https://www.workato.com/agentic/mcp | n.d. | E |
| S136 | Appian PR — MCP for agents; data fabric as context layer | http://appian.com/about/explore/press-releases/2026/appian-advances-ai-in-process-to-deliver-enterprise-outcomes-at-scale | 2026-04-28 | E |
| S137 | Appian Q2 2026 call (revenue $203.3M, +19%) | https://exa.ai/library/organization/3pbbfqc03wk/earnings/f7db616mds4/transcript | 2026-08-06 | E/3P |

## (g) YC / seed startups (context layer, company brain, revenue intelligence)

| ID | Source | URL | Date | Read |
|---|---|---|---|---|
| S138 | Launch YC — Kaelio / ktx open-source context layer (S25 batch) | https://www.ycombinator.com/launches/QYZ-kaelio-open-source-context-layer-for-data-agents | 2026-12-01* | E |
| S139 | Launch YC — Ontora | https://www.ycombinator.com/launches/QiD-ontora-the-discovery-layer-for-ai-transformation | 2026-10-26 | E |
| S140 | Launch YC — Hyper (company brain) | https://www.ycombinator.com/launches/QKg-hyper-the-self-driving-company-brain | 2026-11-19 | E |
| S141 | Launch YC — Clean (revenue intelligence for agents) | https://www.ycombinator.com/launches/WhX-clean-revenue-intelligence-for-agents-and-sales-teams | 2026-12-09 | E |
| S142 | Launch YC — Almanac (company-brain wiki) | https://www.ycombinator.com/launches/Rdq-almanac-the-agent-with-a-company-brain | 2026-08-13 | E |
| S143 | YC — Hyperspell (permissioned context graph, F25) | https://www.ycombinator.com/companies/hyperspell | n.d. | E |
| S144 | Launch YC — Glen (org learning layer for agents) | https://www.ycombinator.com/launches/SvL-glen-a-shared-learning-layer-for-all-the-agents-in-your-organization | 2026-08-20 | E |
| S145 | Trace — $3M seed (YC S25) | https://www.trace.so/blog/trace-raised-dollar3m-to-build-the-context-layer-for-ai-at-work | 2026-02-26 | E |
| S146 | Launch YC — Sona8 (workflow maps as context layer) | https://www.ycombinator.com/launches/Wt1-sona8-understand-improve-and-automate-workflows | 2026-11-20 | E |
| S147 | Launch YC — Memory Store | https://www.ycombinator.com/launches/QPs-memory-store-your-company-s-brain | 2026-05-19 | E |
| S148 | YC — Graphify Labs (S26; code KG control plane, air-gapped) | https://www.ycombinator.com/companies/graphify-labs | n.d. | E |
| S149 | Interloom — $16.5M seed (Context Graph of decisions) | https://www.interloom.com/en/blog/seed-announcement | 2026-03-23 | E |
| S150 | PRNewswire — Solid $20M seed (automated context graphs / semantic models) | https://www.prnewswire.com/news-releases/solid-launches-with-20-million-in-seed-funding-to-make-enterprise-ai-reliable-at-scale-302689895.html | 2026-02-19 | E |
| S151 | Cirql One — €5M seed (SAP business context layer) | http://cirqlone.com/cirql-one-raises-seed-funding | 2026-04-30 | E |
| S152 | SiliconANGLE — Uvi $7.5M seed (context reasoning layer) | https://siliconangle.com/2026/10/14/uvi-raises-7-5m-help-ai-agents-learn-business-context | 2026-10-14 | E |
| S153 | Dealroom — ScopedLayer $1.1M seed (governed context per agent) | https://dealroom.co/news/178645-scopedlayer-raises-1-1m-seed-to-govern-what-enterprise-ai-agents-know | 2026-12-03 | E |
| S154 | Pulse2 — Modern Relay $3M (context graph; Omnigraph OSS DB) | https://pulse2.com/modern-relay-3-million-seed-funding-raised-to-build-ai-native-knowledge-infrastructure/ | 2026-04-22 | E |
| S155 | BusinessWire — SageOx $15M seed | http://www.businesswire.com/news/home/20260506467841/en/ | 2026-05-06 | E |
| S156 | SiliconANGLE — Tribal AI $10M (metadata-native agents over systems of record) | https://siliconangle.com/2026/05/20/tribal-ai-lands-10m-seed-funding-bring-metadata-native-agents-enterprise | 2026-05-20 | E |
| S157 | Outlit — Customer Context Graph | https://www.outlit.ai/products/customer-context-graph | n.d. | E |
| S158 | Outlit — customer context infrastructure (action contracts) | https://www.outlit.ai/blog/what-is-customer-context-infrastructure | 2026-11-19 | E |
| S159 | Chiri Atlas — Outlit SOC 2 is a vendor statement; no public trust centre | https://chiri.ai/chiri-atlas/outlit | 2026-12-13 | E/3P |
| S160 | ZoomInfo IR — GTM Context Graph (16 patented linkages) | https://ir.zoominfo.com/news-releases/news-release-details/zoominfos-gtm-context-graph-stays-current-every-account-changes/ | 2026-12-03 | E |
| S161 | Agentwork — €4.1M (EU-hosted company brain, conflict resolution) | https://agentwork.com/blog/agentwork-raises-4m | 2026-12-02 | E |

*S138: the Launch YC page shows "6 months ago" relative to crawl; treat launch date as ~mid-2026.

## (h) Agent governance / security / assurance

| ID | Source | URL | Date | Read |
|---|---|---|---|---|
| S162 | grxwth.io — AI runtime security Q4 2026 brief (consolidation list) | https://grxwth.io/research/sectors/ai-runtime-security | 2026-12-18 | E/3P |
| S163 | Zenity PR — $125M Series C | https://zenity.io/press-release/zenity-raises-125-million-to-secure-the-era-of-1-billion-ai-agents | 2026-08-03 | E |
| S164 | Noma Security — $100M Series B | http://noma.security/blog/noma-security-raises-100m-to-drive-adoption-of-ai-agent-security | 2025-07-31 | E |
| S165 | Check Point PR — acquiring Lakera (completed 22 Oct 2025, ~$201.8M per 20-F, via agentpedia) | https://www.checkpoint.com/press-releases/check-point-acquires-lakera-to-deliver-end-to-end-ai-security-for-enterprises ; https://agentpedia.codes/blog/best-ai-agent-security-governance-platforms | 2025-09-16 / 2026-12-21 | E |
| S166 | SentinelOne — acquiring Prompt Security | http://sentinelone.com/blog/a-new-chapter-for-ai-and-cybersecurity-sentinelone-acquires-prompt-security | 2025-08-05 | E |
| S167 | huby — F5 to acquire Zenity (~$700M reported) | https://huby.ai/blog/ai-security-market-tracker/ | 2026-12-07 | E/3P |
| S168 | Credo AI — registry covers agents, MCP servers, platforms | https://www.credo.ai/blog/agentic-ai-governance-govern-agents-mcp-servers-and-platforms | 2026-11-17 | E |
| S169 | Credo AI — Agent Governor (harness-level governance-as-code; Claude Code first) | https://www.credo.ai/blog/introducing-credo-ai-agent-governor | 2026-07-14 | E |
| S170 | Credo AI — AIUC-1 in governance layer | https://www.credo.ai/blog/credo-ai-brings-aiuc-1-the-worlds-first-ai-agent-standard-into-the-ai-governance-operating-layer | 2026-09-22 | E |
| S171 | PRNewswire — AIUC $40M Series A ($55M total) | https://www.prnewswire.com/news-releases/aiuc-raises-40m-series-a-from-ribbit--first-harmonic-to-build-confidence-infrastructure-for-frontier-ai-302879036.html | 2026-09-15 | E |
| S172 | AIUC-1 changelog (quarterly; Oct 15 2026; next Jan 15 2027) | https://aiuc-1.com/changelog | n.d. | E |
| S173 | ElevenLabs — first AIUC-1-backed agent insurance | https://elevenlabs.io/blog/aiuc-announcement | 2026-02-12 | E |
| S174 | AIUC-1 accredited auditors (Schellman, Coalfire provisional) | https://www.aiuc-1.com/accredited-auditors | n.d. | E |
| S175 | Microsoft — Agent 365 Ignite 2026 (MCP server governance, local agents) | https://techcommunity.microsoft.com/blog/agent-365-blog/whats-new-in-microsoft-agent-365-ignite-2026/4571753 | 2026-11-17 | E |
| S191 | Microsoft Security blog — Agent 365 & M365 E7 GA on 1 May 2026 | https://www.microsoft.com/en-us/security/blog/2026/03/09/secure-agentic-ai-for-your-frontier-transformation/ | 2026-03-09 | E |
| S192 | ArchitectNow — Agent 365 registry is a core capability (no new licence) | https://www.architectnow.net/article/govern-ai-agents-it-and-business-users | 2026-12-17 | E/3P |
| S176 | Microsoft — Agent 365 Connected Platforms (third-party agents get Entra Agent ID) | http://techcommunity.microsoft.com/blog/agent-365-blog/how-microsoft-agent-365-brings-third-party-agents-into-view/4583016 | 2026-12-16 | E |

## Internal sources relied on (workspace, not re-pushed)
- `work/specs/AXIOM + ROSETTA — MASTER ENGINEERING AND PRODUCT DIRECTIVE (2)-260f8fd7e1cb.md` — Axiom goals and principles.
- `work/specs/MOTHER_E2E_ARCHITECTURE_PDF.md` pp. 42–44 — existing market section (Outlit, FunnelStory/Odie/Velaris, Gainsight, ZoomInfo, Agentwork, Graphlit, YC company-brain table, Dec 2026 changes).
- `work/rx/FINDINGS_RUN1.md` — Palantir / Databricks / Atlan / Celonis / Edra architecture notes from run 1.
