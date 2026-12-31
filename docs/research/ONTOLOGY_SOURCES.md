# Sources for ONTOLOGY_CATALOG_DEEP_DIVE.md

All read 31 Dec 2026. Keys P1–P22 and D1–D14 are defined in `ONTOLOGY_MODEL_PROPOSAL.md` §1 and are reused unchanged; new keys start at P23 / D15. Images are referenced by URL only; nothing copyrighted is committed.

## Palantir Foundry (new keys)
- P23 Action types — Rules: https://www.palantir.com/docs/foundry/action-types/rules/
- P24 Markings: https://www.palantir.com/docs/foundry/security/markings/
- P25 Ontology metadata API: https://palantir.com/docs/foundry/api/ontologies-v2-resources/ontologies/get-ontology-full-metadata · https://www.palantir.com/docs/foundry/api/ontologies-v2-resources/object-types/get-object-type-full-metadata · https://github.com/palantir/foundry-platform-python/blob/develop/docs/v2/Ontologies/Ontology.md · https://github.com/palantir/foundry-platform-python/blob/develop/docs/v2/Ontologies/models/ObjectTypeFullMetadata.md · https://palantir.github.io/osdk-ts/platform/ontology-metadata
- P26 Object Explorer — Getting started: https://www.palantir.com/docs/foundry/object-explorer/getting-started/
- P27 Workshop overview: https://www.palantir.com/docs/foundry/workshop/overview/
- P28 Quiver overview: https://www.palantir.com/docs/foundry/quiver/overview/
- P29 Vertex overview: https://www.palantir.com/docs/foundry/vertex/overview/
- P30 Object Explorer overview: https://www.palantir.com/docs/foundry/object-explorer/overview/
- Tried, returned 404: https://www.palantir.com/docs/foundry/ontology-manager/ontology-roles/ · https://www.palantir.com/docs/foundry/object-link-types/object-sets/

## Databricks (new keys)
- D14 (re-read for UI) Lineage in Unity Catalog: https://docs.databricks.com/aws/en/data-governance/unity-catalog/data-lineage
- D15 Metric view YAML syntax reference: https://docs.databricks.com/aws/en/metric-views/data-modeling/syntax
- D16 Governed tags: https://docs.databricks.com/aws/en/admin/governed-tags/
- D17 Catalog Explorer: https://docs.databricks.com/aws/en/catalog-explorer/
- Context only (search results, not relied on for facts): https://www.databricks.com/blog/whats-new-databricks-unity-catalog-data-ai-summit-2025 · https://www.databricks.com/product/unity-catalog/business-semantics

## Atlan
- A1 Key concepts (typedefs, connections, processes, tags, propagation, custom metadata, badges): https://developer.atlan.com/concepts/
- A2 Glossary / Business Graph concepts: https://docs.atlan.com/product/capabilities/governance/glossary/concepts/what-is-a-glossary
- A3 Structure glossary, taxonomy and metrics catalog: https://docs.atlan.com/product/capabilities/governance/glossary/best-practices/structure-glossary-and-metrics
- A4 Set up glossaries: https://docs.atlan.com/product/capabilities/governance/glossary/how-tos/set-up-glossaries
- A5 What is lineage: https://docs.atlan.com/product/capabilities/lineage/concepts/what-is-lineage
- A6 Personas: https://docs.atlan.com/product/capabilities/governance/access-control/concepts/what-are-personas
- A7 Purposes: https://docs.atlan.com/product/capabilities/governance/access-control/concepts/what-are-purposes
- A8 Metadata policy / Data policy: https://docs.atlan.com/product/capabilities/governance/access-control/metadata-policy · http://docs.atlan.com/product/capabilities/governance/access-control/data-policy
- A9 Governance Center (video V8 below)
- A10 Atlan Lakehouse: https://docs.atlan.com/platform/lakehouse/concepts/what-is-atlan-lakehouse
- A11 Lakehouse gold tables (search excerpt only): https://docs.atlan.com/platform/lakehouse/references/gold-layer/glossary-assets · https://docs.atlan.com/platform/lakehouse/best-practices/put-the-lakehouse-to-work
- A12 AI governance: https://docs.atlan.com/product/capabilities/governance/ai-governance
- A13 MCP tools (search excerpt only): https://docs.atlan.com/product/capabilities/atlan-ai/references/mcp-tools

## Videos (official channels; transcripts only)
- V1 Deep Dive: Advanced Ontology | DevCon 5 — https://www.youtube.com/watch?v=_b2qsKz_Ifk
- V2 Product Launch: Ontology Foundations | DevCon 5 — https://www.youtube.com/watch?v=dz20P3j3GMc
- V3 Palantir Ontology Overview — https://www.youtube.com/watch?v=YDAxITCNcko (transcript blocked; not used)
- V4 Introduction to Unity Catalog Metrics — https://www.youtube.com/watch?v=gMCFWSTgUoQ
- V5 Unlocking Data Intelligence: A Beginner's Guide to Unity Catalog — https://www.youtube.com/watch?v=MEvGX-E_H2U
- V6 AI-Powered Data Discovery and Curation With Unity Catalog — https://www.youtube.com/watch?v=YT3ldxhBwgA
- V7 Atlan Product Tour: Mastering Data Lineage & Impact Analysis — https://www.youtube.com/watch?v=YDgYgEtm0f8
- V8 Atlan Product Tour: Mastering the Governance Center — https://www.youtube.com/watch?v=AgCpP5vXJM0
- V9 What Does Atlan Do? The Context Layer for Enterprise AI — https://www.youtube.com/watch?v=GhtLIRsbUV8

## Official image URLs (reference only)
See ONTOLOGY_CATALOG_DEEP_DIVE.md §8.

## Internal inputs
- docs/research/ONTOLOGY_MODEL_PROPOSAL.md (main)
- crates/ontology/src/{model.rs, io.rs} on branch ontology/m1-engine @ cc8d0ef
- apps/web/src/modules/registry.ts on branch frontend/shell-v1
