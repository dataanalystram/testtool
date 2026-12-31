# Axiom tech radar — December 2026

Reviewed 2026-12-30. Rings: **Adopt** (use now), **Trial** (spike in a branch with a success metric), **Assess** (read, watch, no code), **Hold** (do not introduce). Versions are from run-1 findings (vendor release pages, reviewed 2026-12-30); re-check advisories before pinning. Directive (2) §5 rule applies: no supporting technology without an ADR.

## Adopt
| Technology | Why | Notes |
|---|---|---|
| PostgreSQL (17/18) + RLS | Authoritative store; directive core; Mother doc agrees | Per-tenant DB or server (Mother tested 147 cross-tenant attempts with zero success on separate DBs) |
| Rust: Axum, Tokio, SQLx | Directive core stack | See ADR-001 on whether the pilot API starts in TypeScript (Mother doc) |
| TypeScript + React | Frontend | — |
| OpenAPI + JSON Schema | Contracts, connector manifests | `schemas/connectors/manifest.schema.json` |
| MCP (spec 2026-07-28) | Governed agent access | OAuth 2.1, RFC 9728 protected-resource metadata, RFC 8707 resource indicators, PKCE; dynamic client registration deprecated; next spec due 2027-03-30 |
| OpenTelemetry | Tracing/metrics | Scrub PII from span attributes |
| OpenLineage (spec) | Lineage event model | Adopt the schema, not a server |
| Keycloak | Identity per directive | Pin patched release; Mother doc cites a 9.6-rated CVE — mitigate, don't ignore |
| OWASP Agentic Top 10 (ASI01–ASI10) | Agent threat checklist | Directive §8 |
| petgraph | In-memory path/cycle analysis over PG-loaded subgraphs | Mother benchmark: in-memory ~10× faster than PG for paths |

## Trial
| Technology | Trial question / success metric |
|---|---|
| pgvector 1.0.0 (8 Dec 2026) | Glossary/term retrieval quality vs keyword (Mother: map approved definitions first) |
| Apache DataFusion / Arrow | Analytical queries over exported snapshots; beat plain PG on a 10M-row aggregation |
| pg_duckdb 1.2.3 (PG18/19) | Same question as DataFusion but inside PG; compare ops cost |
| Cytoscape.js / React Flow | Knowledge graph + ontology diagram UX with table fallback |
| promptfoo (MIT), DeepEval (Apache-2.0), Inspect (MIT) | Agent eval harness: pick one that runs in CI on 48+ fixed questions (Mother test set) |
| Durable execution engine — **see open ADR below** | — |

## Assess
| Technology | Why only assess |
|---|---|
| **Blood Browser v0.1.13** | Pre-alpha, unaudited Rust agent browser; used only for a public-docs crawl. Never with credentials or customer data (`tools/video-understanding/README.md`) |
| Moli agent browser (Rust, Apache/MIT) | Restricted browser automation candidate (directive §18 restricted environment) |
| Apache AGE 1.8.0 | Graph projection option; not offered on Cloud SQL (Mother doc); only behind `GraphStore` trait |
| Neo4j | Optional per directive; Mother's three signals decide; preserve any existing implementation until benchmarks justify change |
| OpenFGA / OPA | Only if PG RLS + Rust policy prove insufficient |
| Apache Iceberg / Polaris | Analytical tier later; Atlan uses it for its metadata lakehouse |
| Unity Catalog OSS | Reference for securable hierarchy and catalog APIs |
| Qwen3-VL (Apache-2.0), Molmo2 | Self-hostable vision models for screenshot/video understanding |
| Inkling-2-Mini (Apache-2.0, 26.4B / 3.4B active, Thinking Machines) | Open-weight model for customer-hosted inference (directive §17 portability) |
| Restate (Rust SDK 0.14) | Durable execution; **server licence BSL** — licence review required |
| Decision models (Jev, OpenAI Decisions, Gemini Decision 2) | Ticket classification only; Mother: test on 200 labelled examples, never decide facts |

## Hold
| Technology | Reason |
|---|---|
| LiteLLM | Poisoned twice in 2026 (Mother doc) |
| LangGraph | Open bug can ignore a human's second answer (Mother doc) |
| Cognee-style LLM fact extraction for facts | Facts must come from code + rules (Mother doc; directive §14) |
| Kubernetes for the first pilot | Directive: only where justified; Mother: not at launch |
| Unrestricted SQL/Cypher/shell tools for agents | Directive §18 |
| RDF/OWL/SHACL as the internal model | Export only if a signed customer needs it (Mother doc) |

## Open ADR question for the owner — durable workflow engine (directive §22)

| Option | Facts (run 1) | For | Against |
|---|---|---|---|
| **Temporal** (Rust SDK GA Sep 2026) | MIT; Atlan moved to Temporal from Argo; customer-hosted Temporal workers in Atlan's runtime | Mature durable workflows, replay, compensation; Rust SDK now GA; matches BYOC worker model | Extra cluster (or paid cloud) to run and secure; Mother doc excluded it |
| **DBOS** (Rust 0.7) | Postgres-backed durable execution | No new infrastructure; state in the same PG | Rust SDK pre-1.0 |
| **apalis** 1.5.0 | Rust job queue with PG backend | Simple, Tokio-native, PG-only | Job queue, not full workflow/replay; build saga/compensation ourselves |
| **pg-boss** (Mother doc choice) | Node; one maintainer; 5 security notices Dec 2026 (Mother doc) | Already chosen for TS pilot | Wrong language if backend is Rust; maintainer risk |

Recommendation for the ADR (assumption, for the owner to decide): start with **outbox + apalis (or DBOS) on PostgreSQL** for M0–M2 connectors and syncs, behind a `WorkflowEngine` trait, and run a **Temporal trial** at M5 when agent executions need multi-step approval waits, compensation and replay. Revisit if DBOS Rust reaches 1.0. Never claim exactly-once across external systems (directive §22).

## Related open ADRs
- ADR-001 backend language for the April pilot: Rust (directive) vs TypeScript (Mother doc).
- ADR-00x identity: Keycloak (directive) vs customer SSO only (Mother doc).
- ADR-00x model access layer: own adapter layer (directive §17) vs none (Mother doc).
