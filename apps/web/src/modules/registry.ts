/**
 * The 25 Axiom console modules (directive §14). `workstream` names the owner of the backend the module
 * depends on (coord/AGENT_RULES.md and PARALLEL_DIRECTIVE §5-§15). `contract` is a PLANNED path only.
 * `mockView` marks modules that have a dev-only MSW view; everything else renders BackendPending.
 */
export type ModuleGroup =
  | "Overview"
  | "Ontology & Graph"
  | "Data"
  | "Intelligence"
  | "Agents & Automation"
  | "Delivery"
  | "Trust & Governance"
  | "Platform";

export type MockView = "connectors" | "approvals" | "catalog" | "graph" | "ontology";

/** Modules wired to REAL routes on main (crates/api/src/{ontology,catalog,intelligence,agents,outcomes}.rs). */
export type RealView = "studio" | "explorer" | "graph" | "exposure" | "catalog" | "glossary" | "lineage" | "risk" | "agents" | "approvals" | "outcomes";

export interface ModuleDef {
  id: string;
  title: string;
  path: string;
  group: ModuleGroup;
  workstream: string;
  summary: string;
  contract?: string;
  mockView?: MockView;
  /** Set when the module is served by a REAL backend route on main. */
  realView?: RealView;
  keywords?: string[];
  /** Planned interaction design (docs/research/ONTOLOGY_CATALOG_DEEP_DIVE.md §6, recs 7-10). Shown as a plan, never as a feature. */
  plannedUx?: string[];
}

const GRAPH_UX = [
  "Opens 1 hop upstream + 1 hop downstream; + on a node expands it; Expand all is capped",
  "Click an edge to open its details in a side split; nodes you may not see are shown masked",
  "Time-range filter; impact table with CSV download; export as image",
];

const PLANNED_UX: Record<string, string[]> = {
  "entity-explorer": [
    "Type-ahead search: object types and properties first, then objects; full results with facets",
    "Object types grouped by domain, favourites pinned on top; preview pane before exploring",
    "Saved explorations; bulk actions on a result set become ONE approval with a diff (never direct writes)",
  ],
  "knowledge-graph": GRAPH_UX,
  "data-lineage": GRAPH_UX,
  "data-catalog": [
    "Asset page tabs: Overview · Schema · Lineage · Usage · Policies · Activity",
    "Certified badge (boosted in search), Request access, and a “why is this masked?” policy explainer",
    "Domain-first discover home; tag picker separates governed tags from others",
  ],
  "business-glossary": [
    "Glossary → Category → Term tree with a typed-relations panel",
    "Import template exported from the app; metric pages with a form ⇄ YAML toggle and inline server validation",
  ],
};

export const GROUP_ORDER: ModuleGroup[] = [
  "Overview",
  "Ontology & Graph",
  "Data",
  "Intelligence",
  "Agents & Automation",
  "Delivery",
  "Trust & Governance",
  "Platform",
];

export const MODULES: ModuleDef[] = [
  { id: "executive-overview", title: "Executive overview", path: "/overview", group: "Overview", workstream: "F/H — M4 Intelligence, M6 Outcomes", summary: "Cross-enterprise risks, opportunities and outcome progress, each backed by evidence.", contract: "GET /api/v1/overview", keywords: ["dashboard", "kpis"] },
  { id: "outcomes", title: "Outcomes", path: "/outcomes", group: "Overview", workstream: "H — M6 Outcome Intelligence", summary: "Business outcomes, baselines, measured impact and outcome evidence.", contract: "GET /api/v1/outcomes", realView: "outcomes", keywords: ["kpi", "value"] },
  { id: "ontology-studio", title: "Ontology studio", path: "/ontology/studio", group: "Ontology & Graph", workstream: "C — M1 Ontology Engine", summary: "Design object types, properties and link types; changes go through reviewable change proposals.", contract: "GET /api/v1/ontology", mockView: "ontology", realView: "studio", keywords: ["object type", "schema", "model"] },
  { id: "knowledge-graph", title: "Knowledge graph", path: "/ontology/graph", group: "Ontology & Graph", workstream: "C — M1 Ontology Engine", summary: "Explore entities and relationships one hop at a time; inferred edges are marked.", contract: "GET /api/v1/objects/{id}/graph", mockView: "graph", realView: "graph", keywords: ["relationships", "network"] },
  { id: "entity-explorer", title: "Entity explorer", path: "/ontology/entities", group: "Ontology & Graph", workstream: "C — M1 Ontology Engine", summary: "Search and inspect ontology objects with their properties, links and sources.", contract: "GET /api/v1/objects", realView: "explorer", keywords: ["search", "objects", "customer"] },
  { id: "data-catalog", title: "Data catalog", path: "/data/catalog", group: "Data", workstream: "E — M3 Catalog and Governance", summary: "Discovered datasets and assets with ownership, certification and trust signals.", contract: "GET /api/v1/catalog/assets", mockView: "catalog", realView: "catalog", keywords: ["datasets", "assets", "tables"] },
  { id: "business-glossary", title: "Business glossary", path: "/data/glossary", group: "Data", workstream: "E — M3 Catalog and Governance", summary: "Governed business terms linked to ontology types and catalog assets.", contract: "GET /api/v1/catalog/glossaries/{id}", realView: "glossary", keywords: ["terms", "definitions"] },
  { id: "data-lineage", title: "Data lineage", path: "/data/lineage", group: "Data", workstream: "E — M3 Catalog and Governance", summary: "Upstream and downstream lineage from source systems to ontology and outcomes.", contract: "GET /api/v1/catalog/assets/{id}/lineage", realView: "lineage", keywords: ["upstream", "downstream"] },
  { id: "data-sources", title: "Data sources", path: "/data/sources", group: "Data", workstream: "D — M2 Enterprise Connectors", summary: "Registered source systems, discovered schemas and sync history.", contract: "GET /api/v1/sources", keywords: ["systems", "schemas"] },
  { id: "connectors", title: "Connectors", path: "/data/connectors", group: "Data", workstream: "D — M2 Enterprise Connectors", summary: "Connector manifests, health and configuration.", contract: "GET /api/v1/connectors", mockView: "connectors", keywords: ["integrations", "sync"] },
  { id: "data-quality", title: "Data quality", path: "/data/quality", group: "Data", workstream: "E — M3 Catalog and Governance", summary: "Quality rules, checks and incidents per asset.", contract: "GET /api/v1/quality/checks", keywords: ["checks", "rules"] },
  { id: "financial-intelligence", title: "Financial intelligence", path: "/intelligence/financial", group: "Intelligence", workstream: "F — M4 Enterprise Intelligence", summary: "Financial exposure across customers, contracts and delivery, explained through connected business relationships and source evidence.", contract: "GET /api/v1/intelligence/analysis", realView: "exposure", keywords: ["revenue", "invoices", "cash", "exposure"] },
  { id: "risk-intelligence", title: "Risk intelligence", path: "/intelligence/risk", group: "Intelligence", workstream: "F — M4 Enterprise Intelligence", summary: "Detected financial and operational risks with evidence-backed explanations.", contract: "GET /api/v1/intelligence/insights", realView: "risk", keywords: ["risk", "churn"] },
  { id: "agent-studio", title: "Agent studio", path: "/agents/studio", group: "Agents & Automation", workstream: "G — M5 Agentic Infrastructure", summary: "Compose governed agents from approved tools, policies and evaluations.", contract: "GET /api/v1/agent-definitions", keywords: ["build agent", "tools", "mcp"] },
  { id: "agents", title: "Agents", path: "/agents", group: "Agents & Automation", workstream: "G — M5 Agentic Infrastructure", summary: "Deployed agents, their runs, tool calls and policy decisions.", contract: "GET /api/v1/agents", realView: "agents", keywords: ["runs", "ai"] },
  { id: "workflows", title: "Workflows", path: "/automation/workflows", group: "Agents & Automation", workstream: "I — M7 Enterprise Automation", summary: "Workflow definitions and executions, including simulated actions.", contract: "GET /api/v1/workflows", keywords: ["automation", "process"] },
  { id: "approvals", title: "Approvals", path: "/automation/approvals", group: "Agents & Automation", workstream: "G/I — M5 Agents, M7 Automation", summary: "Human approval of proposed actions with policy result, risk class and dry-run diff.", contract: "GET /api/v1/agents/drafts", mockView: "approvals", realView: "approvals", keywords: ["review", "human in the loop"] },
  { id: "implementations", title: "Implementations", path: "/delivery/implementations", group: "Delivery", workstream: "I — M7 Enterprise Automation", summary: "Enterprise implementation plans, tasks and quality verification.", contract: "GET /api/v1/implementations", keywords: ["projects", "rollout"] },
  { id: "migrations", title: "Migrations", path: "/delivery/migrations", group: "Delivery", workstream: "I — M7 Enterprise Automation", summary: "Migration planning, execution and reconciliation evidence.", contract: "GET /api/v1/migrations", keywords: ["move", "cutover"] },
  { id: "evidence", title: "Evidence", path: "/trust/evidence", group: "Trust & Governance", workstream: "K — M9 Continuous Assurance", summary: "Evidence records per fact, action and outcome; exportable evidence packs.", contract: "GET /api/v1/evidence", keywords: ["proof", "export"] },
  { id: "audit-logs", title: "Audit logs", path: "/trust/audit", group: "Trust & Governance", workstream: "A — M0.1 Security", summary: "Tamper-evident audit trail of security-relevant events.", contract: "GET /api/v1/audit/events", keywords: ["audit", "trail", "events"] },
  { id: "security", title: "Security", path: "/trust/security", group: "Trust & Governance", workstream: "A — M0.1 Security", summary: "Identity providers, roles, policies and access reviews.", contract: "GET /api/v1/security/policies", keywords: ["roles", "policies", "sso"] },
  { id: "compliance", title: "Compliance", path: "/trust/compliance", group: "Trust & Governance", workstream: "K — M9 Continuous Assurance", summary: "SOC 2, ISO 27001, ISO 42001, GDPR and AIUC-1 control status with evidence.", contract: "GET /api/v1/compliance/controls", keywords: ["soc2", "iso", "gdpr"] },
  { id: "administration", title: "Administration", path: "/platform/admin", group: "Platform", workstream: "A — M0.1 Security", summary: "Tenant settings, users and service accounts. Your current session is shown from your token.", contract: "GET /api/v1/admin/tenant", keywords: ["settings", "users", "session"] },
  { id: "byoc", title: "BYOC deployment management", path: "/platform/byoc", group: "Platform", workstream: "B — Cloud and BYOC", summary: "Pooled, silo and bring-your-own-cloud deployments across GCP, AWS and Azure.", contract: "GET /api/v1/deployments", keywords: ["cloud", "gcp", "aws", "azure", "deployment"] },
];

for (const m of MODULES) m.plannedUx = PLANNED_UX[m.id];

export function moduleByPath(pathname: string): ModuleDef | undefined {
  return MODULES.find((m) => m.path === pathname);
}

export function modulesByGroup(): Array<{ group: ModuleGroup; modules: ModuleDef[] }> {
  return GROUP_ORDER.map((group) => ({ group, modules: MODULES.filter((m) => m.group === group) }));
}

export function searchModules(query: string): ModuleDef[] {
  const q = query.trim().toLowerCase();
  if (!q) return MODULES;
  return MODULES.filter((m) => [m.title, m.group, m.summary, ...(m.keywords ?? [])].some((s) => s.toLowerCase().includes(q)));
}
