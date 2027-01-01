import { GROUP_ORDER, MODULES, moduleByPath, searchModules } from "./registry";

// Sentence case (docs/design/AXIOM_DESIGN_SYSTEM.md §3).
const REQUIRED = [
  "Executive overview", "Outcomes", "Ontology studio", "Knowledge graph", "Entity explorer", "Data catalog",
  "Business glossary", "Data lineage", "Data sources", "Connectors", "Data quality", "Financial intelligence",
  "Risk intelligence", "Agent studio", "Agents", "Workflows", "Approvals", "Implementations", "Migrations",
  "Evidence", "Audit logs", "Security", "Compliance", "Administration", "BYOC deployment management",
];

test("registry has exactly the 25 directive modules", () => {
  expect(MODULES.map((m) => m.title).sort()).toEqual([...REQUIRED].sort());
});

test("paths and ids are unique and every module names an owning workstream", () => {
  expect(new Set(MODULES.map((m) => m.path)).size).toBe(MODULES.length);
  expect(new Set(MODULES.map((m) => m.id)).size).toBe(MODULES.length);
  for (const m of MODULES) {
    expect(m.workstream.length).toBeGreaterThan(0);
    expect(GROUP_ORDER).toContain(m.group);
  }
});

test("lookup and search", () => {
  expect(moduleByPath("/data/catalog")?.title).toBe("Data Catalog");
  expect(moduleByPath("/overview")?.title).toBe("Executive overview");
  expect(moduleByPath("/")).toBeUndefined();
  expect(searchModules("gdpr").map((m) => m.id)).toEqual(["compliance"]);
  expect(searchModules("")).toHaveLength(25);
});
