import { GROUP_ORDER, MODULES, moduleByPath, searchModules } from "./registry";

const REQUIRED = [
  "Executive Overview", "Outcomes", "Ontology Studio", "Knowledge Graph", "Entity Explorer", "Data Catalog",
  "Business Glossary", "Data Lineage", "Data Sources", "Connectors", "Data Quality", "Financial Intelligence",
  "Risk Intelligence", "Agent Studio", "Agents", "Workflows", "Approvals", "Implementations", "Migrations",
  "Evidence", "Audit Logs", "Security", "Compliance", "Administration", "BYOC Deployment Management",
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
  expect(moduleByPath("/overview")?.title).toBe("Executive Overview");
  expect(moduleByPath("/")).toBeUndefined();
  expect(searchModules("gdpr").map((m) => m.id)).toEqual(["compliance"]);
  expect(searchModules("")).toHaveLength(25);
});
