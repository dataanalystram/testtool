import type { OntologyLink, OntologyObject } from "@/api/ontology";
import { emptyGraph, frontier, mergeSubgraph } from "./graphModel";

const o = (id: string): OntologyObject => ({ id, object_type: "t", classification: "internal", markings: [], owner: null, properties: { name: id }, provenance: null, valid_from: "2026-01-01T00:00:00Z", valid_to: null, synthetic: true, version: 1, redacted_fields: [] });
const l = (id: string, s: string, t: string): OntologyLink => ({ id, link_type: "x", source: s, target: t, assertion: "fact", confidence: null, evidence_ids: [], provenance: null, synthetic: true });

test("merge assigns hop distance from the expanded node and keeps only edges with both ends present", () => {
  let g = mergeSubgraph(emptyGraph("a"), "a", { nodes: [o("a"), o("b")], edges: [l("e1", "a", "b"), l("e2", "b", "ghost")], depth_reached: 1, truncated: false });
  expect([...g.edges.keys()]).toEqual(["e1"]);
  expect(g.hop.get("b")).toBe(1);
  g = mergeSubgraph(g, "b", { nodes: [o("b"), o("c")], edges: [l("e3", "b", "c")], depth_reached: 1, truncated: true });
  expect(g.hop.get("c")).toBe(2);
  expect(g.truncated).toBe(true);
  expect(frontier(g)).toEqual(["c"]);
});
