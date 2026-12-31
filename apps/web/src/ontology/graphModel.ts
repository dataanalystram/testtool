import type { OntologyLink, OntologyObject, Subgraph } from "@/api/ontology";

/** Client-side merge of security-trimmed subgraphs. Only nodes and edges the API returned ever exist here. */
export interface GraphState {
  focus: string;
  nodes: Map<string, OntologyObject>;
  edges: Map<string, OntologyLink>;
  /** Hop distance from the focus object (for the concentric layout). */
  hop: Map<string, number>;
  expanded: Set<string>;
  truncated: boolean;
}

export function emptyGraph(focus: string): GraphState {
  return { focus, nodes: new Map(), edges: new Map(), hop: new Map([[focus, 0]]), expanded: new Set(), truncated: false };
}

/** Merge a subgraph fetched around `from` (one hop) into the state. Edges are kept only when both ends are present. */
export function mergeSubgraph(s: GraphState, from: string, g: Subgraph): GraphState {
  const nodes = new Map(s.nodes);
  const edges = new Map(s.edges);
  const hop = new Map(s.hop);
  const base = hop.get(from) ?? 0;
  for (const n of g.nodes) {
    nodes.set(n.id, n);
    if (!hop.has(n.id)) hop.set(n.id, n.id === from ? base : base + 1);
  }
  for (const e of g.edges) if (nodes.has(e.source) && nodes.has(e.target)) edges.set(e.id, e);
  const expanded = new Set(s.expanded);
  expanded.add(from);
  return { focus: s.focus, nodes, edges, hop, expanded, truncated: s.truncated || g.truncated };
}

/** Next nodes to expand for "Expand all": unexpanded nodes nearest the focus first. */
export function frontier(s: GraphState): string[] {
  return [...s.nodes.keys()].filter((id) => !s.expanded.has(id)).sort((a, b) => (s.hop.get(a) ?? 99) - (s.hop.get(b) ?? 99));
}

export const EXPAND_ALL_CAP = 60;
