import type { LineageEdge, LineageNode, LineageResponse } from "@/api/catalog";

/** Cap for "Expand all", same as the knowledge graph. */
export const LINEAGE_EXPAND_ALL_CAP = 60;

/**
 * Client-side lineage neighbourhood built from REAL lineage responses (depth 1 per request: one hop
 * upstream and one downstream). Only what the API returned is held: hidden assets and their edges are
 * never in a response, so they can never be drawn. `level` is signed: < 0 upstream, > 0 downstream.
 */
export interface LineageState {
  focus: string;
  nodes: Map<string, LineageNode>;
  edges: Map<string, LineageEdge>;
  level: Map<string, number>;
  expanded: Set<string>;
}

export function emptyLineage(focus: string): LineageState {
  return { focus, nodes: new Map(), edges: new Map(), level: new Map([[focus, 0]]), expanded: new Set() };
}

/** Signed distance from the focus following edge direction (upstream negative). BFS, first reach wins. */
export function signedLevels(focus: string, edges: Iterable<LineageEdge>): Map<string, number> {
  const out = new Map<string, number>([[focus, 0]]);
  const list = [...edges];
  const queue = [focus];
  while (queue.length) {
    const cur = queue.shift() as string;
    const l = out.get(cur) ?? 0;
    for (const e of list) {
      if (e.source === cur && !out.has(e.target)) {
        out.set(e.target, l >= 0 ? l + 1 : l + 1);
        queue.push(e.target);
      } else if (e.target === cur && !out.has(e.source)) {
        out.set(e.source, l <= 0 ? l - 1 : l - 1);
        queue.push(e.source);
      }
    }
  }
  return out;
}

export function mergeLineage(s: LineageState, center: string, r: LineageResponse): LineageState {
  const nodes = new Map(s.nodes);
  for (const n of r.nodes) nodes.set(n.id, { ...nodes.get(n.id), ...n });
  const edges = new Map(s.edges);
  for (const e of r.edges) if (nodes.has(e.source) && nodes.has(e.target)) edges.set(e.id, e);
  const expanded = new Set(s.expanded);
  expanded.add(center);
  return { ...s, nodes, edges, expanded, level: signedLevels(s.focus, edges.values()) };
}

/** Nodes not yet expanded, nearest to the focus first. */
export function lineageFrontier(s: LineageState): string[] {
  return [...s.nodes.keys()].filter((id) => !s.expanded.has(id)).sort((a, b) => Math.abs(s.level.get(a) ?? 99) - Math.abs(s.level.get(b) ?? 99));
}

export function levelText(l: number | undefined): string {
  if (l === undefined) return "?";
  if (l === 0) return "focus";
  return l < 0 ? `${-l} upstream` : `${l} downstream`;
}
