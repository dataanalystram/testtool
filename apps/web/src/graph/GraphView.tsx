import cytoscape, { type Core, type ElementDefinition } from "cytoscape";
import { useEffect, useRef } from "react";
import type { GraphNeighbourhoodView as GraphNeighbourhood } from "@/api/contracts";

export function toElements(g: GraphNeighbourhood): ElementDefinition[] {
  return [
    ...g.nodes.map((n) => ({ data: { id: n.id, label: `${n.label}\n(${n.type})`, type: n.type, provenance: n.provenance ?? "source" } })),
    ...g.edges.map((e) => ({ data: { id: e.id, source: e.source, target: e.target, label: e.label, provenance: e.provenance ?? "source" } })),
  ];
}

/**
 * Cytoscape.js relationship graph (canvas). Inferred edges are dashed (UX notes §2 Knowledge Graph).
 * Canvas is not accessible on its own, so callers must render the same data as a table alongside it.
 */
export function GraphView({ data, label, dark }: { data: GraphNeighbourhood; label: string; dark: boolean }) {
  const host = useRef<HTMLDivElement>(null);
  const cy = useRef<Core | null>(null);

  useEffect(() => {
    if (!host.current) return;
    const fg = dark ? "#e7edf4" : "#17202b";
    cy.current = cytoscape({
      container: host.current,
      elements: toElements(data),
      layout: { name: "cose", animate: false, padding: 24 },
      wheelSensitivity: 0.2,
      style: [
        { selector: "node", style: { label: "data(label)", "text-wrap": "wrap", "font-size": 11, color: fg, "text-valign": "bottom", "text-margin-y": 6, "background-color": "#3a6fb5", width: 28, height: 28 } },
        { selector: 'node[provenance = "inferred"]', style: { "background-color": "#b5651d", shape: "diamond" } },
        { selector: "edge", style: { label: "data(label)", "font-size": 10, color: fg, width: 2, "line-color": "#8395a7", "target-arrow-color": "#8395a7", "target-arrow-shape": "triangle", "curve-style": "bezier", "text-rotation": "autorotate" } },
        { selector: 'edge[provenance = "inferred"]', style: { "line-style": "dashed" } },
      ],
    });
    return () => {
      cy.current?.destroy();
      cy.current = null;
    };
  }, [data, dark]);

  return <div ref={host} className="ax-graph" role="img" aria-label={label} data-testid="cytoscape-graph" />;
}
