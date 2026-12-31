import cytoscape, { type ConcentricLayoutOptions, type Core, type ElementDefinition, type NodeSingular } from "cytoscape";
import { useEffect, useRef } from "react";

export interface CanvasNode {
  id: string;
  label: string;
  typeKey: string;
  hop: number;
  focus: boolean;
}
export interface CanvasEdge {
  id: string;
  source: string;
  target: string;
  label: string;
  assertion: "fact" | "inferred" | "predicted";
}

const PALETTE_LIGHT = ["#1f4f8f", "#1d6b45", "#8a4b08", "#6d2463", "#3b3592", "#145656", "#7a1f1f", "#4a5666", "#5a4a12", "#174a5a", "#4b2a7a"];
const PALETTE_DARK = ["#7fb0ff", "#6fd39b", "#f2b866", "#ef9fe2", "#b3adff", "#79d6d6", "#ff9e9e", "#b9c5d3", "#e0cf7a", "#86cfe6", "#c9a8ff"];

/**
 * Cytoscape.js canvas for the knowledge graph. Layout: concentric rings by hop distance from the focus,
 * with label sizes included in overlap avoidance and a text background on every label, so labels stay
 * readable in light and dark themes. The canvas is decorative for assistive tech: the same nodes and
 * links are always rendered as tables beside it (callers must do so).
 */
export function OntologyGraphCanvas({
  nodes,
  edges,
  types,
  dark,
  label,
  showEdgeLabels,
  selected,
  onSelectNode,
  onSelectEdge,
}: {
  nodes: CanvasNode[];
  edges: CanvasEdge[];
  types: string[];
  dark: boolean;
  label: string;
  showEdgeLabels: boolean;
  selected: string | null;
  onSelectNode: (id: string) => void;
  onSelectEdge: (id: string) => void;
}) {
  const host = useRef<HTMLDivElement>(null);
  const cy = useRef<Core | null>(null);
  const handlers = useRef({ onSelectNode, onSelectEdge });
  handlers.current = { onSelectNode, onSelectEdge };

  useEffect(() => {
    if (!host.current) return;
    const fg = dark ? "#e7edf4" : "#17202b";
    const bg = dark ? "#161d26" : "#ffffff";
    const palette = dark ? PALETTE_DARK : PALETTE_LIGHT;
    const color = (t: string) => palette[Math.max(0, types.indexOf(t)) % palette.length] ?? palette[0];
    const elements: ElementDefinition[] = [
      ...nodes.map((n) => ({ data: { id: n.id, label: n.label, hop: n.hop, color: color(n.typeKey) }, classes: n.focus ? "focus" : "" })),
      ...edges.map((e) => ({ data: { id: e.id, source: e.source, target: e.target, label: e.label }, classes: e.assertion })),
    ];
    const maxHop = nodes.reduce((m, n) => Math.max(m, n.hop), 0);
    const layout = {
      name: "concentric",
      animate: false,
      padding: 32,
      minNodeSpacing: 20,
      spacingFactor: 0.9,
      avoidOverlap: true,
      nodeDimensionsIncludeLabels: true,
      startAngle: (3 * Math.PI) / 2,
      concentric: (n: NodeSingular) => maxHop - Number(n.data("hop") ?? 0),
      levelWidth: () => 1,
    } as ConcentricLayoutOptions;
    const instance = cytoscape({
      container: host.current,
      elements,
      layout,
      wheelSensitivity: 0.2,
      minZoom: 0.3,
      maxZoom: 2.5,
      style: [
        {
          selector: "node",
          style: {
            label: "data(label)",
            "text-wrap": "wrap",
            "text-max-width": "120px",
            "font-size": 13,
            "font-family": "system-ui, -apple-system, Segoe UI, Roboto, sans-serif",
            color: fg,
            "text-valign": "bottom",
            "text-halign": "center",
            "text-margin-y": 6,
            "text-background-color": bg,
            "text-background-opacity": 0.92,
            "text-background-padding": "3px",
            "text-background-shape": "roundrectangle",
            "background-color": "data(color)",
            "border-width": 2,
            "border-color": bg,
            width: 26,
            height: 26,
          },
        },
        { selector: "node.focus", style: { width: 36, height: 36, "border-width": 4, "border-color": fg, "font-weight": "bold" } },
        { selector: "node:selected", style: { "border-width": 4, "border-color": dark ? "#9cc2ff" : "#0b5fff" } },
        {
          selector: "edge",
          style: {
            width: 2,
            "curve-style": "bezier",
            "line-color": dark ? "#93a4b6" : "#5b6b7d",
            "target-arrow-color": dark ? "#93a4b6" : "#5b6b7d",
            "target-arrow-shape": "triangle",
            "arrow-scale": 0.9,
            label: showEdgeLabels ? "data(label)" : "",
            "font-size": 11,
            color: fg,
            "text-rotation": "autorotate",
            "text-background-color": bg,
            "text-background-opacity": 0.92,
            "text-background-padding": "2px",
            "text-background-shape": "roundrectangle",
          },
        },
        { selector: "edge.inferred", style: { "line-style": "dashed", "line-color": dark ? "#f2b866" : "#a15c07", "target-arrow-color": dark ? "#f2b866" : "#a15c07" } },
        { selector: "edge.predicted", style: { "line-style": "dotted", width: 3, "line-color": dark ? "#c9a8ff" : "#6d28d9", "target-arrow-color": dark ? "#c9a8ff" : "#6d28d9" } },
        { selector: "edge:selected", style: { width: 4 } },
      ],
    });
    instance.on("tap", "node", (e) => handlers.current.onSelectNode(String(e.target.id())));
    instance.on("tap", "edge", (e) => handlers.current.onSelectEdge(String(e.target.id())));
    cy.current = instance;
    return () => {
      instance.destroy();
      cy.current = null;
    };
  }, [nodes, edges, types, dark, showEdgeLabels]);

  useEffect(() => {
    const c = cy.current;
    if (!c) return;
    c.elements().unselect();
    if (selected) c.getElementById(selected).select();
  }, [selected, nodes, edges]);

  return <div ref={host} className="ax-graph ax-graph--lg" role="img" aria-label={label} data-testid="cytoscape-graph" />;
}
