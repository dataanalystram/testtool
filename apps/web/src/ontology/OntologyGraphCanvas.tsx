import cytoscape, { type ConcentricLayoutOptions, type Core, type ElementDefinition, type NodeSingular } from "cytoscape";
import { useEffect, useRef, useState } from "react";
import { displayName } from "@/live/format";
import { labelFontFor, shortLabel, type EdgeLabelMode } from "./graphLabels";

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

/** Object-type hues: muted, near-equal lightness, derived from the Axiom palette (design system §2). */
const PALETTE_LIGHT = ["#2f7466", "#5b6f86", "#8c6a2f", "#7a5a78", "#4f6b3e", "#6a6258", "#3f6f80", "#85584a"];
const PALETTE_DARK = ["#6cc3b0", "#9db1c8", "#d4ad6a", "#c19bbf", "#9fbf8a", "#b3aa9e", "#86bccc", "#cf9e8f"];

/**
 * Cytoscape.js canvas for the knowledge graph. Layout: concentric rings by hop distance from the focus,
 * with label sizes included in overlap avoidance and a text background on every label, so labels stay
 * readable in light and dark themes. Labels are truncated on the canvas (full name on hover) and scaled
 * with the zoom so they are never drawn smaller than 11 CSS px, also at "fit" on a large graph.
 * The canvas is decorative for assistive tech: the same nodes and links are always rendered as tables
 * beside it (callers must do so).
 */
export function OntologyGraphCanvas({
  nodes,
  edges,
  types,
  dark,
  label,
  edgeLabels,
  selected,
  onSelectNode,
  onSelectEdge,
}: {
  nodes: CanvasNode[];
  edges: CanvasEdge[];
  types: string[];
  dark: boolean;
  label: string;
  /** all: every link is labelled; selected: only the links of the selected object (or the selected link); off. */
  edgeLabels: EdgeLabelMode;
  selected: string | null;
  onSelectNode: (id: string) => void;
  onSelectEdge: (id: string) => void;
}) {
  const host = useRef<HTMLDivElement>(null);
  const cy = useRef<Core | null>(null);
  const [tip, setTip] = useState<{ x: number; y: number; text: string } | null>(null);
  const handlers = useRef({ onSelectNode, onSelectEdge });
  handlers.current = { onSelectNode, onSelectEdge };

  useEffect(() => {
    if (!host.current) return;
    const fg = dark ? "#e3e8e5" : "#1b2320";
    const muted = dark ? "#9da9a3" : "#56615c";
    const ochre = dark ? "#e3ae5c" : "#8a5a0b";
    const accent = dark ? "#6cc3b0" : "#1d6b5f";
    const bg = dark ? "#1a2220" : "#ffffff";
    const palette = dark ? PALETTE_DARK : PALETTE_LIGHT;
    const color = (t: string) => palette[Math.max(0, types.indexOf(t)) % palette.length] ?? palette[0];
    const elements: ElementDefinition[] = [
      ...nodes.map((n) => ({ data: { id: n.id, label: displayName(n.label), short: shortLabel(displayName(n.label)), hop: n.hop, color: color(n.typeKey) }, classes: n.focus ? "focus" : "" })),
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
            label: "data(short)",
            "text-wrap": "wrap",
            "text-max-width": "120px",
            "font-size": 13,
            "font-family": "Public Sans, ui-sans-serif, Segoe UI, Arial, sans-serif",
            "font-weight": 500,
            color: fg,
            "text-valign": "bottom",
            "text-halign": "center",
            "text-margin-y": 6,
            "text-background-color": bg,
            "text-background-opacity": 0.9,
            "text-background-padding": "2px",
            "text-background-shape": "roundrectangle",
            "background-color": "data(color)",
            "border-width": 2,
            "border-color": bg,
            width: 18,
            height: 18,
          },
        },
        { selector: "node.focus", style: { width: 26, height: 26, "background-color": fg, "border-width": 3, "border-color": accent, "font-weight": 650 } },
        { selector: "node:selected", style: { "border-width": 3, "border-color": accent } },
        {
          selector: "edge",
          style: {
            width: 1.5,
            "curve-style": "bezier",
            "line-color": muted,
            "line-opacity": 0.75,
            "target-arrow-color": muted,
            "target-arrow-shape": "triangle",
            "arrow-scale": 0.7,
            label: edgeLabels === "all" ? "data(label)" : "",
            "font-size": 11,
            "font-family": "Public Sans, ui-sans-serif, Segoe UI, Arial, sans-serif",
            color: muted,
            "text-rotation": "autorotate",
            "text-background-color": bg,
            "text-background-opacity": 0.92,
            "text-background-padding": "2px",
            "text-background-shape": "roundrectangle",
          },
        },
        // Selected-object mode: each incident link is labelled near its FAR end, so labels fan out on a wider
        // ring than the link midpoints (which crowd around a busy focus object) and never sit on the focus.
        { selector: "edge.lab-mid", style: { label: "data(label)" } },
        { selector: "edge.lab-src", style: { "source-label": "data(label)", "source-text-offset": 44, "source-text-rotation": "autorotate" } },
        { selector: "edge.lab-tgt", style: { "target-label": "data(label)", "target-text-offset": 44, "target-text-rotation": "autorotate" } },
        { selector: "edge.inferred", style: { "line-style": "dashed", "line-dash-pattern": [6, 4], "line-opacity": 1, "line-color": ochre, "target-arrow-color": ochre, color: ochre } },
        { selector: "edge.predicted", style: { "line-style": "dotted", width: 2.5, "line-opacity": 1, "line-color": ochre, "target-arrow-color": ochre, color: ochre } },
        { selector: "edge:selected", style: { width: 3, "line-opacity": 1, "line-color": accent, "target-arrow-color": accent } },
      ],
    });
    // Keep labels >= 11 CSS px on screen at any zoom (bypass styles, batched; rAF-throttled on zoom).
    const el = host.current;
    let frame = 0;
    let alive = true;
    const rescale = () => {
      frame = 0;
      // Events and frames can arrive after destroy (re-render on expand/theme): never touch a dead core.
      if (!alive || instance.destroyed()) return;
      const z = instance.zoom();
      const fs = labelFontFor(z);
      const efs = labelFontFor(z, 11, 10, 26);
      instance.batch(() => {
        instance.nodes().style({ "font-size": fs, "text-max-width": `${Math.round(fs * 9.5)}px`, "text-margin-y": Math.round(fs * 0.45) });
        instance.edges().style({ "font-size": efs });
      });
      el.dataset.labelPx = (Math.round(fs * z * 10) / 10).toString();
    };
    const schedule = () => {
      if (alive && !frame) frame = window.requestAnimationFrame(rescale);
    };
    rescale();
    instance.on("layoutstop resize", rescale);
    instance.on("zoom", schedule);
    instance.on("mouseover", "node", (e) => {
      const p = e.target.renderedPosition();
      setTip({ x: p.x, y: p.y, text: String(e.target.data("label") ?? "") });
    });
    instance.on("mouseout", "node", () => setTip(null));
    instance.on("pan zoom", () => setTip(null));
    instance.on("tap", "node", (e) => handlers.current.onSelectNode(String(e.target.id())));
    instance.on("tap", "edge", (e) => handlers.current.onSelectEdge(String(e.target.id())));
    cy.current = instance;
    return () => {
      alive = false;
      if (frame) window.cancelAnimationFrame(frame);
      setTip(null);
      instance.removeAllListeners();
      instance.destroy();
      cy.current = null;
    };
  }, [nodes, edges, types, dark, edgeLabels]);

  useEffect(() => {
    const c = cy.current;
    if (!c) return;
    c.elements().unselect();
    c.batch(() => {
      c.edges().removeClass("lab-mid lab-src lab-tgt");
      if (!selected) return;
      const el = c.getElementById(selected);
      el.select();
      if (edgeLabels !== "selected" || el.empty()) return;
      const node = c.nodes().getElementById(selected);
      if (node.nonempty()) node.connectedEdges().forEach((e) => void e.addClass(e.source().id() === selected ? "lab-tgt" : "lab-src"));
      else c.edges().getElementById(selected).addClass("lab-mid");
    });
    if (host.current) host.current.dataset.labelledEdges = String(c.edges(".lab-mid, .lab-src, .lab-tgt").length);
  }, [selected, nodes, edges, edgeLabels]);

  return (
    <div className="ax-graph-wrap">
      <div ref={host} className="ax-graph ax-graph--lg" role="img" aria-label={label} data-testid="cytoscape-graph" />
      {tip && (
        <div className="ax-graph-tip" aria-hidden="true" data-testid="graph-tooltip" style={{ left: tip.x, top: tip.y }}>
          {tip.text}
        </div>
      )}
    </div>
  );
}
