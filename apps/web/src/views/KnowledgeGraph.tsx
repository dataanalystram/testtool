import { useEffect, useRef, useState } from "react";
import cytoscape from "cytoscape";
import { title, type LinkRecord, type VisibleObject } from "../api";
import { useApi } from "./useApi";

interface Props {
  selected: string | null;
  onSelect: (id: string) => void;
}

const COLORS: Record<string, string> = {
  customer: "#2f6fde",
  organisation: "#6b7280",
  contract: "#0f9d58",
  invoice: "#d93025",
  project: "#f29900",
  risk: "#a142f4",
  support_ticket: "#e8710a",
  opportunity: "#12b5cb",
  contact: "#9aa0a6",
  product_usage: "#80868b",
};

export default function KnowledgeGraph({ selected, onSelect }: Props) {
  const [depth, setDepth] = useState(2);
  const g = useApi<{ nodes: VisibleObject[]; edges: LinkRecord[] }>(selected ? `/v1/objects/${selected}/graph?depth=${depth}` : null);
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!ref.current || !g.data) return;
    const cy = cytoscape({
      container: ref.current,
      elements: [
        ...g.data.nodes.map((n) => ({ data: { id: n.id, label: title(n), color: COLORS[n.object_type] ?? "#555", root: n.id === selected ? 1 : 0 } })),
        ...g.data.edges.map((e) => ({ data: { id: e.id, source: e.source, target: e.target, label: e.link_type, assertion: e.assertion } })),
      ],
      style: [
        { selector: "node", style: { label: "data(label)", "background-color": "data(color)", "font-size": 9, color: "#222", "text-wrap": "wrap", "text-max-width": "110px" } },
        { selector: "node[root = 1]", style: { "border-width": 3, "border-color": "#000" } },
        { selector: "edge", style: { label: "data(label)", "font-size": 7, width: 1.5, "curve-style": "bezier", "target-arrow-shape": "triangle" } },
        { selector: "edge[assertion = 'inferred']", style: { "line-style": "dashed" } },
        { selector: "edge[assertion = 'predicted']", style: { "line-style": "dotted", "line-color": "#a142f4" } },
      ],
      layout: { name: "cose", animate: false },
    });
    cy.on("tap", "node", (ev) => onSelect(ev.target.id()));
    return () => cy.destroy();
  }, [g.data, selected, onSelect]);

  if (!selected) return <p>Select an object in the Object Explorer first.</p>;
  return (
    <section>
      <h2>Interactive Knowledge Graph</h2>
      <p className="hint">
        Traversal is filtered at every hop: objects you may not see are neither drawn nor expanded. Solid = fact, dashed = inferred, dotted = predicted.{" "}
        <label>
          depth{" "}
          <select value={depth} onChange={(e) => setDepth(Number(e.target.value))}>
            {[1, 2, 3, 4].map((d) => (
              <option key={d}>{d}</option>
            ))}
          </select>
        </label>
      </p>
      {g.error && <div className="error">{g.error}</div>}
      <p>
        {g.data?.nodes.length ?? 0} visible objects, {g.data?.edges.length ?? 0} visible relationships
      </p>
      <div ref={ref} className="cy" data-testid="graph" />
    </section>
  );
}
