import { Background, Controls, ReactFlow, type Edge, type Node } from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { useMemo } from "react";
import type { OntologySchema } from "@/api/contract_shim";

export function toFlow(schema: OntologySchema): { nodes: Node[]; edges: Edge[] } {
  const cols = 3;
  const nodes: Node[] = schema.object_types.map((t, i) => ({
    id: t.api_name,
    position: { x: (i % cols) * 240, y: Math.floor(i / cols) * 140 },
    data: { label: `${t.display_name} · ${t.status} · ${t.property_count} props` },
    ariaLabel: `Object type ${t.display_name}, ${t.status}, ${t.property_count} properties`,
  }));
  const edges: Edge[] = schema.link_types.map((l) => ({
    id: l.api_name,
    source: l.from,
    target: l.to,
    label: `${l.api_name} (${l.cardinality})`,
  }));
  return { nodes, edges };
}

/** React Flow canvas for ontology design (read-only preview in this release; edits will create change proposals). */
export function OntologyCanvas({ schema, dark }: { schema: OntologySchema; dark: boolean }) {
  const { nodes, edges } = useMemo(() => toFlow(schema), [schema]);
  return (
    <div className="ax-flow" data-testid="ontology-canvas">
      <ReactFlow nodes={nodes} edges={edges} fitView nodesDraggable={false} nodesConnectable={false} colorMode={dark ? "dark" : "light"} aria-label="Ontology object types and link types">
        <Background />
        <Controls showInteractive={false} />
      </ReactFlow>
    </div>
  );
}
