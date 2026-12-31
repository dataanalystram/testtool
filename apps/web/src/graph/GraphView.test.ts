import { toElements } from "./GraphView";

test("maps nodes and edges and defaults provenance to source", () => {
  const els = toElements({
    nodes: [{ id: "a", label: "A", type: "Customer" }, { id: "b", label: "B", type: "Invoice", provenance: "inferred" }],
    edges: [{ id: "e", source: "a", target: "b", label: "billed" }],
  });
  expect(els).toHaveLength(3);
  expect(els[0]!.data.provenance).toBe("source");
  expect(els[1]!.data.provenance).toBe("inferred");
  expect(els[2]!.data.source).toBe("a");
});
