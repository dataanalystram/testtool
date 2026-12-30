import { toFlow } from "./OntologyCanvas";

test("object types become nodes and link types become edges", () => {
  const { nodes, edges } = toFlow({
    object_types: [
      { api_name: "customer", display_name: "Customer", status: "active", property_count: 4 },
      { api_name: "invoice", display_name: "Invoice", status: "experimental", property_count: 6 },
    ],
    link_types: [{ api_name: "billed_to", from: "invoice", to: "customer", cardinality: "one" }],
  });
  expect(nodes.map((n) => n.id)).toEqual(["customer", "invoice"]);
  expect(edges[0]).toMatchObject({ source: "invoice", target: "customer" });
});
