import { toFlow } from "./OntologyCanvas";

test("contract ObjectTypeDefs become nodes and LinkTypeDefs become edges", () => {
  const { nodes, edges } = toFlow({
    object_types: [
      { api_name: "customer", display_name: "Customer", primary_key: "customer_id", properties: [{ api_name: "customer_id", display_name: "Customer id", data_type: { kind: "string" } }] },
      { api_name: "invoice", display_name: "Invoice", primary_key: "invoice_id", properties: [] },
    ],
    link_types: [{ api_name: "billed_to", display_name: "Billed to", source_object_type: "invoice", target_object_type: "customer", cardinality: "many_to_one" }],
  });
  expect(nodes.map((n) => n.id)).toEqual(["customer", "invoice"]);
  expect(edges[0]).toMatchObject({ source: "invoice", target: "customer", label: "Billed to (many to one)" });
});
