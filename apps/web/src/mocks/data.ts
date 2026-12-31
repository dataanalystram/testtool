/**
 * SYNTHETIC fixture data for dev-only mock mode. Invented names; no real customer, person or system.
 * Shaped around the §18 acceptance scenario (customer → contract → invoices → risk) so screens can be
 * exercised before backends exist. Never shown without the MOCK DATA banner.
 */
import type { ApprovalRequestView, CatalogAssetView, ConnectorSummaryView, GraphNeighbourhoodView, ObjectTypeDef, OntologySchemaView, Paged, PropertyDef } from "@/api/contracts";

const page = <T,>(items: T[]): Paged<T> => ({ items, next_cursor: null });

export const connectors: Paged<ConnectorSummaryView> = page([
  { id: "conn-crm", name: "CRM (synthetic fixture)", kind: "crm", status: "healthy", last_sync_at: "2026-12-30T08:00:00Z" },
  { id: "conn-erp", name: "ERP / invoicing (synthetic fixture)", kind: "erp", status: "degraded", last_sync_at: "2026-12-29T22:10:00Z" },
  { id: "conn-pm", name: "Project tracker (synthetic fixture)", kind: "project_management", status: "healthy", last_sync_at: "2026-12-30T07:45:00Z" },
  { id: "conn-usage", name: "Product usage events (synthetic fixture)", kind: "event_stream", status: "failing", last_sync_at: null },
]);

export const approvals: Paged<ApprovalRequestView> = page([
  { id: "apr-1", action: "Send payment reminder to Customer A (synthetic)", proposed_by: "collections-agent v0 (mock)", risk_class: "low", policy_result: "requires_approval", state: "pending", created_at: "2026-12-30T09:00:00Z" },
  { id: "apr-2", action: "Pause renewal discount for Customer B (synthetic)", proposed_by: "revenue-agent v0 (mock)", risk_class: "high", policy_result: "requires_approval", state: "pending", created_at: "2026-12-30T09:05:00Z" },
]);

export const catalogAssets: Paged<CatalogAssetView> = page([
  { id: "a-1", name: "crm.accounts", source: "CRM (synthetic fixture)", kind: "table", certified: true, owner: "data-team (mock)" },
  { id: "a-2", name: "erp.invoices", source: "ERP / invoicing (synthetic fixture)", kind: "table", certified: false, owner: null },
  { id: "a-3", name: "usage.daily_active", source: "Product usage events (synthetic fixture)", kind: "view", certified: false, owner: "product (mock)" },
]);

const str = (api_name: string, display_name: string, required = false): PropertyDef => ({ api_name, display_name, data_type: { kind: "string" }, required });
const obj = (api_name: string, display_name: string, props: PropertyDef[], classification: ObjectTypeDef["classification"] = "internal"): ObjectTypeDef => ({
  api_name,
  display_name,
  primary_key: props[0]!.api_name,
  title_property: props[1]?.api_name ?? null,
  classification,
  properties: props,
});

/** Typed against the generated contract ObjectTypeDef / LinkTypeDef, so drift breaks the build. */
export const ontologySchema: OntologySchemaView = {
  object_types: [
    obj("customer", "Customer", [str("customer_id", "Customer id", true), str("name", "Name", true), str("segment", "Segment")]),
    obj("person", "Person", [str("person_id", "Person id", true), str("full_name", "Full name"), str("email", "Email")], "confidential"),
    obj("contract", "Contract", [str("contract_id", "Contract id", true), str("reference", "Reference"), { api_name: "value", display_name: "Value", data_type: { kind: "decimal" } }]),
    obj("invoice", "Invoice", [str("invoice_id", "Invoice id", true), str("number", "Number"), { api_name: "due_date", display_name: "Due date", data_type: { kind: "date" } }]),
    obj("project", "Project", [str("project_id", "Project id", true), str("name", "Name")]),
    obj("product_usage", "Product usage", [str("usage_id", "Usage id", true), { api_name: "active_users", display_name: "Active users", data_type: { kind: "integer" } }]),
  ],
  link_types: [
    { api_name: "contact_of", display_name: "Contact of", source_object_type: "person", target_object_type: "customer", cardinality: "many_to_one" },
    { api_name: "contract_with", display_name: "Contract with", source_object_type: "contract", target_object_type: "customer", cardinality: "many_to_one" },
    { api_name: "billed_under", display_name: "Billed under", source_object_type: "invoice", target_object_type: "contract", cardinality: "many_to_one" },
    { api_name: "delivers", display_name: "Delivers", source_object_type: "project", target_object_type: "contract", cardinality: "many_to_one" },
    { api_name: "usage_of", display_name: "Usage of", source_object_type: "product_usage", target_object_type: "customer", cardinality: "many_to_one" },
  ],
};

export const neighbourhood: GraphNeighbourhoodView = {
  nodes: [
    { id: "customer-1", label: "Customer A (synthetic)", type: "Customer" },
    { id: "person-1", label: "A. Example", type: "Person" },
    { id: "contract-1", label: "MSA-0001", type: "Contract" },
    { id: "invoice-1", label: "INV-1001 (overdue)", type: "Invoice" },
    { id: "invoice-2", label: "INV-1002 (overdue)", type: "Invoice" },
    { id: "project-1", label: "Rollout phase 2", type: "Project" },
    { id: "usage-1", label: "Usage down 40% (30d)", type: "Product usage" },
    { id: "risk-1", label: "Renewal risk", type: "Risk", provenance: "inferred" },
  ],
  edges: [
    { id: "e1", source: "person-1", target: "customer-1", label: "contact of" },
    { id: "e2", source: "contract-1", target: "customer-1", label: "contract with" },
    { id: "e3", source: "invoice-1", target: "contract-1", label: "billed under" },
    { id: "e4", source: "invoice-2", target: "contract-1", label: "billed under" },
    { id: "e5", source: "project-1", target: "contract-1", label: "delivers" },
    { id: "e6", source: "usage-1", target: "customer-1", label: "usage of" },
    { id: "e7", source: "risk-1", target: "customer-1", label: "indicates", provenance: "inferred" },
  ],
};
