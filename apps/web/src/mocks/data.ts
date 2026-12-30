/**
 * SYNTHETIC fixture data for dev-only mock mode. Invented names; no real customer, person or system.
 * Shaped around the §18 acceptance scenario (customer → contract → invoices → risk) so screens can be
 * exercised before backends exist. Never shown without the MOCK DATA banner.
 */
import type { ApprovalRequest, CatalogAsset, ConnectorSummary, GraphNeighbourhood, OntologySchema, Page } from "@/api/contract_shim";

const page = <T,>(items: T[]): Page<T> => ({ items, next_cursor: null });

export const connectors: Page<ConnectorSummary> = page([
  { id: "conn-crm", name: "CRM (synthetic fixture)", kind: "crm", status: "healthy", last_sync_at: "2026-12-30T08:00:00Z" },
  { id: "conn-erp", name: "ERP / invoicing (synthetic fixture)", kind: "erp", status: "degraded", last_sync_at: "2026-12-29T22:10:00Z" },
  { id: "conn-pm", name: "Project tracker (synthetic fixture)", kind: "project_management", status: "healthy", last_sync_at: "2026-12-30T07:45:00Z" },
  { id: "conn-usage", name: "Product usage events (synthetic fixture)", kind: "event_stream", status: "failing", last_sync_at: null },
]);

export const approvals: Page<ApprovalRequest> = page([
  { id: "apr-1", action: "Send payment reminder to Northwind Synthetic Ltd", proposed_by: "collections-agent v0 (mock)", risk_class: "low", policy_result: "requires_approval", state: "pending", created_at: "2026-12-30T09:00:00Z" },
  { id: "apr-2", action: "Pause renewal discount for Contoso Synthetic plc", proposed_by: "revenue-agent v0 (mock)", risk_class: "high", policy_result: "requires_approval", state: "pending", created_at: "2026-12-30T09:05:00Z" },
]);

export const catalogAssets: Page<CatalogAsset> = page([
  { id: "a-1", name: "crm.accounts", source: "CRM (synthetic fixture)", kind: "table", certified: true, owner: "data-team (mock)" },
  { id: "a-2", name: "erp.invoices", source: "ERP / invoicing (synthetic fixture)", kind: "table", certified: false, owner: null },
  { id: "a-3", name: "usage.daily_active", source: "Product usage events (synthetic fixture)", kind: "view", certified: false, owner: "product (mock)" },
]);

export const ontologySchema: OntologySchema = {
  object_types: [
    { api_name: "customer", display_name: "Customer", status: "active", property_count: 6 },
    { api_name: "person", display_name: "Person", status: "active", property_count: 5 },
    { api_name: "contract", display_name: "Contract", status: "active", property_count: 7 },
    { api_name: "invoice", display_name: "Invoice", status: "experimental", property_count: 8 },
    { api_name: "project", display_name: "Project", status: "experimental", property_count: 5 },
    { api_name: "product_usage", display_name: "Product usage", status: "experimental", property_count: 4 },
  ],
  link_types: [
    { api_name: "contact_of", from: "person", to: "customer", cardinality: "many" },
    { api_name: "contract_with", from: "contract", to: "customer", cardinality: "one" },
    { api_name: "billed_under", from: "invoice", to: "contract", cardinality: "one" },
    { api_name: "delivers", from: "project", to: "contract", cardinality: "one" },
    { api_name: "usage_of", from: "product_usage", to: "customer", cardinality: "one" },
  ],
};

export const neighbourhood: GraphNeighbourhood = {
  nodes: [
    { id: "customer-1", label: "Northwind Synthetic Ltd", type: "Customer" },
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
