/**
 * contract_shim — PROVISIONAL TypeScript mirror of the shared API contracts.
 *
 * Per coord/AGENT_RULES.md, shared types are owned by crates/contracts + docs/integration/CONTRACTS.md
 * (workstream INT). Neither is on main at baseline a1b73b5, and no Axiom HTTP API exists yet, so these
 * types are a local shim. Replace this file with types generated from the published OpenAPI document
 * once INT / A (King) / C (ontology) publish it. Nothing here asserts that an endpoint exists.
 */

export type ApiVersion = "v1";

/** Uniform error body (shape to be confirmed by INT's ErrorResponse contract). */
export interface ErrorResponse {
  code: string;
  message: string;
  request_id?: string;
}

export interface Page<T> {
  items: T[];
  next_cursor: string | null;
}

export type ConnectorStatus = "healthy" | "degraded" | "failing" | "disabled";
export interface ConnectorSummary {
  id: string;
  name: string;
  kind: string;
  status: ConnectorStatus;
  last_sync_at: string | null;
}

export type ApprovalState = "pending" | "approved" | "rejected";
export interface ApprovalRequest {
  id: string;
  action: string;
  proposed_by: string;
  risk_class: "low" | "medium" | "high";
  policy_result: "permit" | "deny" | "requires_approval";
  state: ApprovalState;
  created_at: string;
}

export interface CatalogAsset {
  id: string;
  name: string;
  source: string;
  kind: string;
  certified: boolean;
  owner: string | null;
}

export interface ObjectTypeSummary {
  api_name: string;
  display_name: string;
  status: "experimental" | "active" | "deprecated";
  property_count: number;
}
export interface LinkTypeSummary {
  api_name: string;
  from: string;
  to: string;
  cardinality: "one" | "many";
}
export interface OntologySchema {
  object_types: ObjectTypeSummary[];
  link_types: LinkTypeSummary[];
}

export interface GraphNode {
  id: string;
  label: string;
  type: string;
  /** e.g. "inferred" for derived entities, drawn differently. */
  provenance?: "source" | "inferred";
}
export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  label: string;
  provenance?: "source" | "inferred";
}
export interface GraphNeighbourhood {
  nodes: GraphNode[];
  edges: GraphEdge[];
}
