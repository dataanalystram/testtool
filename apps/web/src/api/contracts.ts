/**
 * API types for the console.
 *
 * Shared types come ONLY from `./generated/contracts.ts`, generated from the contract JSON Schema
 * snapshot (crates/contracts/schema/contracts.schema.json, owner INT; docs/integration/CONTRACTS.md).
 * CI fails if the generated file is stale. Conventions mirror CONTRACTS.md "API conventions".
 *
 * The "view models" below are shapes for list endpoints that are NOT in contracts v0.1.0 yet. They are
 * UI-local, used only by dev-only mocks, and listed as requests to INT in the PR report.
 */
import type { ApiVersion, ErrorResponse, LinkTypeDef, ObjectTypeDef, Page } from "./generated/contracts";

export type * from "./generated/contracts";
export { CONTRACTS_VERSION } from "./generated/contracts";

// --- API conventions (CONTRACTS.md, module `api`) ---
export const API_BASE_PATH = "/api/v1";
export const API_VERSION_HEADER = "x-axiom-api-version";
export const API_VERSION: ApiVersion = "1";
export const REQUEST_ID_HEADER = "x-request-id";
export const IDEMPOTENCY_KEY_HEADER = "idempotency-key";
export const PROBLEM_JSON_CONTENT_TYPE = "application/problem+json";
// The optional tenant header is deliberately never sent: the API derives the tenant from the token.

/** `Page<T>` is generic in Rust; the JSON Schema erases `T`, so re-apply it here. */
export type Paged<T> = Omit<Page, "items"> & { items: T[] };

export function isProblem(v: unknown): v is ErrorResponse {
  if (!v || typeof v !== "object") return false;
  const o = v as Record<string, unknown>;
  return typeof o.title === "string" && typeof o.status === "number" && typeof o.code === "string";
}

// --- Contract-derived compositions ---
export interface OntologySchemaView {
  object_types: ObjectTypeDef[];
  link_types: LinkTypeDef[];
}

// --- UI view models: NOT in contracts v0.1.0 (requested from INT / owning workstreams) ---
export type ConnectorStatus = "healthy" | "degraded" | "failing" | "disabled";
export interface ConnectorSummaryView {
  id: string;
  name: string;
  kind: string;
  status: ConnectorStatus;
  last_sync_at: string | null;
}

export interface ApprovalRequestView {
  id: string;
  action: string;
  proposed_by: string;
  risk_class: "low" | "medium" | "high";
  policy_result: "permit" | "deny" | "requires_approval";
  state: "pending" | "approved" | "rejected";
  created_at: string;
}

export interface CatalogAssetView {
  id: string;
  name: string;
  source: string;
  kind: string;
  certified: boolean;
  owner: string | null;
}

export interface GraphNodeView {
  id: string;
  label: string;
  type: string;
  provenance?: "source" | "inferred";
}
export interface GraphEdgeView {
  id: string;
  source: string;
  target: string;
  label: string;
  provenance?: "source" | "inferred";
}
export interface GraphNeighbourhoodView {
  nodes: GraphNodeView[];
  edges: GraphEdgeView[];
}
