import { createContext, useContext } from "react";
import type { ApiClient } from "./client";

/**
 * REAL — M3 catalog and governance routes in crates/api/src/catalog.rs (merged in main, PR #11), relative to
 * the API base (/api/v1). Every read is security-trimmed server-side: a hidden asset is identical to a
 * missing one (404), and is never returned, expanded or counted in search, lineage, glossary links,
 * children or access-request queues. Redactable fields the caller may not see are listed in
 * `redacted_fields` and are absent from the body. The UI derives nothing hidden.
 */
export const CATALOG_PATHS = {
  sources: "/catalog/sources",
  assets: "/catalog/assets",
  asset: (id: string) => `/catalog/assets/${encodeURIComponent(id)}`,
  lineage: (id: string) => `/catalog/assets/${encodeURIComponent(id)}/lineage`,
  impact: (id: string) => `/catalog/assets/${encodeURIComponent(id)}/impact`,
  requestAccess: (id: string) => `/catalog/assets/${encodeURIComponent(id)}/access-requests`,
  glossary: (id: string) => `/catalog/glossaries/${encodeURIComponent(id)}`,
  termAssets: (id: string) => `/catalog/terms/${encodeURIComponent(id)}/assets`,
  requests: "/catalog/access-requests",
  decide: (id: string) => `/catalog/access-requests/${encodeURIComponent(id)}/decision`,
  cancel: (id: string) => `/catalog/access-requests/${encodeURIComponent(id)}/cancel`,
} as const;

export const ASSET_TYPES = [
  "database",
  "schema",
  "table",
  "view",
  "column",
  "file",
  "api",
  "dashboard",
  "model",
  "agent",
  "prompt",
  "tool",
  "workflow",
  "evaluation_dataset",
  "process",
] as const;
export type AssetType = (typeof ASSET_TYPES)[number];

/** Identity fields: always shown with a visible asset. */
export interface AssetSummary {
  id: string;
  asset_type: AssetType | string;
  qualified_name: string;
  name: string;
  certification: "draft" | "certified" | "deprecated" | string;
  status: "active" | "deprecated" | "removed" | string;
  effective_classification: string;
  description?: string | null;
}

export interface AssetDetail extends AssetSummary {
  classification: string;
  domain: string | null;
  markings: string[];
  version: number;
  certification_note: string | null;
  created_at: string;
  updated_at: string;
  parent?: AssetSummary;
  children: AssetSummary[];
  attributes?: Record<string, unknown>;
  tags?: Array<{ key: string; value: string }>;
  labels?: Array<{ label: string; level: string; source: string; propagate: boolean; origin_asset: string | null }>;
  owners?: Array<{ principal_id: string; role: string; assigned_by: string }>;
  terms?: Array<{ id: string; name: string; glossary_id: string }>;
  quality?: unknown;
  redacted_fields: string[];
}

export interface LineageEdge {
  id: string;
  source: string;
  target: string;
  level: "table" | "column";
  process: string | null;
  transformation: string | null;
}

export type LineageNode = Partial<AssetSummary> & { id: string; hop: number };

export interface LineageResponse {
  nodes: LineageNode[];
  edges: LineageEdge[];
  depth_reached: number;
  truncated: boolean;
}

export interface GlossaryTree {
  id: string;
  name: string;
  description: string | null;
  categories: Array<{ id: string; parent_id: string | null; name: string; depth: number }>;
  terms: Array<{ id: string; category_id: string | null; name: string; definition: string; status: string }>;
  relations: Array<{ source_term: string; relation: string; target_term: string }>;
}

export type RequestStatus = "pending" | "approved" | "denied" | "cancelled";

export interface AccessRequest {
  id: string;
  asset_id: string;
  requester: string;
  access: string;
  reason: string;
  status: RequestStatus;
  decided_by: string | null;
  decided_at: string | null;
  decision_note: string | null;
  created_at: string;
}

export interface SearchParams {
  q?: string;
  type?: string;
  certified?: boolean;
  limit?: number;
}

export type LineageDirection = "both" | "upstream" | "downstream";

function qs(params: Record<string, string | number | boolean | undefined>): string {
  const u = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== "" && v !== false) u.set(k, String(v));
  const s = u.toString();
  return s ? `?${s}` : "";
}

export interface CatalogApi {
  search(p: SearchParams, signal?: AbortSignal): Promise<{ items: AssetSummary[]; has_more: boolean }>;
  asset(id: string, signal?: AbortSignal): Promise<AssetDetail>;
  lineage(id: string, p: { depth?: number; direction?: LineageDirection }, signal?: AbortSignal): Promise<LineageResponse>;
  glossary(id: string, signal?: AbortSignal): Promise<GlossaryTree>;
  termAssets(id: string, signal?: AbortSignal): Promise<{ assets: AssetSummary[] }>;
  requests(status: RequestStatus | undefined, signal?: AbortSignal): Promise<{ requests: AccessRequest[] }>;
  requestAccess(assetId: string, reason: string): Promise<{ id: string; status: RequestStatus }>;
  cancel(id: string): Promise<{ id: string; status: RequestStatus }>;
  decide(id: string, decision: "approve" | "deny", note?: string): Promise<unknown>;
}

export function catalogApi(c: ApiClient): CatalogApi {
  const P = CATALOG_PATHS;
  return {
    search: (p, signal) => c.get(`${P.assets}${qs({ q: p.q, type: p.type, certified: p.certified, limit: p.limit })}`, { signal }),
    asset: (id, signal) => c.get(P.asset(id), { signal }),
    lineage: (id, p, signal) => c.get(`${P.lineage(id)}${qs({ depth: p.depth, direction: p.direction })}`, { signal }),
    glossary: (id, signal) => c.get(P.glossary(id), { signal }),
    termAssets: (id, signal) => c.get(P.termAssets(id), { signal }),
    requests: (status, signal) => c.get(`${P.requests}${qs({ status })}`, { signal }),
    requestAccess: (assetId, reason) => c.post(P.requestAccess(assetId), { reason }),
    cancel: (id) => c.post(P.cancel(id), {}),
    decide: (id, decision, note) => c.post(P.decide(id), note ? { decision, note } : { decision }),
  };
}

export const CatalogApiContext = createContext<CatalogApi | null>(null);

export function useCatalogApi(): CatalogApi {
  const v = useContext(CatalogApiContext);
  if (!v) throw new Error("useCatalogApi must be used inside ApiProvider");
  return v;
}
