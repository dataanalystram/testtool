// Thin client for the real Axiom API. The bearer token is kept in memory only (never localStorage).

export interface ApiErrorBody {
  error: { code: string; message: string; correlation_id: string };
}

export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    message: string,
    public correlationId: string,
  ) {
    super(message);
  }
}

let token: string | null = null;
export function setToken(t: string | null): void {
  token = t;
}
export function hasToken(): boolean {
  return token !== null && token.length > 0;
}

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  if (token) headers.set("authorization", `Bearer ${token}`);
  if (init.body) headers.set("content-type", "application/json");
  const res = await fetch(path, { ...init, headers });
  const text = await res.text();
  const body: unknown = text ? JSON.parse(text) : null;
  if (!res.ok) {
    const e = (body as ApiErrorBody | null)?.error;
    throw new ApiError(res.status, e?.code ?? "http_error", e?.message ?? res.statusText, e?.correlation_id ?? res.headers.get("x-request-id") ?? "");
  }
  return body as T;
}

export type Json = Record<string, unknown>;

export interface PropertyDef {
  api_name: string;
  data_type: { kind: string; values?: string[] };
  required?: boolean;
  classification?: string | null;
}
export interface ObjectType {
  api_name: string;
  display_name: string;
  properties: PropertyDef[];
  shared_properties: string[];
  implements: string[];
  classification: string;
  markings: string[];
  source_mappings: { system: string; object: string; fields: Record<string, string> }[];
}
export interface LinkType {
  api_name: string;
  source: string;
  target: string;
  cardinality: string;
  allowed_assertions: string[];
}
export interface Definition {
  shared_properties: PropertyDef[];
  interfaces: { api_name: string; properties: string[] }[];
  object_types: ObjectType[];
  link_types: LinkType[];
  action_types: { api_name: string; target: string; requires_approval: boolean; modifies: string[] }[];
  functions: { api_name: string; reads: string[]; traverses: string[]; deterministic: boolean }[];
}
export interface VisibleObject {
  id: string;
  object_type: string;
  classification: string;
  markings: string[];
  properties: Record<string, unknown>;
  provenance: Json;
  synthetic: boolean;
  version: number;
  redacted_fields: string[];
}
export interface LinkRecord {
  id: string;
  link_type: string;
  source: string;
  target: string;
  assertion: "fact" | "inferred" | "predicted";
  confidence: number | null;
  evidence_ids: string[];
  synthetic: boolean;
}
export interface EvidenceRecord {
  id: string;
  source_system: string;
  source_object: string;
  source_id: string;
  excerpt: Json;
  content_sha256: string;
  classification: string;
  synthetic: boolean;
  captured_at: string;
}
export interface SourceRef {
  source_system: string;
  source_object: string;
  source_id: string;
  evidence: EvidenceRecord | null;
}

export function title(o: VisibleObject): string {
  const n = o.properties["name"];
  return typeof n === "string" ? n : `${o.object_type} ${o.id.slice(0, 8)}`;
}
