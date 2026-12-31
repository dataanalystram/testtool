import { createContext, useContext } from "react";
import type { ApiClient } from "./client";

/**
 * REAL — M1 ontology routes served by crates/api/src/ontology.rs on main (782feae). Paths are relative to
 * the API base (/api/v1, served by axiom-api itself since M0.2). Every read is security-trimmed server-side: objects the caller may not
 * see are absent (indistinguishable from missing), counts cover visible objects only, and redacted
 * properties are listed in `redacted_fields`. The UI never receives hidden objects, so it cannot leak them.
 */
export const ONTOLOGY_PATHS = {
  current: "/ontology",
  versions: "/ontology/versions",
  drafts: "/ontology/drafts",
  version: (v: number) => `/ontology/versions/${v}`,
  impact: (v: number) => `/ontology/versions/${v}/impact`,
  publish: (v: number) => `/ontology/versions/${v}/publish`,
  objects: "/objects",
  counts: "/objects/counts",
  object: (id: string) => `/objects/${encodeURIComponent(id)}`,
  graph: (id: string) => `/objects/${encodeURIComponent(id)}/graph`,
  path: (from: string, to: string) => `/objects/${encodeURIComponent(from)}/path/${encodeURIComponent(to)}`,
  events: (id: string) => `/objects/${encodeURIComponent(id)}/events`,
  evidence: (id: string) => `/evidence/${encodeURIComponent(id)}`,
  exposure: "/usecases/customer-exposure",
  /** Local deployment profiles only (404 elsewhere). */
  demoSeed: "/demo/synthetic-dataset",
} as const;

export type Assertion = "fact" | "inferred" | "predicted";

export interface DataType {
  kind: string;
  values?: string[];
  object_type?: string;
}

export interface PropertyDef {
  api_name: string;
  display_name?: string;
  data_type: DataType;
  required?: boolean;
  classification?: string | null;
  description?: string;
  multi_valued?: boolean;
}

export interface ObjectTypeDef {
  api_name: string;
  display_name?: string;
  description?: string;
  properties: PropertyDef[];
  shared_properties?: string[];
  implements?: string[];
  classification: string;
  markings: string[];
  title_property?: string | null;
  source_mappings?: Array<{ source_system: string; source_object: string } & Record<string, unknown>>;
}

export interface LinkTypeDef {
  api_name: string;
  display_name?: string;
  source: string;
  target: string;
  cardinality: string;
  allowed_assertions: Assertion[];
  forward_name?: string;
  inverse_name?: string;
}

export interface OntologyDefinition {
  shared_properties?: PropertyDef[];
  interfaces?: Array<{ api_name: string; display_name?: string; properties: string[] }>;
  object_types: ObjectTypeDef[];
  link_types: LinkTypeDef[];
  action_types?: Array<{ api_name: string; display_name?: string } & Record<string, unknown>>;
  functions?: unknown[];
  event_types?: Array<{ api_name: string; display_name?: string } & Record<string, unknown>>;
}

export interface CurrentOntology {
  version: number | null;
  definition: OntologyDefinition | null;
}

export interface VersionInfo {
  version: number;
  status: "draft" | "published" | "superseded" | string;
  definition_sha256: string;
  created_by: string;
  published_by: string | null;
}

export interface Impact {
  added: string[];
  removed: string[];
  changed: string[];
  breaking: Array<{ element: string; reason: string }>;
  affected: string[];
}

export interface PublishResult {
  version: number;
  previous: number | null;
  impact: Impact;
}

/** `VisibleObject` (crates/ontology/src/security.rs): the object record flattened plus redacted field names. */
export interface OntologyObject {
  id: string;
  object_type: string;
  classification: string;
  markings: string[];
  owner: string | null;
  properties: Record<string, unknown>;
  provenance: Record<string, unknown> | null;
  valid_from: string;
  valid_to: string | null;
  synthetic: boolean;
  version: number;
  redacted_fields: string[];
}

export interface OntologyLink {
  id: string;
  link_type: string;
  source: string;
  target: string;
  assertion: Assertion;
  confidence: number | null;
  evidence_ids: string[];
  provenance: Record<string, unknown> | null;
  synthetic: boolean;
}

export interface Subgraph {
  nodes: OntologyObject[];
  edges: OntologyLink[];
  depth_reached: number;
  truncated: boolean;
}

export interface GraphPath {
  nodes: string[];
  edges: string[];
}

export interface EvidenceRecord {
  id: string;
  source_system: string;
  source_object: string;
  source_id: string;
  excerpt: unknown;
  content_sha256: string;
  classification: string;
  markings: string[];
  synthetic: boolean;
  captured_at: string;
}

export interface SourceRef {
  source_system: string;
  source_object: string;
  source_id: string;
  evidence: EvidenceRecord | null;
}

export interface ObjectDetail {
  object: OntologyObject;
  sources: SourceRef[];
}

export interface EventRecord {
  id: string;
  event_type: string;
  subject: string;
  occurred_at: string;
  recorded_at: string;
  payload: Record<string, unknown>;
  synthetic: boolean;
  redacted_fields: string[];
}

export interface Finding {
  label: Assertion;
  rule: string;
  statement: string;
  object_ids: string[];
  confidence: number | null;
}

export interface CustomerExposure {
  customer_id: string;
  customer: string;
  overdue_by_currency: Record<string, number>;
  contract_value_at_risk_by_currency: Record<string, number>;
  affected_contracts: string[];
  contributing_projects: string[];
  evidence_ids: string[];
  findings: Finding[];
}

export interface ExposureReport {
  as_of: string;
  synthetic_data: boolean;
  exposed_customers: CustomerExposure[];
  predictions: Finding[];
  not_visible_types: string[];
  redacted_properties: Record<string, string[]>;
  objects_considered: number;
}

export interface SeedResult {
  synthetic: boolean;
  report: { ontology_version: number; objects: number; links: number; already_seeded: boolean; published_version: number | null };
  audited_writes: number;
}

export type Direction = "both" | "outgoing" | "incoming";

export interface GraphParams {
  depth?: number;
  direction?: Direction;
  maxNodes?: number;
  links?: string[];
}

function qs(params: Record<string, string | number | undefined>): string {
  const u = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== "") u.set(k, String(v));
  const s = u.toString();
  return s ? `?${s}` : "";
}

function graphQs(p: GraphParams): string {
  return qs({ depth: p.depth, direction: p.direction, max_nodes: p.maxNodes, links: p.links?.join(",") });
}

export interface OntologyApi {
  current(signal?: AbortSignal): Promise<CurrentOntology>;
  versions(signal?: AbortSignal): Promise<{ versions: VersionInfo[] }>;
  version(v: number, signal?: AbortSignal): Promise<{ version: number; definition: OntologyDefinition }>;
  createDraft(def: OntologyDefinition): Promise<{ version: number; status: string }>;
  impact(v: number, signal?: AbortSignal): Promise<{ version: number; impact: Impact }>;
  publish(v: number): Promise<PublishResult>;
  search(p: { type?: string; q?: string; limit?: number }, signal?: AbortSignal): Promise<{ total_visible: number; items: OntologyObject[] }>;
  counts(signal?: AbortSignal): Promise<{ counts_visible: Record<string, number> }>;
  object(id: string, signal?: AbortSignal): Promise<ObjectDetail>;
  graph(id: string, p: GraphParams, signal?: AbortSignal): Promise<Subgraph>;
  path(from: string, to: string, p: GraphParams, signal?: AbortSignal): Promise<GraphPath>;
  events(id: string, signal?: AbortSignal): Promise<{ events: EventRecord[] }>;
  evidence(id: string, signal?: AbortSignal): Promise<EvidenceRecord>;
  exposure(asOf: string | undefined, signal?: AbortSignal): Promise<ExposureReport>;
  seedDemo(): Promise<SeedResult>;
}

export function ontologyApi(c: ApiClient): OntologyApi {
  const P = ONTOLOGY_PATHS;
  return {
    current: (signal) => c.get(P.current, { signal }),
    versions: (signal) => c.get(P.versions, { signal }),
    version: (v, signal) => c.get(P.version(v), { signal }),
    createDraft: (def) => c.post(P.drafts, def),
    impact: (v, signal) => c.get(P.impact(v), { signal }),
    publish: (v) => c.post(P.publish(v), {}),
    search: (p, signal) => c.get(`${P.objects}${qs({ type: p.type, q: p.q, limit: p.limit })}`, { signal }),
    counts: (signal) => c.get(P.counts, { signal }),
    object: (id, signal) => c.get(P.object(id), { signal }),
    graph: (id, p, signal) => c.get(`${P.graph(id)}${graphQs(p)}`, { signal }),
    path: (from, to, p, signal) => c.get(`${P.path(from, to)}${graphQs(p)}`, { signal }),
    events: (id, signal) => c.get(P.events(id), { signal }),
    evidence: (id, signal) => c.get(P.evidence(id), { signal }),
    exposure: (asOf, signal) => c.get(`${P.exposure}${qs({ as_of: asOf })}`, { signal }),
    seedDemo: () => c.post(P.demoSeed, {}),
  };
}

export const OntologyApiContext = createContext<OntologyApi | null>(null);

export function useOntologyApi(): OntologyApi {
  const v = useContext(OntologyApiContext);
  if (!v) throw new Error("useOntologyApi must be used inside ApiProvider");
  return v;
}
