import type { ApiClient } from "./client";
import type { ApprovalRequest, CatalogAsset, ConnectorSummary, GraphNeighbourhood, OntologySchema, Page } from "./contract_shim";

/**
 * PLANNED endpoint paths (provisional, pending INT's versioned contracts). In this PR they are served
 * only by the dev-only MSW mock server; no Axiom backend implements them yet.
 */
export const PLANNED = {
  connectors: "/connectors",
  approvals: "/approvals",
  catalogAssets: "/catalog/assets",
  ontologySchema: "/ontology/schema",
  graphNeighbourhood: (entityId: string) => `/graph/entities/${encodeURIComponent(entityId)}/neighbourhood`,
} as const;

export interface AxiomApi {
  listConnectors(signal?: AbortSignal): Promise<Page<ConnectorSummary>>;
  listApprovals(signal?: AbortSignal): Promise<Page<ApprovalRequest>>;
  listCatalogAssets(signal?: AbortSignal): Promise<Page<CatalogAsset>>;
  getOntologySchema(signal?: AbortSignal): Promise<OntologySchema>;
  getNeighbourhood(entityId: string, signal?: AbortSignal): Promise<GraphNeighbourhood>;
}

export function axiomApi(client: ApiClient): AxiomApi {
  return {
    listConnectors: (signal) => client.get(PLANNED.connectors, { signal }),
    listApprovals: (signal) => client.get(PLANNED.approvals, { signal }),
    listCatalogAssets: (signal) => client.get(PLANNED.catalogAssets, { signal }),
    getOntologySchema: (signal) => client.get(PLANNED.ontologySchema, { signal }),
    getNeighbourhood: (id, signal) => client.get(PLANNED.graphNeighbourhood(id), { signal }),
  };
}
