import type { ApiClient } from "./client";
import type { ApprovalRequestView, CatalogAssetView, ConnectorSummaryView, GraphNeighbourhoodView, OntologySchemaView, Paged } from "./contracts";

/**
 * PLANNED endpoint paths under API_BASE_PATH (/api/v1). Contracts v0.1.0 define the shared types but
 * not these routes; in this PR they are served only by the dev-only MSW mock server.
 */
export const PLANNED = {
  connectors: "/connectors",
  approvals: "/approvals",
  catalogAssets: "/catalog/assets",
  ontologySchema: "/ontology/schema",
  graphNeighbourhood: (entityId: string) => `/graph/entities/${encodeURIComponent(entityId)}/neighbourhood`,
} as const;

export interface AxiomApi {
  listConnectors(signal?: AbortSignal): Promise<Paged<ConnectorSummaryView>>;
  listApprovals(signal?: AbortSignal): Promise<Paged<ApprovalRequestView>>;
  listCatalogAssets(signal?: AbortSignal): Promise<Paged<CatalogAssetView>>;
  getOntologySchema(signal?: AbortSignal): Promise<OntologySchemaView>;
  getNeighbourhood(entityId: string, signal?: AbortSignal): Promise<GraphNeighbourhoodView>;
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
