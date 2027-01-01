import type { ApiClient } from "./client";
import type { ApprovalRequestView, CatalogAssetView, ConnectorSummaryView, GraphNeighbourhoodView, OntologySchemaView, Paged } from "./contracts";
import type { ApiMeView, FeedAnnotations, FeedNoteView, FeedPage, FeedTagView, LinkRef, NewFeedNote } from "./views";

/** REAL endpoint paths served by crates/api on main (relative to API base /api/v1 -> API /v1). */
export const REAL = {
  me: "/me",
  /** M6 Home feed (crates/api/src/outcomes.rs): GET /feed, POST /feed/{id}/done, POST /feed/{id}/remind {remind_at}. */
  feed: "/feed",
  feedDone: (id: string) => `/feed/${encodeURIComponent(id)}/done`,
  feedRemind: (id: string) => `/feed/${encodeURIComponent(id)}/remind`,
  /** M14A feed tags and notes (crates/api/src/feed_annotations.rs). */
  feedAnnotations: "/feed/annotations",
  feedTag: (id: string, tag: string) => `/feed/${encodeURIComponent(id)}/tags/${encodeURIComponent(tag)}`,
  feedNotes: (id: string) => `/feed/${encodeURIComponent(id)}/notes`,
} as const;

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
  linkables: "/links",
} as const;

export interface WithRequestId<T> {
  data: T;
  requestId: string;
}

export interface AxiomApi {
  /** REAL: the principal as validated by axiom-api, plus the response's x-request-id. */
  me(signal?: AbortSignal): Promise<WithRequestId<ApiMeView>>;
  /** REAL: the caller's triage feed (Signal / Noise decided by the server rule `axiom.feed_rules/v1`). */
  listFeed(signal?: AbortSignal): Promise<FeedPage>;
  markFeedDone(id: string): Promise<unknown>;
  /** REAL: hide until `remindAt` (ISO 8601); a passed reminder re-opens the item server-side. */
  remindFeed(id: string, remindAt: string): Promise<unknown>;
  /** REAL: tags and notes on the caller's own feed items (marking-aware; private notes only for their author). */
  listFeedAnnotations(signal?: AbortSignal): Promise<FeedAnnotations>;
  /** REAL: tag an item the caller can see (idempotent; the tag is the caller's own). */
  addFeedTag(id: string, tag: string): Promise<FeedTagView>;
  /** REAL: remove the caller's own tag (someone else's tag answers 404). */
  removeFeedTag(id: string, tag: string): Promise<void>;
  /** REAL: add a note; `tenant` visibility needs create rights on top of read. */
  addFeedNote(id: string, note: NewFeedNote): Promise<FeedNoteView>;
  listLinkables(signal?: AbortSignal): Promise<Paged<LinkRef>>;
  listConnectors(signal?: AbortSignal): Promise<Paged<ConnectorSummaryView>>;
  listApprovals(signal?: AbortSignal): Promise<Paged<ApprovalRequestView>>;
  listCatalogAssets(signal?: AbortSignal): Promise<Paged<CatalogAssetView>>;
  getOntologySchema(signal?: AbortSignal): Promise<OntologySchemaView>;
  getNeighbourhood(entityId: string, signal?: AbortSignal): Promise<GraphNeighbourhoodView>;
}

export function axiomApi(client: ApiClient): AxiomApi {
  return {
    me: (signal) => client.getWithMeta<ApiMeView>(REAL.me, { signal }),
    listFeed: (signal) => client.get(REAL.feed, { signal }),
    markFeedDone: (id) => client.post(REAL.feedDone(id), {}),
    remindFeed: (id, remindAt) => client.post(REAL.feedRemind(id), { remind_at: remindAt }),
    listFeedAnnotations: (signal) => client.get(REAL.feedAnnotations, { signal }),
    addFeedTag: (id, tag) => client.put(REAL.feedTag(id, tag), {}),
    removeFeedTag: (id, tag) => client.del(REAL.feedTag(id, tag)),
    addFeedNote: (id, note) => client.post(REAL.feedNotes(id), note),
    listLinkables: (signal) => client.get(PLANNED.linkables, { signal }),
    listConnectors: (signal) => client.get(PLANNED.connectors, { signal }),
    listApprovals: (signal) => client.get(PLANNED.approvals, { signal }),
    listCatalogAssets: (signal) => client.get(PLANNED.catalogAssets, { signal }),
    getOntologySchema: (signal) => client.get(PLANNED.ontologySchema, { signal }),
    getNeighbourhood: (id, signal) => client.get(PLANNED.graphNeighbourhood(id), { signal }),
  };
}
