# Axiom web: M1 ontology UI (workstream J)

Ontology Studio, Entity Explorer, Knowledge Graph, path finder, Source Evidence and the Financial
exposure view call the REAL M1 ontology routes in `crates/api/src/ontology.rs`. No mocks are used
by these views (the dev-only MSW server still serves the older Studio/Graph mock views only when
`VITE_AXIOM_MOCKS=1` on the dev server; production builds refuse mocks).

| View | Route | API (relative to /api/v1) |
|---|---|---|
| Ontology Studio | /ontology/studio | GET /ontology, GET /ontology/versions, POST /ontology/drafts, GET /ontology/versions/{v}/impact, POST /ontology/versions/{v}/publish, POST /demo/synthetic-dataset (local profile only) |
| Entity Explorer | /ontology/entities?type=&id= | GET /objects?type=&q=&limit=, GET /objects/counts, GET /objects/{id}, GET /objects/{id}/events |
| Knowledge Graph | /ontology/graph?focus=&dir= | GET /objects/{id}/graph?depth=1&direction=&max_nodes= |
| Path finder | /ontology/path?from=&to= | GET /objects/{id}/path/{to}?depth=6 |
| Source evidence | /ontology/evidence/{id} | GET /evidence/{id} |
| Financial exposure | /intelligence/financial | GET /usecases/customer-exposure?as_of= |

## Behaviour (research recs 7 and 8)
- Explorer: type list split into "types you can see" and "hidden from you" (by markings, from the
  definition); favourites (session memory only); type-ahead suggests types and properties before
  objects; server search matches visible, post-redaction values only; preview split with
  properties (redacted fields named, never valued), sources with evidence links, and events.
- Graph: opens one hop up and down from the focus (direction selectable); `+ Expand` per node;
  Expand all stops at 60 objects; clicking a link opens its details (assertion, confidence,
  provenance, evidence). Fact = solid grey, inferred = dashed amber, predicted = dotted violet,
  with a legend and badges. Layout is concentric by hop distance with label sizes included in
  overlap avoidance and a text background on every label (readable in light and dark). The canvas
  is `role="img"`; every node and link is also in a table (keyboard path to expand and details).
- Hidden objects are never drawn as masked placeholders: the API omits them and their links
  (hidden == missing), and the UI says so. Counts are counts of what the caller can see.
- Financial exposure answers: (1) customers with exposure, (2) affected contracts, (3)
  contributing projects/dependencies, (4) source evidence, (5) what you are authorised to see
  (markings, hidden types, redacted properties). Findings are labelled fact / inferred /
  predicted; predictions are listed but never counted.

## Security notes
- The tenant is never sent by the browser; it comes from the validated token server-side.
- Authoring controls show only for `axiom-ontology-admin` / `axiom-admin`; the API enforces
  object_type create/update regardless (e2e proves a restricted user's draft POST gets 403).
- No ontology data or schema names are written to web storage (src/security.test.ts).
- Cytoscape.js would inject an inline `<style>`; `index.html` pre-creates the element id it checks
  with a same-origin stylesheet so CSP `style-src 'self'` holds with no exception.

## Requests to other owners
- C: a `domain`/group field on object types (to group types by domain in the Explorer), a
  per-user preference store for favourite types, and an object-title display for path/graph edges
  in the path response (today the UI loads the neighbourhood to label path links).
- (Done) With M0.2 merged the API serves /api/v1 directly; the e2e proxy no longer rewrites paths,
  and errors arrive as RFC 9457 problem+json (the client still maps the old envelope).
