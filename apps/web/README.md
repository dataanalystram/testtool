# Axiom web (M1 minimal UI)

TypeScript + React + Vite + Cytoscape.js (ADR-008). Screens: Ontology Studio, Object Explorer,
Relationship Explorer, Interactive Knowledge Graph, Source Evidence Viewer (with the customer
exposure use case). Every screen calls the real Axiom API (`/v1/...`); there is no mock data. The
demonstration dataset is synthetic, created through `POST /v1/demo/synthetic-dataset`, flagged
`synthetic` on every object and announced by a banner on every screen.

```
npm ci
AXIOM_API_URL=http://127.0.0.1:8090 npm run dev   # proxies /v1 to the API
```
Sign-in uses Keycloak authorisation code + PKCE (public client `axiom-web`); the token is kept in
memory only. A development token can be pasted instead.
