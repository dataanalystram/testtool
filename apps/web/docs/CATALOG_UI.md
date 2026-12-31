# Axiom web: M3 catalog UI (workstream J)

Data Catalog, Data Lineage, Business Glossary and Access Requests wired to the merged M3 routes (`crates/api/src/catalog.rs`, `/api/v1/catalog/...`). **No mocks in these views.** Built on `frontend/ontology-v1` (PR #12) for the shared graph canvas; will be re-based on main after #12 merges.

| View | Route | API (relative to /api/v1) |
|---|---|---|
| Data Catalog | `/data/catalog?id=` | `GET /catalog/assets?q=&type=&certified=&limit=`, `GET /catalog/assets/{id}`, `POST /catalog/assets/{id}/access-requests` |
| Data Lineage | `/data/lineage?asset=` | `GET /catalog/assets/{id}/lineage?depth=1&direction=both` |
| Business Glossary | `/data/glossary?id=&term=` | `GET /catalog/glossaries/{id}`, `GET /catalog/terms/{id}/assets` |
| Access requests | `/data/access-requests` | `GET /catalog/access-requests?status=`, `POST /catalog/access-requests/{id}/cancel`, `POST /catalog/access-requests/{id}/decision` (reviewers) |

### Behaviour
- Lineage shares the Knowledge Graph behaviour: one hop upstream + downstream, `+ Expand`, Expand all capped at 60, same Cytoscape canvas (readable labels >= 11 px, hover tooltip), table view of every asset and edge, edge details (level, transformation). Upstream/downstream position is signed client-side from edge direction.
- Hidden assets are never drawn as masked placeholders: the API omits them and their edges (hidden == missing); the page says so.
- Catalog: search over visible assets only; count = visible results; detail shows classification (declared vs effective), markings, owners, tags, labels, glossary terms (link to glossary), children; redacted fields named, never valued.
- Glossary: categories → terms → definition, relations, linked assets visible to you (count is visible-only). The API has no "list glossaries" route, so a glossary is opened from a term on an asset.
- Access requests: request with a reason from an asset; own requests listed with cancel; approve/deny shown to access administrators only (server enforces Approve + ExpandAccess + MFA).

### Seeding (CI only)
`apps/web/e2e/api-host/src/catalog_seed.rs` writes a synthetic catalog at host start-up through the public `axiom-catalog-store-pg` API in one tenant-bound transaction as a synthetic data-steward principal: 2 sources, 7 assets, 6 table-level lineage edges, 1 glossary (2 categories, 3 terms, relations, asset links). `erp.invoices` carries the `finance` marking; `finance.receivables` and `bi.revenue_overview` derive from it. `crates/catalog*` and `crates/api` untouched.
`frontend.yml` (CI only, realm file untouched): catalog markings are read from Keycloak **groups** (`/axiom-markings/<m>`), so CI adds `/axiom-markings/finance` for the analyst + admin and a group-membership mapper (full path, access token) on the `axiom-web` client.

### Visibility proof (e2e)
Restricted user: catalog search `invoices` → 0 results/count; full listing has no marked or derived asset; fully expanded lineage around `sales.pipeline_summary` has no hidden asset or edge; glossary term "Receivable" lists 0 linked assets; no hidden qualified name in any catalog JSON the browser received; with its own token `GET /catalog/assets/{invoices}` and `/lineage` → 404, lineage depth 5 around the pipeline never names a hidden asset, access request on the hidden asset → 404. Analyst (with the marking) sees all of them.

### Self-review checklist
- [x] No mocks in real views (dev-only MSW catalog mock unchanged, still dev-server only).
- [x] Tenant never sent by the browser; tokens memory-only; nothing written to web storage.
- [x] Hidden assets never drawn, listed or counted; counts are visible-only.
- [x] axe WCAG 2.2 AA on every new view; desktop + Pixel 7 + iPhone 14 WebKit; light and dark on catalog and lineage.
- [x] Synthetic data only; no company/customer names.
- [x] `crates/catalog*`, `crates/api` untouched; only apps/web/** and frontend.yml.

### Security notes
- All filtering is server-side; the UI derives nothing hidden. Reviewer buttons are a convenience; the API authorises decisions.
- Access request reasons are free text sent as JSON; the server validates (1..=2000 bytes, no control chars).

### Requests to other owners
- E: `GET /catalog/glossaries` (list) so the glossary page can open without a term link; asset names in access-request rows (UI shows the id today).
- A/INT: markings are read from roles (`axiom-marking-*`) for the ontology but from groups (`/axiom-markings/*`) for the catalog — one mechanism would remove the dual CI provisioning.
