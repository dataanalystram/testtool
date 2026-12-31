# API versioning, error format and CORS (M0.2, workstream A)

Status: implemented in `crates/api` (PR #10). Owner: workstream A (King).

## Versioning

* **Stable prefix**: every route is served under `/api/v1/...` (`axiom_contracts::api::API_BASE_PATH`).
  The frontend and every new client use it.
* **Aliases**: the M0.1 paths `/v1/...` stay as aliases of the same handlers (same authentication,
  authorization, rate limits and audit). Responses on an alias carry
  `Link: </api/v1/...>; rel="successor-version"`. Aliases are removed only with a recorded decision
  and a minor contract bump.
* **Header negotiation**: `x-axiom-api-version` is optional. Absent = current version (`1`).
  Any other value is refused with `400 unsupported_api_version`. Every response echoes
  `x-axiom-api-version: 1`.
* **Breaking changes** go to `/api/v2` (new prefix, both served during migration). Additive changes
  (new fields, new routes, new error codes) stay in v1. Clients must ignore unknown fields.

### `GET /api/v1/me` (stable)

Returns the principal the API validated from the bearer token. Nothing in it comes from the client.

```json
{ "subject": "<token sub>", "tenant_id": "<uuid from the tenant claim>", "kind": "human|service|agent|workload",
  "roles": ["axiom-analyst"], "mfa": true }
```

Fields are stable for v1; new fields may be added. Roles are the IdP role names as issued; the
Axiom policy roles derived from them are not exposed.

## Errors: RFC 9457 problem details

Every 4xx/5xx response is `Content-Type: application/problem+json` with the shape of
`axiom_contracts::ErrorResponse`:

```json
{ "type": "about:blank", "title": "Not Found", "status": 404, "detail": "entity not found",
  "code": "not_found", "correlation_id": "<x-request-id>" }
```

* Handler errors (`ApiError`) render directly. Anything else that ends in 4xx/5xx (unmatched routes,
  wrong method with its `Allow` header kept, extractor rejections, body limits, layer errors) is
  replaced by a generic problem body: the original body is **discarded**, never forwarded, because it
  can echo client input or internals.
* `detail` never contains SQL, policy rule ids, stack traces or another tenant's identifiers.
* **Hidden == missing**: a resource in another tenant, or one the caller may not know exists,
  answers exactly like a missing one (`404 not_found`, same `title` and `detail`); only
  `correlation_id` differs.
* `401` responses also carry `WWW-Authenticate: Bearer`.

### Stable error codes

| code | status | meaning |
|---|---|---|
| `unauthenticated` | 401 | missing/invalid/expired/revoked bearer token |
| `forbidden` | 403 | not authorised (no rule ids or reasons disclosed) |
| `approval_required` | 403 | operation needs a recorded human approval |
| `tenant_mismatch` | 403 | `x-axiom-tenant` names another tenant than the token |
| `not_found` | 404 | no such resource, or not visible to the caller, or no such route |
| `method_not_allowed` | 405 | route exists, method does not (`Allow` header set) |
| `conflict` | 409 | state conflict |
| `body_too_large` | 413 | request body over the limit |
| `unsupported_media_type` | 415 | wrong content type |
| `validation_failed` | 400/422 | request failed validation (generic) |
| `invalid_id` | 400 | path id is not a UUID |
| `invalid_body` | 400 | body is not the expected JSON |
| `unknown_object_type` | 400 | object type not defined in the tenant |
| `unsupported_api_version` | 400 | unsupported `x-axiom-api-version` |
| `rate_limited` | 429 | rate limit (per address pre-auth, per principal post-auth) |
| `dependency_unavailable` | 502/503/504 | a dependency is down |
| `internal` | 500 | internal error (details only in logs, by correlation id) |
| `client_error` | other 4xx | fallback for an unmapped 4xx |

Workstream-specific codes (for example the ontology routes' `cardinality_violation`,
`query_too_large`) are rendered through the same `ApiError` and are listed by their owners.

## CORS decision

**No CORS by default.** The API emits no `Access-Control-*` headers, so browsers refuse
cross-origin reads (a preflight gets a problem+json error, not a grant).

Recommended deployment: the web app and the API are **same-origin behind one reverse proxy**
(for example `https://axiom.<customer-domain>/` serves the app and `/api/` is proxied to the API).
Reasons: bearer tokens never need to be exposed to a cross-origin policy; no allow-list to keep in
sync per deployment (BYOC included); no credentialed-CORS misconfiguration class; CSP
`connect-src 'self'` stays tight.

If a deployment ever needs cross-origin access, it is a recorded decision: an exact-origin
allow-list from configuration (never `*`, never reflected `Origin`), no credentials mode, methods
and headers limited to what the API uses, and a test that an unlisted origin gets no
`Access-Control-Allow-Origin`.

## Tests

`crates/api/tests/api_surface.rs` (no external dependencies, runs in every Stage A):
SURF-001 problem+json for 401/404/405/400/403, SURF-002 `/api/v1/me` == `/v1/me` with
`successor-version` link, SURF-003 no CORS headers. `crates/api/tests/api_e2e.rs` (real
PostgreSQL + Keycloak) asserts the problem members on the security paths.
