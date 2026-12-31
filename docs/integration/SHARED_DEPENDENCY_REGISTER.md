# Shared dependency register (owner: INT)

Crates many workstreams depend on. A breaking change to any of these needs a note in
`INTERFACE_VERSION_REGISTER.md` and a heads-up comment on every open dependent PR.

## Internal crates

| Crate | Owner | Depended on by (main) | Stability |
|---|---|---|---|
| `axiom-contracts` | INT | (new) all workstreams | semver, `CONTRACTS_VERSION`, schema snapshot guard |
| `axiom-tenancy` (`TenantId`, `TenantContext`, `TenantTx`, `TenantDb`) | A | audit, events, testkit, tests | security-critical |
| `axiom-authorization` (`authorize`, `Enforcer`, `Permit`) | A | contracts, (API) | security-critical; M0.1 changes `Permit` to bound/single-use (PR #3) |
| `axiom-identity` | A | API | security-critical |
| `axiom-audit` | A | API, tests | security-critical |
| `axiom-config` | A | all binaries | must refuse `test-impls` in staging/production |
| `axiom-events` (outbox, `EventEnvelope`) | OD-3 | — | envelope mirrored in contracts |
| `axiom-evidence` (`Evidence`, `EvidenceRecord`) | OD-3 | cloud, authorization (dev), tests | record mirrored in contracts |
| `axiom-cloud` (provider traits, contract suite) | B | contracts, events, cloud-* | traits re-exported by contracts |
| `axiom-testkit` | A | tests | dev-only |
| `axiom-ontology` (object/link types, objects, links, as-of traversal) | C | ontology-store-pg, intelligence, intelligence-store-pg, api | M1 (PR #7); reads markings from roles today, see OD-10 |
| `axiom-ontology-store-pg` | C | intelligence-store-pg, api | migrations block C `20270102*` |
| `axiom-connector-sdk` (connector runtime, manifests, sync state) | D | connectors-builtin | M2 (PR #9); manifest schema is a shared interface (OD-4) |
| `axiom-connectors-builtin` (read-only built-in connectors) | D | — (leaf) | synthetic fixtures only |
| `axiom-catalog` (datasets, lineage, glossary, access requests) | E | catalog-store-pg, api | M3 (PR #11); markings from groups `/axiom-markings/*` (OD-10) |
| `axiom-catalog-store-pg` | E | api | migrations block E `20270104*` |
| `axiom-intelligence` (deterministic engine, metric definitions, insights) | F | intelligence-store-pg, api | M4 (PR #13); depends on ontology only |
| `axiom-intelligence-store-pg` | F | api | migrations block F `20270105*` |
| `axiom-api` (HTTP surface) | A (authn/authz middleware) + route owners | apps/web e2e api-host | consumes every domain crate above |

## External dependencies with cross-workstream impact

Versions are resolved in `Cargo.lock`; workspace pins in root `Cargo.toml`.

| Dependency | Pin | Why shared | Notes |
|---|---|---|---|
| `serde` / `serde_json` | 1 | every wire type | |
| `schemars` | 1 (features `chrono04`, `uuid1`) | contract JSON Schema export | added by INT (PR #4); 1.2.3 locked |
| `uuid` | 1 (`v4`, `v7`, `serde`) | ids; UUIDv7 for entities | |
| `chrono` | 0.4 | timestamps | RUSTSEC-2026-0543 (unmaintained) ignored until 2027-02-28, migration OI-3 (deny.toml) |
| `sqlx` | 0.9 (postgres, rustls/aws-lc-rs) | all DB crates | migrations are sqlx integer versions |
| `axum` / `tower` / `tower-http` | 0.8 / 0.5 / 0.6 | API | |
| `tokio` | 1 | runtime | |
| `async-trait` | 0.1 | cloud traits | |
| `jsonwebtoken` | 12 (aws_lc_rs) | identity | |
| `reqwest` | 0.13 (rustls) | cloud adapters, connectors | no openssl (deny.toml bans openssl-sys) |
| AWS SDK / Google Cloud crates | see Cargo.toml | cloud adapters | B only |
| `hmac`, `sha2`, `hex`, `rand` | — | authorization (M0.1), tenancy | `hmac = "0.12"` is pinned in the crate, not the workspace, on hardening/m0.1 |

Frontend (`apps/web`, `packages/ui`): lockfile-only installs, no lifecycle scripts (per
frontend workflow); merged (PR #5 shell, #12 ontology UI, #16 catalog UI). Contract types are
generated into `apps/web/src/api/generated/contracts.ts` (`apps/web/build/gen-contracts.mjs`), so
a contracts bump must regenerate it.
