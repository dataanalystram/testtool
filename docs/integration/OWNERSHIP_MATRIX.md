# Module ownership matrix (owner: INT)

Authoritative source: `work/coord/AGENT_RULES.md` (coordinator, 30 Dec 2026). GitHub has a single
account (`dataanalystram`), so `CODEOWNERS` names it everywhere and records the workstream owner
in comments. Do not edit outside your paths; ask INT/coordinator first.

| Path | Workstream | Owner handle | Branch prefix | Notes |
|---|---|---|---|---|
| `crates/tenancy`, `crates/identity`, `crates/authorization`, `crates/audit`, `crates/config`, `crates/testkit` | A Security | axiom-m01-core (King) | `hardening/*` | security-critical: consume the public API, never modify |
| `migrations/2026123*` | A Security | King | `hardening/*` | RLS / `bind_tenant` |
| `deployment/keycloak`, `security/**`, API authn/authz middleware (`crates/api` auth layer) | A Security | King | `hardening/*` | |
| `crates/contracts`, `docs/integration/**`, `PROGRESS.md`, `.github/CODEOWNERS`, `.github/workflows/integration-guards.yml`, migration register | INT | axiom-int | `integration/*` | |
| `crates/cloud*`, `tests/cloud-e2e`, `tests/tofu-emulators`, `infrastructure/**`, compose cloud profiles, `.github/workflows/cloud-emulators.yml`, `docs/{BYOC_*,CLOUD_*,EMULATOR_*,GCP_*}` | B Cloud/BYOC | axiom-ws-cloud | `cloud/*` | |
| `crates/ontology`, `crates/ontology-store-pg`, `docs/ontology/**`, migrations `20270102*` | C Ontology M1 | axiom-ws-ontology | `ontology/*` | see OD-1 (ontology code currently on `hardening/m0.1`) |
| `crates/connector-sdk`, `crates/connectors-*`, `connectors/manifests`, `fixtures/connectors`, migrations `20270103*` | D Connectors M2 | axiom-ws-connectors | `connectors/*` | `schemas/connectors/**` ownership: OD-4 |
| `apps/web/**`, `packages/ui/**`, `.github/workflows/frontend.yml` | J Frontend | axiom-ws-frontend | `frontend/*` | |
| `crates/events`, `crates/evidence` | unassigned (written in M0 by King) | — | — | OD-3 |
| E Catalog M3, F Intelligence M4, G Agentic M5, H Outcomes M6, I Automation M7, K Assurance M9 | wave 2 | not started | — | migrations reserved |

## Shared files (touch minimally, add your own lines only, rebase before merge)

`Cargo.toml` (members / workspace deps), `Cargo.lock`, root `Makefile`, `README.md`,
`.github/workflows/ci.yml` (Stage A), `deny.toml`, `rust-toolchain.toml`, `.config/nextest.toml`.
