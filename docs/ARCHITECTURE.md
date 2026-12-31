# Axiom — architecture (M0)

Status: M0 security foundations. This describes what exists in this repository today and the
target it is built toward. Anything not implemented is marked **planned**.

## Shape

```
 customer IdP ──broker──► Keycloak 26.8.4 ──OIDC access token (axiom_tenant claim)──┐
                                                                                    ▼
 client ──HTTPS──► Axum API (planned, M1) ── crates/identity: validate token ── Principal
                                   │                                        │
                                   │              crates/authorization: default-deny decision
                                   ▼                                        │
                       crates/tenancy: TenantDb::begin(ctx) ◄───────────────┘
                         │ pooled: one DB, RLS          │ silo: DB + login + key per tenant
                         ▼                              ▼
          PostgreSQL 18 (+pgvector 0.8.7): axiom.bind_tenant(HMAC token) → RLS on every table
                         │ outbox (same tx)             │ audit (hash chain, append-only)
                         ▼                              ▼
          crates/events relay (axiom_relay) ──► MessageQueueProvider (SQS / Pub/Sub / Service Bus)
          crates/cloud traits ──► crates/cloud-local (M0), cloud-aws (M0, Stage B), gcp/azure (planned)
```

## Crates

| Crate | Responsibility | State |
|-------|----------------|-------|
| `config` | Env-driven config, deployment profiles, production safety guard (no emulator endpoints / dummy creds / sslmode=disable in production) | tested |
| `identity` | OIDC access-token validation, principals (human/service/agent/workload), tenant from token only | tested (+ live Keycloak in CI) |
| `authorization` | Default-deny RBAC/ABAC engine, agent delegation limits, proptest | tested |
| `tenancy` | `TenantBinder`, `TenantTx`, `TenantDb` (pooled/silo) | tested on PG18 |
| `audit` | Append/verify per-tenant SHA-256 hash chain (Rust verifier independent of SQL) | tested on PG18 |
| `events` | Transactional outbox, relay, idempotency keys, consumer de-dup | tested on PG18 |
| `cloud` | Provider traits + shared contract suite | tested via local adapters |
| `cloud-local` | In-memory/local-disk adapters for dev and Stage A | tested |
| `evidence` | Compliance evidence records (JSONL) emitted by every security test | tested |
| `testkit` | Fresh database per test binary, real roles, real migrations | — |

The CI run URLs and their real status are recorded in docs/BUILD_ROADMAP.md.

## Lessons from the owner's 28 Dec research

Source: `MOTHER_E2E_ARCHITECTURE` (owner, 28 Dec 2026). What it taught, and what this repo does about it:

1. **A shared database with a session-variable tenant filter failed one of 16 attacks.** An
   attacker running their own SQL set the tenant variable and crossed tenants. → Policies never read
   a variable; the tenant is bound per transaction by `axiom.bind_tenant` with a signed, single-use,
   short-lived token (ADR-005, `context_switch_attack.rs`).
2. **A separate database and login per customer stopped all 147 crossing attempts.** → Silo mode is
   a first-class mode behind the same API (`silo_mode.rs`), and per-silo logins cannot even connect
   to another silo's database.
3. **"The biggest gap was the shared program"** — one process held logins to every customer
   database. → Silo mode gives each tenant its own login and binding key; the target deployment is
   one service copy, one identity and one database server per customer (docs/BYOC_ARCHITECTURE.md).
   One process holding many silo pools (as `TenantDb::silo` allows) is acceptable for development
   only; production silo deployments run one tenant per process.
4. **Filters alone do not stop hostile text** (12 published prompt-injection defences bypassed).
   → Agents get nothing dangerous to use: read-only tools, default-deny authorization, approvals for
   writes, no secrets in agent context, untrusted memory marked `external_untrusted`
   (security/AGENT_SECURITY.md).
5. **The safest personal data is the data you never collect.** → Connectors will request only
   listed fields; audit rows store references and hashes, never payloads (AU-008).
6. **Restore, delete and cut-off must be practised, and are simpler per customer.** → Per-tenant
   servers make restore/delete single-tenant; drills are in docs/CLOUD_VALIDATION_RUNBOOK.md.
7. **Results on a laptop (PG 17.5, no network) are not cloud results.** → Every test writes evidence
   with environment, provider, emulator-vs-real and commit; emulator results are never presented as
   cloud evidence. Repeating the attack suite on Cloud SQL PG18 is an explicit open item.
8. **Defaults differ across managed databases** (Cloud SQL edition, PITR, delete protection). →
   IaC sets them explicitly; `tofu validate` + checkov + trivy run in CI.

## Decisions

docs/adr/ADR-001 (core stack), ADR-002 (identity), ADR-003 (events), ADR-004 (cloud portability),
ADR-005 (tenancy pooled + silo), ADR-006 (authorization policy language), MULTICLOUD_TESTING.md.
