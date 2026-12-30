# Threat model (M0)

Method: STRIDE per trust boundary, cross-checked against the OWASP Top 10 (2021), the OWASP Top 10
for Agentic Applications (2026) and the directive's §6.1 list. Data flows and trust boundaries:
[DATA_FLOW.md](DATA_FLOW.md). Cloud threats: [CLOUD_THREAT_MODEL.md](CLOUD_THREAT_MODEL.md).
Agent controls: [AGENT_SECURITY.md](AGENT_SECURITY.md). Tenant isolation detail:
[TENANT_ISOLATION.md](TENANT_ISOLATION.md).

Status: **tested** = an automated CI test exercises the control (IDs are the evidence record names
in the suites); **designed** = specified, not built; **open** = known gap.

## Trust boundaries

| ID | Boundary |
|----|----------|
| TB1 | Internet / customer network → API edge (planned, M1) |
| TB2 | API → Keycloak / customer IdP (OIDC) |
| TB3 | API runtime role → PostgreSQL (`axiom_app`, RLS) |
| TB4 | Tenant A ↔ tenant B inside pooled infrastructure |
| TB5 | Platform → cloud provider APIs (KMS, object storage, queues) |
| TB6 | Platform → connectors / websites / documents (untrusted content) |
| TB7 | Agent runtime → tools and model providers (planned) |
| TB8 | CI / supply chain → artefacts |

## STRIDE summary

| STRIDE | Main threats | Key controls (tests) |
|--------|-------------|----------------------|
| Spoofing | forged / replayed tokens, agent impersonation, tenant from request body | OIDC validation (ID-001..017), tenant only from token (ID-020), principal kinds (ID-016), signed single-use binding tokens (CS-002..004) |
| Tampering | audit edits, SQL injection, tenant switch via session variables | append-only hash-chained audit (AU-001..005), binding table unwritable (CS-006), GUC cannot switch tenant (CS-001) |
| Repudiation | unattributable actions | audit requires bound context (AU-007), chain verification |
| Information disclosure | cross-tenant reads, pool leakage, secret exposure | FORCE restrictive RLS on every tenant table (SC-001, TI-*), pool isolation (PI-001..004), redacted secret Debug (SE-03), binding token not in `pg_stat_activity` (CS-014) |
| Denial of service | runaway queries, oversized tokens | statement timeouts on runtime logins, token size cap (ID-017); rate limits planned with the API |
| Elevation of privilege | role switching, SECURITY DEFINER hijack, runtime owning objects | CS-009, CS-008, SC-003, SC-004; runtime roles NOBYPASSRLS and own nothing |

## Directive §6.1 threats

| # | Threat | STRIDE | Controls | Status |
|---|--------|--------|----------|--------|
| 1 | Tenant data leakage | I | RLS via `axiom.current_tenant()` set only by `bind_tenant`; catalog conformance; silo mode | tested: TI-*, CS-001..015, SC-001/002, SM-001..006 |
| 2 | Broken access control | E, I | default-deny `crates/authorization`; RLS as second layer | partial: authorization property tests; API enforcement designed (M1) |
| 3 | Privilege escalation | E | NOINHERIT logins, no SET ROLE, pinned `search_path` on definers, runtime owns nothing | tested: CS-008, CS-009, SC-003, SC-004 |
| 4 | Authentication bypass | S | issuer / audience / exp / nbf / alg checks, JWKS kid, session revocation | tested: ID-001..017, KC-001..003 |
| 5 | Insider threats | all | least-privilege roles, append-only audit, production change approval | audit tested (AU-*); access reviews designed |
| 6 | SQL injection | T, I | sqlx bind parameters; even arbitrary SQL as `axiom_app` cannot switch tenant | tested: CS suite assumes attacker-controlled SQL |
| 7 | Prompt injection | T, E | external content is data; deterministic authz outside the model | designed ([AGENT_SECURITY.md](AGENT_SECURITY.md)) |
| 8 | Agent impersonation | S | agents are a distinct principal kind with own credentials; no user-token forwarding | principal kinds tested (ID-016); agent runtime designed |
| 9 | Tool misuse | E | per-tool authorization, scoped credentials, approval for writes | designed |
| 10 | Credential theft | I | workload identity, no static cloud keys, provider secret stores, binding key unreadable by app role | CS-007 tested; workload identity is Stage C |
| 11 | Malicious connector responses | T | schema validation, size limits, untrusted-content handling | designed (M2) |
| 12 | Data exfiltration | I | tenant-scoped storage prefixes, egress allow-lists, output DLP | prefix isolation tested (OS-03); rest designed |
| 13 | Supply chain compromise | T | SHA-pinned actions, digest-pinned images, checksum-verified binaries, cargo audit / deny, gitleaks, trivy, SBOM | tested: Stage A `supply-chain` |
| 14 | Unauthorised write-back | E | approval + idempotency keys + audit | idempotency tested (outbox suite); approvals designed |
| 15 | Insecure file uploads | T, I | type / size checks, malware scan, tenant-scoped keys, traversal-safe names | name validation tested (OS-06); scanning designed |
| 16 | Cross-tenant caching | I | cache keys include tenant; no shared response cache | designed (no cache exists) |
| 17 | Cross-tenant vector search | I | embeddings in RLS tables, search inside a bound transaction | RLS covers the tables; vector search designed |
| 18 | Graph traversal leakage | I | traversals in one bound transaction; edges carry tenant with composite FKs | composite FKs tested (SC-002) |
| 19 | Agent memory poisoning | T | tenant-scoped, provenance-tagged memory that never grants permissions | isolation tested (TI-012); provenance designed |
| 20 | Model provider data exposure | I | own model gateway, zero-retention terms, per-tenant opt-in | designed |
| 21 | Malicious workflow execution | E | declarative workflows authorised per step, execution limits | designed |
| 22 | Denial of service | D | timeouts, size caps, queue back-pressure, per-tenant quotas | partial (timeouts, ID-017) |
| 23 | Disaster recovery failure | A | outbox recovery, idempotent consumers, backups with restore drills | outbox recovery tested (RC-001, `outbox_recovery_suite`); restore drills designed |

## Open risks

| ID | Risk | Rating | Plan |
|----|------|--------|------|
| R1 | Binding-token replay after the binding transaction rolled back (the nonce row rolls back too). Same tenant only, within the token TTL (≤ 5 min). | Low | M1: record consumed nonces non-transactionally. See [TENANT_ISOLATION.md](TENANT_ISOLATION.md). |
| OI-3 | chrono unmaintained advisory ignored until 2027-02-28 | Low | replace chrono or re-review by that date |
| PI-005 | PgBouncer transaction-mode check is skipped in CI (no PgBouncer service) | Medium | add PgBouncer to Stage A before any pooled deployment |
