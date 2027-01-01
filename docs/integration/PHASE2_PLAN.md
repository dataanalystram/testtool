# Phase 2 / M10–M20 integration plan (owner: INT2)

**Update 2027-01-01:** the M10–M20 directive supersedes the Phase 2 directive. Milestones M10–M17
keep their scope below; M18 (commercial and customer administration), M19 (cloud portability and
BYOC) and M20 (production release) are added. Two engineering agents run in parallel — **Agent A**
(core platform: M10, M11, M12, M13, M15, M17) and **Agent B** (product/security/readiness: M14,
M16, M18, M19, M20) — with INT2 as coordinator owning contracts, integration and merges. Per-milestone
detail: `docs/REMAINING_WORK.md`; live status: `docs/milestones/`; branch names may follow
`build/m1x-<name>` as in the directive.

Source: Phase 2 directive of 2027-01-01 ("enterprise product completion"). Baseline: `main` at
`b902d46` (M0–M9 merged; verified CI in `PROGRESS.md` → *Verified main CI*). Shared rules:
`docs/integration/OWNERSHIP_MATRIX.md`, this file, `MIGRATION_REGISTER.md`, `PORT_MAP.md`,
`INTERFACE_VERSION_REGISTER.md`.

Priority rule from the directive: real product capability over documentation or feature counts.
An empty screen, a mocked API or a skipped test is not a completed feature.

## 1. Workstreams

| WS | Branch prefix | Scope (directive) | Owns (paths) | Migration block | Port offset | Consumes contracts |
|---|---|---|---|---|---|---|
| INT2 | int2/* | contracts 0.3.0, CI verification, merge queue, secrets runbook, dependency review | `crates/contracts`, `docs/integration/*`, `docs/ops/*`, `PROGRESS.md`, `.github/workflows/{integration-guards,dependency-review}.yml` | 20270111… | +1050 | — |
| M10 | m10/* | connector→ontology mapping, schema + custom-object discovery, identity mapping, relationship discovery, incremental sync, deletion propagation, drift, reconciliation, provenance, DQ, mapping approvals (representative systems: CRM/CS platforms, PostgreSQL, generic REST; official docs only) | new `crates/dataintel*`; extends `connector-sdk`, `connectors-builtin` via PRs reviewed by their owners | 20270112… | +1000 | `ConnectorRecord`, `OntologyMapping`, `MappingApprovalState`, `SourceProvenance`, `SchemaDriftEvent`, `DqMetric`, `IdentityLink`, `Decimal` |
| M11 | m11/* | model provider adapters (Ollama / llama.cpp local, configurable hosted), model selection, structured outputs, tool calling, planning, governed retrieval, multi-step runs, agent memory, run history, refusal codes, workflow→outcome mapping, cost/token tracking, cancellation, approvals, evidence-backed verification, continuous adversarial evals (AIUC-1-aligned) | `crates/model-gateway`, `crates/agents*` | 20270113… | +1100 | `ModelProvider`, `ModelCall`, `AgentRun`, `RefusalReasonCode`, `WorkflowOutcomeBinding`, `Decimal` |
| M12 | m12/* | current/target state, config comparison, implementation planning, dependency ordering, migration mapping, bulk, dry run, reconciliation, quality validation, rollback planning, outcome verification; external writes disabled by default | `crates/automation*`, `crates/reconcile*` | 20270114… | +1200 | `MigrationPlan`, `MigrationStep`, `WorkflowOutcomeBinding`, `OntologyMapping` |
| M13 | m13/* | ontology editing, traversal, temporal graph, dependency/impact analysis, business functions, risk propagation, scenario simulation, financial exposure, revenue + process intelligence (PostgreSQL + Rust; graph DB only with benchmarks) | `crates/ontology*`, `crates/intelligence*` | 20270115… | +1300 | ontology 0.x types, `Decimal`, `SourceProvenance` |
| M14 | m14/*, frontend/* | full usability review; every listed workspace on real APIs; feed tags/notes; desktop + mobile journeys with screenshots; design rules in the frontend design skill | `apps/web/**`, `packages/ui/**`, API add-on routes via the API owner | 20270116… | +1400 | generated TS from the contract snapshot (`npm run gen:contracts`), `FeedTag`, `FeedNote`, `AgentRun` |
| M15 | m15/* | reproducible synthetic benchmarks (ingestion, traversal, resolution, search, concurrency, agents, workflows, PG, memory, CPU, recovery); profiling; no emulator→cloud extrapolation | `bench/`, `tools/bench/` | none | +1500 | all (read-only) |
| M16 | m16/* | review 201 controls; finish 16 implemented-untested; Keycloak admin-event ingestion, access reviews, offboarding, incidents, backup/restore, key rotation, audit integrity, adversarial/prompt-injection/exfiltration tests, tenant + BYOC isolation, supply chain; counsel items kept separate; no certification claims | `security/*`, `compliance/*`, `crates/{identity,audit,authorization}` (King's crates: change by reviewed PR only) | 20270117… | +1600 | `RefusalReasonCode`, `AgentRun`, evidence types |
| M17 | m17/* | 7 synthetic pilot scenarios end to end on real PostgreSQL, Keycloak and the three Floci clouds, each with evidence of correctness, permissions, approvals, execution, verification and recovery | `scenarios/`, `fixtures/scenarios/` | 20270118… (fixtures) | +1700 | everything |
| M18 | build/m18-commercial, m18/* | onboarding, tenants, plans, entitlements, metering, quotas, cost attribution, outcome-based contracts, invoice drafts, simulated billing, export/deletion | new `crates/commercial*` | 20270119… | +1800 | `Plan`, `Entitlement`, `UsageMeter`, `OutcomeContract`, `InvoiceDraft`, `Decimal` |
| M19 | build/m19-byoc, m19/* | Floci coverage across AWS/GCP/Azure, BYOC architecture + provisioning, real-cloud preparation (no apply) | `crates/cloud*`, `infrastructure/*`, stage-b workflow | 20270120… | +1900 | cloud traits |
| M20 | build/m20-release, m20/* | release process, versioning, upgrade/rollback, runbooks, release gates | `deployment/`, release workflow | 20270121… | +2000 | — |

At most 3 agents run in parallel (sandbox limit). Each works in its own clone
`work/ws/<ws>/`, on its own branch, with its own compose project and test database.

## 2. Dependencies

```
INT2 (contracts 0.3.0) ──┬──> M10 data intel ──┬──> M13 adv ontology ──> M12 migration ──┐
                         ├──> M11 agents ──────┤                                        ├──> M14 frontend ──> M15 perf ──> M17 pilots
                         └──> M16 security ────┴────────────────────────────────────────┘
```

- M10, M11 and M16 need only contracts 0.3.0 and `main`; they start in parallel.
- M13 needs M10's materialised objects, identity links and provenance (traversal and impact over real mapped data).
- M12 needs M10 mappings + drift (migration mapping), M11 run/approval plumbing and M13 dependency analysis (ordering).
- M14 needs the APIs of M10–M13 (it must not ship screens on mock data).
- M15 benchmarks the merged system; M17 runs the merged system end to end.
- Independent docs/tests may merge early (directive: do not wait for a whole milestone).

## 3. Merge order

**INT2 → M10 / M11 / M16 (parallel, any order among them) → M13 → M12 → M14 → M15 → M17**; M18 after M11 (model cost) and M14 admin screens; M19 independent (cloud-only); M20 last.

Within that order, a smaller vertical slice may merge as soon as it is green and reviewed; a later
workstream rebases on `main` before its PR is merged. Conflicts on shared files (`Cargo.toml`
members, `Cargo.lock`, `Makefile`, README, `ci.yml`) are resolved by the later PR without rewriting
the earlier PR's lines.

## 4. Gates for every PR into main

1. CI green on the PR head: ci-stage-a (lint, test, assurance, supply-chain), integration-guards
   (migrations, test-impls, contracts, skip-report), ci-stage-b-emulators if cloud code is
   touched, frontend if `apps/web`/`packages/ui` or API contracts are touched, deploy-m8 if
   deployment is touched, dependency-review (enforced once the dependency graph is enabled).
2. **Independent review:** a *separate* agent (not the author, not the author's sub-agent) reviews
   every PR and posts a written review as a PR comment: correctness, tests (passed/failed/skipped
   counted separately, no skip-as-pass), security (authz deterministic and outside the model,
   tenant isolation/RLS, secrets, external writes off by default, no new unpinned actions),
   migrations in block and registered, no company/person names. Reviewer assignment: the
   coordinator assigns the next free agent whose own workstream the PR does not touch; INT2
   reviews contract and CI changes of others; a Phase 2 builder reviews INT2's non-docs changes.
   Docs/CI-only INT2 PRs may be merged by INT2 with a written self-review when CI is green.
3. Migration: new files inside the workstream's block, registered in `MIGRATION_REGISTER.md`;
   tenant tables RLS enabled + forced + conformance test.
4. Contracts: shared types only from `axiom-contracts`; a schema change bumps the version
   (guard enforced); the web app's generated types are regenerated in the same PR.
5. Merge with a merge commit, never squash-rewrite shared history, never force-push, never change
   repository visibility. Record the merge SHA and CI run URLs in `PROGRESS.md`.

## 5. Follow-up backlog carried from Phase 1

| # | Item | Target WS | Contract | Acceptance (must be demonstrated, not documented) |
|---|---|---|---|---|
| F1 | Connector → ontology materialisation (approved mapping turns connector records into ontology objects with provenance) | M10 | `OntologyMapping`, `ConnectorRecord`, `SourceProvenance` | PG test: approved mapping materialises fixture records; unapproved does not; every object has provenance; deletion tombstone propagates |
| F2 | Workflow declares the outcome it moves | M11 (agents) + M12 (automation) | `WorkflowOutcomeBinding` | API stores/validates bindings; value ledger attributes only verified effects inside the window |
| F3 | Agent runs list API + refusal reason codes | M11 | `AgentRun`, `RefusalReasonCode` | `GET /api/v1/agents/runs` paginated, tenant-scoped, filters by status/refusal; gateway and run-status codes mapped via `from_runtime_code`; UI lists them |
| F4 | Home feed tags and notes | M14 (+ API add-on) | `FeedTag`, `FeedNote` | CRUD API with authz on the underlying item; private notes invisible to others; e2e on desktop + mobile |
| F5 | Keycloak admin-event ingestion | M16 | audit record | admin events (realm/user/role changes) land in the audit log with actor and hash chain; test against real Keycloak in CI |
| F6 | M4 intelligence metrics on exact decimals (no `f64` in values that reach a ledger) | M13 | `Decimal` | metrics computed and stored as `numeric(38,6)`; float inputs rejected at the API |
| F7 | `ostore::link` hardening (link creation checks both endpoints' tenant, type and visibility; duplicate/loop rules) | M13 | ontology types | negative tests: cross-tenant, invisible endpoint, wrong link type, duplicate |
| F8 | `/links` search route | M13 | `Page`, ontology types | paginated, filtered by type/endpoint, redacted per markings |
| F9 | Glossary list route | M13 (catalog owner review) | `Page` | `GET` list with pagination and search; used by the Business Glossary screen |
| F10 | Favourites API | M14 (+ API add-on) | new contract when needed (0.4.0) | per-user favourites, tenant-scoped, RLS; used by the shell |
| F11 | Outcome values (`Outcome.baseline/target/observed`) on `Decimal` | INT2 (contracts 0.4.0, breaking → MINOR while 0.x) | `Decimal` | planned with M11/M12 consumers; not in 0.3.0 to stay backward compatible |
| F12 | Stage A JUnit counts emulator-gated tests as passed although they do not execute without emulators (their evidence records say `skipped`; they execute in Stage B) | INT2 + cloud owner | — | Stage A report shows executed vs emulator-gated counts; see `PROGRESS.md` note |

## 6. Owner actions (not code)

- Set `AXIOM_ASSURANCE_LEDGER_KEY` and `AXIOM_FORBIDDEN_NAMES_KEY`; enable the dependency graph:
  `docs/ops/REPO_SECRETS.md`.
- Still open from Phase 1: Stage C cloud authorisation, counsel items, branch protection, IP
  approval for keeping the repository public, git history still contains an old company name (no
  history rewrite without explicit authorisation).
