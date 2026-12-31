# M9 Continuous Assurance (workstream K)

> **Readiness evidence — not a certification.** Nothing produced here is a SOC 2 report, an
> ISO/IEC 27001 / 42001 / ISO 9001 certificate, an AIUC-1 certificate or a legal opinion.
> Internal test results show readiness work only; certification needs an independent auditor or
> certification body. Policies under `compliance/policies/` remain DRAFT. EU AI Act, GDPR, EU
> Data Act and DORA questions that are open are marked `counsel_decision`.
>
> Readiness ≠ testing ≠ certification: *readiness* is the state of the control set; *testing* is
> what an automated check showed in one CI run; *certification* is an external opinion this
> repository can never produce.

Sources: directive "(2)" §7 (compliance matrix, automated evidence) and M9 (readiness reviews,
evidence completeness); parallel directive §15 (continuous readiness; no external-certification
claims from internal tests); `compliance/EVIDENCE_MODEL.md` (environment honesty, no compliance
vocabulary).

## 1. What runs, and where

Every ci-stage-a run (push to the Stage A branches and every PR) calls the reusable workflow
`.github/workflows/assurance.yml` after its `test` job (even when tests failed):

| job | does | artifact |
|---|---|---|
| `assurance / control-checks` | continuous control checks, each writing one evidence record (suite `assurance-controls`) | `evidence-assurance-controls` (records, CycloneDX SBOM, redacted gitleaks report) |
| `assurance / readiness-report` | ingests `evidence-stage-a` + control-check evidence of the same run → evidence ledger → control status → readiness report; verifies the ledger and the report-ledger binding | `readiness-report` (`evidence-ledger.jsonl`, `readiness.json`, `READINESS.md`); ledger head and test counts in the job summary |

So every main commit gets a readiness report artifact. Stage B (emulators) and frontend evidence
run in other workflows; the CLI accepts any number of `--evidence` directories, but collecting
those artifacts across workflows is a follow-up (§8).

### Continuous control checks (`tools/assurance/control_checks.py`)

| record | check | control |
|---|---|---|
| `ACC-RLS-STATIC` | every migration table with `tenant_id` has RLS forced (direct or via `apply_tenant_rls`); static complement of the live SC-001 | AX-TEN-002 |
| `ACC-MIGRATION-REGISTER` | versions unique, in reserved blocks, in `docs/integration/MIGRATION_REGISTER.md` | none (structural guard; AX-CHG-001 needs approval evidence) |
| `ACC-SECRETS` | gitleaks 8.30.1 (checksum-verified, `--redact`) over history reachable from HEAD | AX-SEC-002 |
| `ACC-DEPS-CARGO` / `ACC-DEPS-NPM` | `cargo audit` (time-boxed ignores only) / `npm audit --package-lock-only --audit-level=high` | AX-VUL-001 |
| `ACC-SBOM-CARGO` / `ACC-SBOM-NPM` | CycloneDX JSON SBOM by syft (anchore/sbom-action, pinned) lists `pkg:cargo` / `pkg:npm` components | AX-SDLC-003 |
| `ACC-LICENSE-CARGO` / `ACC-LICENSE-NPM` | `cargo deny check licenses` (deny.toml) / npm lockfile licences vs `compliance/assurance/license_policy.json` | AX-SDLC-005 |
| `ACC-NAMES` | no listed company/customer/person name in lines **added** by the change (diff vs PR base / push before); tree occurrences counted as debt, not failed | AX-SDLC-009 |

The name guard never stores a name: `compliance/assurance/forbidden_name_hashes.txt` holds
`<length>:sha256("axiom-names-guard/v1:" + name)`, and more names can be supplied through the CI
secret `AXIOM_FORBIDDEN_NAMES` (newline separated; absent on fork PRs). Evidence records print
file paths and hit counts, never the matched text. Emulator-skip accounting is part of the report
(`skip_accounting`, skips by target); the existing `integration-guards / skip-report` keeps failing
required local skips.

A failing control check fails `control-checks`; a check that cannot run records `skipped` with the
reason (never `pass`).

## 2. Evidence ledger (`crates/assurance`, `ledger.rs`)

Per run, JSON Lines: one header (format `axiom-assurance-ledger/v1`, run id, commit, source files
with sha256 and record counts), one entry per record, one seal.

* `record_sha256 = SHA-256(JSON(record))`; `entry_hash = SHA-256(format‖"entry"‖seq‖prev‖record_sha256)`;
  entry 0 chains to the header hash.
* Seal: `head`, `count`, and — when the CI secret `AXIOM_ASSURANCE_LEDGER_KEY` (≥ 32 bytes) is set —
  `HMAC-SHA256(key, format‖"seal"‖header_hash‖head‖count)` with a key id (first 8 bytes of a
  domain-separated SHA-256 of the key).
* `verify` detects any edit, insertion, deletion, reordering, duplication or truncation of entries,
  any header edit and any seal edit. **Limitation (stated in every unsigned report):** without a
  key, a forger who recomputes the whole chain produces a consistent ledger; the job summary
  prints the head as an external anchor. With a key, recomputation fails the MAC (property-tested).
* Inputs are parsed strictly: unparseable lines are listed (file, line, error), unknown statuses
  (e.g. `met`) are rejected, the harness self-test suite is counted as excluded.

## 3. Control status (`status.rs`)

Inputs: the 201-control matrix `compliance/control_matrix.csv` (read-only), the reviewed evidence
map `compliance/assurance/evidence_map.csv` (`suite,test_id_prefix,controls,rationale`; every
control id must exist; every row needs a rationale), and the declaration overlay
`compliance/assurance/control_overlay.csv` (`control_id,declared,min_target,basis`; default
`planned` / `local`).

| status | meaning |
|---|---|
| `implemented_tested` | a PASSING record mapped to the control, from **this commit**, at or above its minimum environment (emulator < local < real), and no mapped failure. Not an audit opinion. |
| `test_failing` | a mapped record failed in this run (at any environment) |
| `implemented_untested` | declared implemented, or mapped evidence exists but none counts (skipped, below minimum environment, other commit) |
| `planned` | nothing declared or evidenced |
| `not_applicable` | declared, with a basis |
| `counsel_decision` | open legal question; evidence never overrides it |

There is no `met` / `compliant` / `certified` state. Framework tags inside test records
(`SOC2-CC6.1`) never mark an AX control: one test touching CC6.1 does not exercise every control
that cites CC6.1. They are reported as `test_declared_tags` only.

`check_invariants` refuses to emit a report in which a control is `implemented_tested` without a
passing mapped record in the ledger, or in which a mapped failure is hidden. Property tests:
`crates/assurance/tests/status_invariant.rs` (512 cases), `ledger_tamper.rs` (256 cases × 8 tamper
kinds, with and without key; full recomputation; round trip).

Counsel decisions in the overlay (with basis): AX-AIG-005, -008, -009, -013, -014, AX-PRIV-001,
AX-CLD-011, AX-DATA-007, AX-INC-007, AX-DORA-001..007. Real-environment minimums: AX-CLD-002, -006,
-008, -009, -010, AX-CRY-003, AX-NET-001..003, AX-TEN-006.

Framework roll-up: for each matrix framework column (SOC 2 TSC, ISO/IEC 27001, ISO/IEC 42001,
ISO/IEC 27701, GDPR, EU AI Act, AIUC-1, DORA, NIST AI RMF), references with at least one internally
tested / failing / counsel-decision control.

## 4. AI governance register (`ai_register.rs`, `compliance/assurance/ai_register.json`)

Curated systems (agent runtime, model gateway, intelligence engine) with purpose, code paths,
internal risk class (engineering judgement, not legal), AI Act classification (all: counsel
decision), human-oversight controls, mapped controls, model and data-handling notes; enriched from
code with the built-in agent tools and capabilities, the platform system-prompt template
fingerprint (SHA-256; a change cue for AX-EVAL-002), the golden task set, and this run's evaluation
records (`agents-pg AG-PG-001`, `agents-api-e2e AGE-*`, `intelligence-m4-pg`). Tenant-defined agents
are tenant data and are not enumerated. Read-only.

## 5. Readiness report (`report.rs`)

`readiness.json` + `READINESS.md`, headed **"Readiness evidence — not a certification"** with the
fixed disclaimer: commit, run, ledger (head, entries, seal `hmac_sha256` / `unsigned`), ingest
accounting, passed / failed / skipped (local, emulator, real) / other-commit counts, skip
accounting, status summary, framework roll-up, unmapped suites, every control with reason and
evidence refs (ledger seq + entry hash), AI register. `Report::load_verified` re-verifies the ledger
(MAC with key) and binds the report to it (head, count, commit).

CLI: `axiom-assurance report …` and `axiom-assurance verify --ledger … [--report …]` (see
`crates/assurance/src/main.rs`).

## 6. Assurance API (read-only)

`AppState::with_assurance_report(report)` (load with `Report::load_verified`). Routes under
`/api/v1/assurance` (and `/v1/...` aliases): `summary`, `controls[?status=…]`,
`controls/{AX-ID}`, `controls/{AX-ID}/evidence`, `ai-register`. Every response wraps data with the
report title, disclaimer, commit and ledger head.

* Authorization: resource type `assurance_report`, classification confidential, verb read, bound
  single-use permit. No assurance grant exists yet, so only the MFA administrator's wildcard grant
  matches (fail closed). Request to WS A below.
* Audit: allow event per authorised read in the tenant-bound transaction; denials (policy, tenant
  mismatch) in their own transaction.
* Errors: RFC 9457 problem+json; `invalid_id` (400), `invalid_query` (400, e.g. `status=compliant`),
  `not_found` (404), `forbidden` / `tenant_mismatch` (403), `assurance_report_unavailable` (503,
  only after authorisation, so it is no oracle).
* No persistence and no migration: the report is a verified file artifact (block K
  20270109000000-…09999 stays unused). HTTP e2e `crates/api/tests/assurance_api_e2e.rs` (AS-001..009,
  real Keycloak + PostgreSQL 18).

## 7. First CI results (PR #22 head 26346ab, PR merge commit c516d85, ci-stage-a run 53024827058)

Readiness evidence, not a certification: 374 evidence records from 68 files (2 self-test samples
excluded, 0 unparseable); 347 passed, 0 failed, 0 local skips, 27 emulator skips (Stage A has no
emulators); 10/10 control checks passed. Control status at that commit (before the mapping was
tightened in the next commit): 39 implemented_tested, 3 implemented_untested, 143 planned, 16
counsel_decision, 0 test_failing. Ledger unsigned (no ledger key secret yet).

Second run (head b733129, ci-stage-a run 53026007813, tightened map): nextest 468/0/0, evidence
local 337/0/0, 27 emulator skips; control checks 10/10; ledger 374 entries, verified (unsigned);
38 implemented_tested, 3 implemented_untested, 144 planned, 16 counsel_decision, 0 test_failing.

## 8. Security notes

* The CI workflow reads PR code in the PR's own run (no `workflow_run` / `pull_request_target`);
  token is `contents: read`; secrets are passed explicitly (ledger key, name list) and are absent on
  fork PRs (the report then says `unsigned`; the name guard uses the hashed list only).
* Third-party actions pinned by commit SHA (same pins as ci-stage-a); gitleaks checksum-verified.
* Evidence records and reports hold ids, hashes, counts and reasons, never secrets or payloads;
  gitleaks runs with `--redact` and only rule id + file reach the record.
* The ledger key never appears in `Debug` output; keys < 32 bytes are refused.

## 9. Open items

1. **WS A:** add resource types `assurance_report` and `assurance_ai_register` to
   `axiom_authorization::resource_types` and a read-only auditor/compliance role grant (MFA
   required); then switch the API constant and add positive e2e for that role.
2. **Ram / repo admin:** create the repository secrets `AXIOM_ASSURANCE_LEDGER_KEY` (≥ 32 random
   bytes) and optionally `AXIOM_FORBIDDEN_NAMES`. Until then reports are `unsigned` (hash chain only).
3. Collect Stage B and frontend evidence into the main-commit report (cross-workflow artifact fetch
   on `workflow_run` for main only).
4. Control owners review `evidence_map.csv` (engineering draft) and the overlay.
5. The syft CycloneDX SBOM listed 424 `pkg:cargo` but only 71 `pkg:npm` components against 528
   lockfile entries in the first CI run (c516d85); syft appears not to catalogue every lockfile
   entry (likely dev dependencies). Check before relying on the npm SBOM for completeness.
6. Not mapped yet (records exist, no control): `api-surface`, `ontology-engine`, `recovery`, the cloud
   contract suites (Stage A runs them only against local adapters), `ACC-MIGRATION-REGISTER`.
7. Persisting ledgers into the `compliance` schema (`compliance/evidence_schema.sql`) and an
   immutable bucket (AX-LOG-003) is not done.
