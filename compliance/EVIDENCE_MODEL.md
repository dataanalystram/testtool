# Evidence Model — Axiom compliance workspace

> **Status: DRAFT — reviewed 2026-12-30.** The schema exists; no evidence has been collected. Every control in `control_matrix.csv` is **Not tested**. Storing evidence is readiness tooling. It does not make a control compliant and does not replace an external audit.

Files:
- `compliance/evidence_schema.sql`: PostgreSQL DDL (schema `compliance`).
- `compliance/evidence/evidence.schema.json`: JSON Schema (draft 2020-12) for records emitted by CI and collectors.
- `compliance/evidence/schema_smoke.sql`: negative and positive smoke checks for the DDL.

Requirement sources: directive "(2)" §6.7 (append-only audit, immutable evidence), §7 (automated evidence; approvals, acknowledgements and effective dates in PostgreSQL), §24 (compliance and trust portal), §27–28 (no fabricated results; evidence per milestone); `USER_MULTICLOUD_SPEC.md` (evidence fields per test; emulator vs real).

## 1. Principles

1. **Organisation-scoped.** Every table carries `org_id` and uses `FORCE ROW LEVEL SECURITY` with the transaction setting `app.org_id` (`SET LOCAL`). The app role `compliance_app` is `NOSUPERUSER NOBYPASSRLS`. This follows the Axiom tenant pattern (AX-TEN-001..003), so a customer's trust-portal view can never read another organisation's evidence.
2. **Append-only evidence.** `test_runs`, `evidence_items`, `evidence_control_links`, `policy_approvals`, `policy_acknowledgements`, `access_reviews`, `access_review_items`, `offboarding_records`, `incident_events` and `ai_evaluations` reject UPDATE, DELETE and TRUNCATE by trigger, even for the table owner. UPDATE and DELETE are also not granted. A correction is a new row with `supersedes`.
3. **Integrity.** Every evidence item stores `sha256` (64 lowercase hex characters) of an artefact held in an immutable evidence bucket (object lock / bucket retention lock, AX-LOG-003). Commit SHAs are 40 hex characters. Emulator runs must record image and digest.
4. **Environment honesty.** `environment_kind` is `emulator`, `local` or `real`. Each control has `min_evidence_env`. A trigger blocks linking weaker evidence to a control that needs stronger evidence (rank emulator < local < real). A second trigger blocks setting a control result from a run whose environment falls short. Floci emulators do not enforce auth or IAM by default (see `CLOUD_CONTROL_MATRIX.md` §1), so authn, authz, IAM, isolation-beyond-PostgreSQL, key-custody, network and residency controls are `min_evidence_env = 'real'`.
5. **No compliance vocabulary.** `control_result` allows only `not_tested`, `internal_test_passed`, `internal_test_failed` and `not_applicable`. There is no "compliant" or "certified" state. External reports (SOC 2, ISO certificates, AIUC-1) are stored as `evidence_items` of kind `pen_test_report`/`other` with metadata naming the issuer. They are never derived values.
6. **No sensitive payloads.** Audit and evidence rows hold references and hashes, not customer data or secrets (directive §6.7). `collector` names a pipeline or role, never a credential.

## 2. Entities

| Table | Purpose | Mutability | Key controls |
|---|---|---|---|
| `organizations` | The provider and customer orgs | admin-only insert | — |
| `frameworks` | Framework + version + source URL + review date | admin-only | AX-GOV-010 |
| `controls` | The 201 AX controls per org: owner role, `min_evidence_env`, result, gaps | updatable (result guarded) | all |
| `control_framework_mappings` | Control → clause/criterion reference (IDs only, no standard text) | insert | all |
| `test_runs` | One CI/test execution with expected/actual/status, env, commit, emulator digest | **append-only** | AX-SDLC-006, AX-CLD-002 |
| `evidence_items` | Artefact pointer + sha256 + env kind + retention | **append-only** | AX-LOG-003 |
| `evidence_control_links` | Which controls an item supports (env guard) | **append-only** | — |
| `people` | The provider's workforce (for approvals, acks, reviews, offboarding) | updatable | AX-HR-* |
| `policies`, `policy_versions` | Policy catalogue; versions with repo path, commit, content hash, effective dates, status | versions: status guarded | AX-GOV-003 |
| `policy_approvals` | Approver decision per version (required before `approved`) | **append-only** | AX-GOV-003 |
| `policy_acknowledgements` | Person × version acknowledgement | **append-only** | AX-HR-003, AX-AST-002 |
| `access_reviews`, `access_review_items` | Periodic reviews per system; revoke/modify needs `actioned_at` | **append-only** | AX-IAM-011 |
| `offboarding_records` (+ view `offboarding_sla`) | IdP disable, session revoke, systems revoked, assets returned | **append-only** | AX-HR-005 |
| `customer_exits` | EU Data Act sequence. CHECKs enforce: transitional starts within 2 months of notice; retrieval ends ≥ 30 days after transitional; erasure only after retrieval | updatable | AX-CLD-011, AX-DORA-007 |
| `incidents` (+ `incident_events`, view `incident_notice_sla`) | aware/confirmed/notified timestamps; 24h contractual and 72h GDPR checks | incidents updatable; events **append-only** | AX-INC-001..007 |
| `risk_register`, `risk_control_links` | Likelihood × impact, treatment, residual, acceptance by a named person | updatable | AX-RISK-001..006 |
| `ai_inventory` | AI systems, the provider's role, model, region, provider retention claim, AI Act class, Art.50 flag, counsel confirmation | updatable | AX-AIG-002, AX-AIG-008 |
| `ai_evaluations` | Eval runs: trigger (model/prompt/tool/permission/… change, scheduled, third party), AIUC-1 refs, pass/fail counts | **append-only** | AX-EVAL-001..005 |
| `subprocessors` | Legal entity, service, data, locations, transfer mechanism, DPA, DORA CTPP flag, notice sent | updatable | AX-SUP-001, AX-SUP-007 |
| view `control_evidence_status` | Per control: linked evidence count and latest date | read | trust portal |

## 3. Evidence flow

1. CI job (Stage A–D in the multicloud spec) runs a test and writes JUnit plus logs.
2. The collector computes sha256 and uploads the artefact to the evidence bucket (retention-locked, EU region).
3. The collector emits a JSON record that must validate against `evidence.schema.json`.
4. The loader inserts `test_runs` → `evidence_items` → `evidence_control_links` in one transaction, with `SET LOCAL app.org_id`. Env guards reject invalid links.
5. A control result changes only through an explicit, reviewed update that names `result_run_id`. A human approves it. Results are never automatic.
6. The trust portal reads `control_evidence_status` for that org only. Confidential reports stay gated (AX-GOV-011).

## 4. Validation performed (2026-12-30)

- `evidence_schema.sql` loaded with `ON_ERROR_STOP` into a throwaway local **PostgreSQL 18.7** cluster: 23 tables created. The cluster was deleted afterwards.
- `schema_smoke.sql` results, all as expected:
  - Emulator evidence → real-only control: rejected.
  - Control result from emulator run: rejected.
  - UPDATE on `test_runs` by app role: permission denied.
  - UPDATE by owner: rejected by append-only trigger.
  - DELETE: permission denied.
  - Bad sha256: CHECK violation.
  - Cross-org insert: RLS violation.
  - Cross-org read: 0 rows.
  - Policy approved without an approval row: rejected.
  - Data Act retrieval period < 30 days: CHECK violation.
  - Status view: correct counts.
- `evidence.schema.json` checked as a valid draft 2020-12 schema with `jsonschema` 4.26.0. A sample emulator record validated. A record using `:latest` and missing its digest was rejected.
- Not done: migration tooling (sqlx/refinery) integration, performance indexing review, and a real Cloud SQL run.

## 5. Open decisions

- Retention of evidence itself. Proposal: 7 years for audit evidence, subject to DPO review against GDPR minimisation for personal data in access/offboarding records.
- Hash-chain across `evidence_items` (as for the audit log, AX-LOG-002) in addition to bucket immutability.
- Whether customer orgs can upload their own evidence (BYOC complementary controls) or only read the provider's.
