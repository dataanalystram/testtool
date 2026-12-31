# Section 18 end-to-end business demonstration

Directive reference: parallel directive section 18 (common enterprise demonstration) and the
master directive's testing requirements (section 27). One HTTP-level test walks the whole story on
synthetic data against **real PostgreSQL 18 and real Keycloak** (password + TOTP for the MFA
humans). Every step asserts real responses from the running API and writes one evidence record
(`DEMO-18-xx`, suite `demo-e2e-18`). Nothing is mocked except the model provider (none is called).

* Test: `crates/api/tests/demo_e2e_18.rs` (`demo_e2e_18_business_scenario`).
* Evidence map rows: `compliance/assurance/evidence_map.csv` (suite `demo-e2e-18`).
* All data is synthetic (customers `Customer November / Tango / Alfa (synthetic)`, `SYN-*` refs).

## The story

A finance team connects two systems (a CSV/JSON billing export and a PostgreSQL contracts
database). Axiom discovers their schemas, catalogues them with classification and lineage, and
the ontology maps customers, contracts, invoices, projects and usage with a `finance` marking on
invoices. Intelligence answers the five financial-exposure questions and raises a
`financial_exposure` insight for Customer November (overdue EUR 48,000.00 = 4,800,000 minor
units). The team defines an outcome ("reduce overdue EUR exposure") on a certified metric. A
certified M7 workflow is triggered by the insight; its executor agent proposes a typed ontology
action (`settle_invoice`) as an M5 draft with a dry-run diff. The workflow owner and an
administrator without MFA are refused; a second MFA human approves; the M5 worker executes under a
single-use permit; audit and outbox record it. M6 ingests the `action_taken` event, the KPI is
re-measured (0), attribution is computed (INFERRED) and the contracted success fee
(EUR 960.00, DERIVED) is recorded. The action is then compensated and the fee reversed. Throughout,
an analyst without the finance marking sees none of the finance-marked data, and a readiness report
built from this run's evidence lists the evidence ids.

## Users (synthetic CI realm `axiom-demo18test`)

| User | Role in the story | MFA | Finance marking |
|---|---|---|---|
| olga | ontology admin: catalog steward, outcome author, workflow owner (= draft requester) | no | yes (test realm group) |
| bob | administrator: registers the agent, certifies metric + workflow, approves draft + contract, compensates | yes (TOTP) | yes (test realm group) |
| nomfa | administrator without an OTP credential (`mfa=false`) | no | yes |
| fiona | analyst, finance reader | no | yes |
| alice | analyst, **restricted user** | no | no |
| beth | analyst of another tenant | no | no |

## Steps and what each proves

| Id | Step | What it proves (asserted) |
|---|---|---|
| DEMO-18-01 | Connectors ingest | Files connector discovers `customers.json` + `invoices.csv`, reads 3 + 3 keyed rows; the PostgreSQL connector refuses a superuser login, discovers `public.contracts` + `public.payments` (FK) through a SELECT-only login, reads 2 + 3 rows; that login cannot write. No external network. |
| DEMO-18-02 | Catalog discovery, lineage, sensitivity propagation | Both sources registered; each `connector.schema_discovered` event (built from what the connectors discovered) creates one table + one column asset per field; the `financial` hint makes the amount column confidential; marking the invoice table `finance` with a propagating `financial` label makes the downstream board finance-marked and confidential through lineage; upstream lineage lists both tables. |
| DEMO-18-03 | Ontology objects, links, markings | Synthetic dataset seeded (demo route, local profile); a new version adding `settle_invoice` drafted + published over HTTP; finance reader sees 5 finance-marked invoices with source evidence and the invoice -> contract -> customer path. |
| DEMO-18-04 | Five questions, labelled | q1..q5 present; 3 exposed customers; November overdue `{EUR: 4800000}` DERIVED, contract value at risk `{EUR: 48000000}` INFERRED. |
| DEMO-18-05 | Insight in the Home feed | `axiom.insight/v1` `financial_exposure` for November, finance-marked, labelled, in the finance reader's feed (`axiom.feed_rules/v1`) under the same stable id. |
| DEMO-18-06 | Outcome on a certified metric | Metric saved; its author cannot certify (403); a second MFA human certifies (200); finance-marked outcome pinned to metric v1; baseline 4800000.000000; recommendation links insight -> `settle_invoice`. |
| DEMO-18-07 | Workflow triggered by the insight | MFA admin registers the executor agent; owner creates + submits; owner cannot publish (403); second MFA human publishes; insight polling starts exactly one run (condition = this customer), re-polling none; run waits on an M5 draft. |
| DEMO-18-08 | Agent draft with dry-run diff | Pending draft, `requires_approval`, diff `paid -> true`, `days_overdue -> 0`; invoice still unpaid. |
| DEMO-18-09 | Approval SoD + MFA | Requester refused (403 problem+json); admin without MFA refused (404 problem+json: the administrator grant requires MFA, so no grant applies and the draft is hidden == missing); nothing written; a different MFA human approves. |
| DEMO-18-10 | Governed execution, audit, outbox | M5 worker executes once; run succeeds; invoice paid; approval audited with approval reference; the trigger-started run audited as create + complete; the other exposed customers' insights audited as trigger_condition_false; refusals audited as denials; exactly one `outcomes.action_taken` (automation, completed, approval_ref, invoice target, insight id). |
| DEMO-18-11 | action_taken ingested by M6 | Outbox payload accepted as emitted (201) and idempotent on redelivery (200, `created=false`); the outcome owner's attested record of the same execution (outcome, recommendation, insight, approval_ref) accepted. |
| DEMO-18-12 | KPI re-measured | KPI 0.000000; outcome status `verified`. |
| DEMO-18-13 | Attribution + contracted ledger | `before_after`, improvement 4800000.000000 DERIVED, attribution INFERRED linked to the recommendation; contract approval refused for author and for no-MFA admin, approved by second MFA human (positive HTTP approval); contracted entry 960.000000 EUR DERIVED, uncertified. |
| DEMO-18-14 | Compensation | Succeeded run cannot be compensated as a run (409); requester cannot compensate the draft (409, draft state machine); second MFA human applies the recorded compensation (invoice unpaid again); fee reversal refused for its author (403) and done by another human (reversal -960.000000); KPI back to 4800000.000000; EUR fact total nets to 0. |
| DEMO-18-15 | Restricted user sees nothing | Collected at every step: alice gets 404 / empty for finance-marked catalog assets, invoices, path, outcome, workflow, run, draft, ledger; no finance-marked or invoice-bearing insight, feed item or answer; beth (other tenant) gets 404. |
| DEMO-18-16 | Readiness report lists the evidence | A readiness report generated and verified (signed ledger, test key) from this run's DEMO-18 records serves AX-GOV-004 as `implemented_tested` with the DEMO-18-09 record (pass, ledger entry hash) through the assurance API; the restricted analyst is refused. |

## Run it

Locally (Docker, Rust toolchain from `rust-toolchain.toml`, cargo-nextest 0.9.155):

```bash
make demo-e2e        # starts PostgreSQL 18 + Keycloak (make dev) and runs only this test
```

The target sets `AXIOM_TEST_ADMIN_URL`, `AXIOM_TEST_KEYCLOAK_URL`, the local Keycloak bootstrap
admin (from the git-ignored `deployment/compose/.env`) and `AXIOM_REQUIRE_INTEGRATION=1` (a missing
dependency fails the test instead of skipping it). Evidence records land in `evidence/` (or
`AXIOM_EVIDENCE_DIR`).

In CI the test is part of **Stage A** (`ci-stage-a` / `test`: `cargo nextest run --workspace
--locked --profile ci` against service PostgreSQL 18 + Keycloak 26.8.4, `AXIOM_REQUIRE_INTEGRATION=1`).
No separate workflow exists for it. Its evidence is uploaded with `evidence-stage-a` and ingested by
`assurance / readiness-report`, where the `demo-e2e-18` rows of the evidence map apply.

## Evidence mapping (honest coverage)

| Prefix | Control | Coverage | Why |
|---|---|---|---|
| DEMO-18-09 | AX-GOV-004 | full | requester and approver separated, MFA enforced, on the governed write path |
| DEMO-18-09 | AX-AGT-004 | partial | financial write needs a second MFA human; external writes / messages are disabled, not exercised |
| DEMO-18-02 | AX-DATA-002 | partial | datasets, fields, classification, lineage; no source -> ontology / embedding lineage |
| DEMO-18-15 | AX-AUTHZ-003 | partial | record-level hiding across routes; field masking not exercised |
| DEMO-18-10 | AX-LOG-001 | partial | one governed execution's audit trail, not every operation type |
| DEMO-18-07 | AX-AIG-006 | partial | oversight points on one scenario |

Other steps are recorded as evidence but not mapped to a control.

## Honest limitations

* **No live model provider.** The M5 gateway is wired with the deterministic test script and is
  never asked to plan here: the workflow's draft is proposed by the automation runtime. No hosted
  provider adapter exists in this build.
* **Write gate to external systems is off.** Connectors are read-only; no webhook / function /
  external write path exists; the only write is a typed ontology action inside Axiom.
* **Stage C not applied.** No real cloud account is used; no Floci / cloud-emulator path is part of
  this test (the directive's "run across local cloud environments using Floci" is covered by the
  separate cloud suites and the compose smoke in the deployment PR, not by this test).
* **Connector -> ontology materialisation is not wired.** Connectors feed catalog discovery; the
  ontology objects come from the M1 synthetic seeder (the same synthetic business entities), not
  from the connector rows. Mapping connector records into ontology objects is a later increment.
* **Outcome link.** M7's `action_taken` event carries no outcome name, so M6 (which counts only
  attested actions for attribution) needs the outcome owner's attested record of the same execution.
  Request to the automation owner: let a workflow declare its outcome so the event carries it.
* **Insight-to-run selection.** The workflow condition names the customer (and the action names the
  invoice) as literals set at authoring time; there is no expression yet to pick "the overdue invoices
  of the triggering customer".
* **UI.** "Display through the Axiom interface" is covered by UI-equivalent API checks (the same
  routes the web app calls); no browser run is part of this test.
* **Readiness report in-test.** DEMO-18-16 builds the report from this test's own records with a test
  ledger key; the CI readiness report (all Stage A evidence, CI key if configured) is the authoritative
  artifact.
* Readiness evidence, not a certification.
