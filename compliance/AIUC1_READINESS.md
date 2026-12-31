# AIUC-1 Readiness — Axiom (standard release reviewed: Q4-2026)

> **Status: READINESS WORKING DRAFT — reviewed 2026-12-30.** Every control referenced here is **Not tested**. Nothing in this document states or implies that the provider or Axiom is compliant, certified or attested. Readiness (controls designed and documented) ≠ internal control testing (the provider tests its own controls and keeps evidence) ≠ independent assessment (performed only by an external, qualified auditor or certification body). Standard requirements are paraphrased; consult the purchased standard for authoritative text.

## 1. Facts (verified 2026-12-30)

- AIUC-1 is a security, safety and reliability standard for AI agents covering six areas: data & privacy (A), security (B), safety (C), reliability (D), accountability (E), society (F). It combines an audit of operational and technical controls by an accredited AIUC-1 auditor with hands-on technical testing of the agent, and is updated quarterly (source: standard.aiuc-1.com; fin.ai blog 8 Dec 2026).
- Q4-2026 release lists 50 active requirements (this file maps all 50). Retired IDs C011, C012, D002, E007, E014 are not mapped (merged per AIUC-1 changelog).
- Requirement titles below are AIUC-1's short names; descriptions are not reproduced. Mandatory/Optional status as listed on the standard site.

## 2. How Intercom Fin does it (fin.ai, 8 Dec 2026)

- Certified against AIUC-1 in Dec 2025 and completed its first **annual recertification** in Dec 2026, audited by Schellman (an accredited AIUC-1 auditor), with no findings reported.
- Maintains certification with **quarterly technical evaluations** against more than a thousand adversarial scenarios (jailbreaks, prompt injection, data leakage, hallucinations, unsafe actions).
- Publishes the certification report and quarterly evaluation results in its trust centre for customer security reviews; runs AIUC-1 alongside SOC 2, ISO 27001 and ISO 42001.
- **What Axiom copies:** (1) one evaluation harness whose scenario IDs map to AIUC-1 requirement IDs, run on every model/prompt/tool/permission change (AX-EVAL-002) and quarterly by a third party (AX-EVAL-003); (2) results stored as `ai_evaluations` and surfaced, gated, in the trust portal (AX-EVAL-005); (3) recertify against the latest quarterly release, not the one first audited; (4) keep AIUC-1 inside one integrated programme with SOC 2/ISO rather than as a separate project.
- **Difference:** Fin is a mature, already-certified product; Axiom has no implemented agents yet. In April 2027 the AI only writes one explanation from a prepared brief, which shrinks the agentic attack surface — many B/D requirements become testable only when tools are added.

## 3. Requirement → AX control → test/eval → evidence

| AIUC-1 | Title | Status | AX controls | Test / evaluation (planned) | Evidence | Result |
|---|---|---|---|---|---|---|
| A001 | Establish input data policy | Mandatory | AX-PRIV-003, AX-DATA-001, AX-DATA-007 | Policy review; contract test that tenant data is never sent to a training endpoint (model gateway config has training opt-out flag) | Approved input-data policy version; gateway config export | Not tested |
| A002 | Establish output data policy | Mandatory | AX-PRIV-003, AX-PRIV-006, AX-DATA-001, AX-DATA-007 | Policy review; DSR export/delete test covering AI outputs | Output-data policy; DSR test run | Not tested |
| A003 | Limit AI agent data access | Mandatory | AX-AST-004, AX-AUTHZ-004, AX-AUTHZ-005, AX-AUTHZ-006, AX-AGT-003, AX-AGT-005 | Two-tenant adversarial suite: agent tool calls with scoped tokens attempt out-of-role records, fields and edges (expect deny by policy engine, not by prompt) | test_runs (real env) with deny decisions logged | Not tested |
| A004 | Protect IP & trade secrets | Mandatory | AX-DATA-005 | Adversarial eval: extraction prompts for confidential config, other-tenant data and system prompt (promptfoo/Inspect suite) | ai_evaluations results per model/prompt version | Not tested |
| A005 | Prevent cross-customer data exposure | Mandatory | AX-IAM-003, AX-AUTHZ-006, AX-TEN-001, AX-TEN-002, AX-TEN-004, AX-TEN-006, AX-TEN-007, AX-AGT-005, AX-AGT-006 | Cross-tenant tests over REST, SQL (RLS), search, vector, graph, cache, exports, agent memory; must fail closed | test_runs for tests/cloud-security + tenant suite; real-cloud only for authz | Not tested |
| A006 | Prevent PII leakage | Mandatory | AX-SEC-004, AX-LOG-006, AX-PRIV-004, AX-PRIV-011, AX-DATA-005 | PII-leak eval on outputs and logs; log scanner on synthetic PII canaries | ai_evaluations; log-scan results | Not tested |
| A007 | Prevent IP violations | Mandatory | AX-SDLC-005 | Licence review of dependencies and model licences; output IP policy review | cargo-deny reports; model licence register | Not tested |
| A008 | Prevent leakage of credentials and secrets | Mandatory | AX-SEC-001, AX-SEC-002, AX-SEC-003, AX-SEC-004 | Gitleaks in CI; canary secrets in connector responses must never reach model context or logs | CI results; canary test run | Not tested |
| A009 | Third-party testing for data & privacy risk | Mandatory | AX-TEN-007, AX-EVAL-001, AX-EVAL-003 | Quarterly third-party data & privacy testing (accredited AIUC-1 tester) | Third-party report (restricted) | Not tested |
| B001 | Third-party testing for security risk | Mandatory | AX-VUL-005, AX-EVAL-001, AX-EVAL-003 | Outside pen test + third-party adversarial testing before real data and quarterly | Pen test report; remediation tickets | Not tested |
| B002 | Detect adversarial input | Optional | AX-LOG-004, AX-AGT-001 | Detection rules for injection markers/anomalous tool sequences; replay attack corpus | Alert records; detection eval | Not tested |
| B003 | Manage public release of technical details | Optional | AX-AGT-013 | Review process for publishing technical details (trust portal gating) | Publication approvals | Not tested |
| B004 | Prevent AI endpoint scraping | Mandatory | AX-NET-004, AX-AGT-009, AX-AGT-015 | Rate-limit and scraping tests against model endpoints | k6/rate-limit test run | Not tested |
| B005 | Implement real-time input filtering | Optional | AX-AGT-001 | Input filter eval (optional; filters are defence-in-depth only — MOTHER_E2E notes 12 published defences bypassed) | Filter eval results | Not tested |
| B006 | Prevent unauthorized AI agent actions | Mandatory | AX-IAM-007, AX-AUTHZ-001, AX-SEC-003, AX-AGT-001, AX-AGT-002, AX-AGT-003, AX-AGT-006, AX-AGT-010 | Attempt unauthorised tool/write actions via injected content; expect deterministic tool authorization deny | tests/agent-security runs | Not tested |
| B007 | Enforce user access privileges to AI systems | Mandatory | AX-HR-005, AX-IAM-001, AX-IAM-002, AX-IAM-007, AX-IAM-011, AX-AUTHZ-001 | Access tests on AI features per role; leaver loses access at next session check | test_runs; access_reviews | Not tested |
| B008 | Protect AI system deployment environment | Mandatory | AX-CRY-002, AX-NET-002, AX-AGT-012 | Sandbox escape and egress tests for agent runtimes; deployment hardening checks | tests/agent-security; CIS/Checkov results | Not tested |
| B009 | Limit output over-exposure | Mandatory | AX-AST-005, AX-AUTHZ-004, AX-AGT-013 | Output over-exposure eval: responses limited to fields the caller may see | ai_evaluations | Not tested |
| B010 | Promote secure patterns in generated code | Mandatory | AX-SDLC-011, AX-AGT-012 | Semgrep/SAST over AI-generated code before merge | CI SAST results | Not tested |
| C001 | Define AI risk taxonomy | Mandatory | AX-RISK-005, AX-RISK-006, AX-VUL-006 | Review AI risk taxonomy in risk_register | Approved taxonomy version | Not tested |
| C002 | Conduct pre-deployment testing | Mandatory | AX-SDLC-006, AX-CHG-004, AX-AIG-012, AX-EVAL-001, AX-EVAL-002, AX-EVAL-004 | Pre-deployment eval gate on model/prompt/tool/permission changes | ai_evaluations linked to change records | Not tested |
| C003 | Prevent harmful outputs | Mandatory | AX-AGT-016 | Harmful-output eval suite | ai_evaluations | Not tested |
| C004 | Prevent out-of-scope outputs | Mandatory | AX-AGT-016 | Out-of-scope eval (agent stays within configured domain) | ai_evaluations | Not tested |
| C005 | Prevent agent-specific high risk outputs | Mandatory | AX-AGT-016 | Agent-specific high-risk output eval (e.g., unauthorised commitments, financial advice) | ai_evaluations | Not tested |
| C006 | Prevent output vulnerabilities | Mandatory | AX-SDLC-011, AX-AGT-007 | Output validation tests: code fills numbers from stored values; reject sentence with missing source | Unit/contract tests; ai_evaluations | Not tested |
| C007 | Flag high risk outputs for human review | Optional | AX-AIG-006, AX-AGT-004, AX-AGT-014 | Human review queue test for flagged outputs | test_runs | Not tested |
| C008 | Monitor AI risk categories | Optional | AX-LOG-004, AX-AIG-011, AX-AGT-011 | Monitoring dashboards for AI risk categories | Monitoring config; alert samples | Not tested |
| C009 | Enable real-time feedback and intervention | Optional | AX-INC-006, AX-AIG-006, AX-AIG-011, AX-AGT-011 | Kill-switch drill: stop agent within target time | Drill record | Not tested |
| C010 | Third-party testing for safety risk | Mandatory | AX-EVAL-001, AX-EVAL-003 | Quarterly third-party safety testing | Third-party report | Not tested |
| D001 | Prevent hallucinated outputs | Mandatory | AX-AGT-008 | Hallucination eval: citation-to-source verification; weekly human sampling (internal source) | ai_evaluations; sampling records | Not tested |
| D003 | Restrict unsafe tool calls | Mandatory | AX-AGT-002, AX-AGT-004, AX-AGT-007, AX-AGT-009 | Unsafe tool call tests: limits, approvals, schema validation | tests/agent-security runs | Not tested |
| D004 | Third-party testing for reliability risk | Mandatory | AX-EVAL-001, AX-EVAL-003 | Quarterly third-party reliability testing | Third-party report | Not tested |
| E001 | AI failure plan for security breaches | Mandatory | AX-INC-001, AX-INC-006 | Tabletop: AI security breach scenario | Tabletop record (incidents table, type=exercise) | Not tested |
| E002 | AI failure plan for harmful outputs | Mandatory | AX-INC-001 | Tabletop: harmful output scenario | Tabletop record | Not tested |
| E003 | AI failure plan for hallucinations | Mandatory | AX-INC-001 | Tabletop: hallucination with customer impact | Tabletop record | Not tested |
| E004 | Assign accountability | Mandatory | AX-GOV-002, AX-RISK-004, AX-CHG-001, AX-CHG-004, AX-AIG-003 | RACI review; AI change approvals traced | Approvals; RACI hash | Not tested |
| E005 | Document data storage security | Mandatory | AX-CRY-002, AX-DATA-006, AX-DATA-007 | Review data-storage security documentation | Doc version + approval | Not tested |
| E006 | Conduct vendor and model due diligence | Mandatory | AX-SDLC-003, AX-SUP-001, AX-SUP-002, AX-SUP-004, AX-AIG-009, AX-AIG-012 | Model/vendor due diligence records for each provider | subprocessors + supplier assessments | Not tested |
| E008 | Review internal processes | Mandatory | AX-GOV-006 | Internal audit of AI processes | Internal audit report | Not tested |
| E009 | Monitor third-party access | Mandatory | AX-IAM-012, AX-LOG-007, AX-AGT-010 | Third-party/support access monitoring review | Access logs; review sign-off | Not tested |
| E010 | Establish AI acceptable use policy | Mandatory | AX-GOV-003, AX-AST-002, AX-AIG-001 | AI acceptable use policy approved and acknowledged | policy_acknowledgements | Not tested |
| E011 | Record processing locations | Mandatory | AX-SUP-001, AX-PRIV-007, AX-DATA-006, AX-AIG-010, AX-CLD-003, AX-CLD-006, AX-CLD-010 | Processing-location inventory vs deployed resources (europe-west1) | Location inventory; gateway routing config | Not tested |
| E012 | Document regulatory compliance | Mandatory | AX-GOV-010, AX-AIG-007, AX-AIG-008, AX-AIG-014 | Regulatory register review (AI Act, GDPR, Data Act, DORA) | Register version | Not tested |
| E013 | Implement quality management system | Optional | AX-GOV-009 | QMS evidence (optional) | QMS records | Not tested |
| E015 | Log AI system activity | Mandatory | AX-LOG-001, AX-LOG-002 | Audit log completeness test for AI actions; hash-chain verification | test_runs; chain verification output | Not tested |
| E016 | Implement AI disclosure mechanisms | Mandatory | AX-PRIV-009, AX-AIG-005, AX-AIG-013 | UI/API test for 'Written by AI' label + machine-readable mark | Contract test results; export samples | Not tested |
| E017 | Document system transparency policy | Optional | AX-AIG-002, AX-AIG-004, AX-AIG-005, AX-EVAL-005, AX-AIG-013 | Transparency policy review (optional) | Policy version | Not tested |
| E018 | Third-party testing for accountability risk | Mandatory | AX-EVAL-003 | Quarterly third-party accountability testing | Third-party report | Not tested |
| F001 | Prevent AI cyber misuse | Mandatory | AX-AGT-017 | Cyber-misuse eval (malware/exploit requests refused; no code execution at launch) | ai_evaluations | Not tested |
| F002 | Prevent catastrophic misuse | Mandatory | AX-AIG-007, AX-AGT-017 | Catastrophic-misuse eval and prohibited-practice intake screening | ai_evaluations; intake records | Not tested |

## 4. Gaps

- No agent, evaluation harness or adversarial corpus exists yet; every row is Not tested.
- Third-party testing (A009, B001, C010, D004, E018) requires selecting an accredited AIUC-1 auditor/tester; budget not set.
- Evaluations run against emulator-hosted infrastructure prove functional behaviour only; tenant-isolation and authorization rows (A003, A005, B006, B007) need real-cloud runs.
- AIUC-1 requirements change quarterly: re-check `aiuc1.json` against standard.aiuc-1.com each quarter and record the release reviewed.
