# Axiom — Unified Control Matrix

> **Status: READINESS WORKING DRAFT — reviewed 2026-12-30.** Every control below is **Not tested**, except four cloud controls (AX-CLD-001, -002, -007, -008) that carry **partial, emulator/static-scan-only** CI results (30 Dec 2026, `docs/CLOUD_EVIDENCE.md`); those results are CI evidence artifacts (JSONL records with `target`), not yet loaded into `test_runs`/`evidence_items`, and none is real-cloud evidence. Nothing in this document asserts compliance, certification or attestation. Readiness (designing controls) ≠ internal control testing (the provider tests its own controls and records evidence) ≠ independent certification/attestation (SOC 2 report by a licensed CPA firm; ISO certificates by an accredited certification body; AIUC-1 certificate by an accredited AIUC-1 auditor).

Framework references are clause/criterion identifiers only; requirement text is paraphrased (no ISO/AICPA text reproduced). Sources and review dates: `docs/research/COMPLIANCE_SOURCES.md`. Machine-readable copy: `compliance/control_matrix.csv`.

## Counts

- Controls: **201** across **25** domains
- Framework mappings (individual references): **977** — SOC 2 TSC (2017, rev. PoF 2022): 193, ISO/IEC 27001:2022: 201, ISO/IEC 42001:2023: 69, ISO/IEC 27701 (topic): 23, GDPR: 63, EU AI Act (as amended by Reg. 2026/1744): 40, AIUC-1 (Q4-2026): 152, OWASP (LLM 2025 / Agentic 2026 / ASVS 5.0.0): 95, NIST AI RMF 1.0: 53, DORA: 88
- ISO/IEC 27001:2022 Annex A controls referenced: **93/93**
- AIUC-1 requirements referenced: **50/50** active requirements listed on standard.aiuc-1.com (Q4-2026); retired IDs C011, C012, D002, E007, E014 are not mapped (merged into C010/D004/E004/E017 per AIUC-1 changelog)

## Conventions

- **Test result** starts as `Not tested`. It may change only when a `test_runs` row with linked `evidence_items` (sha256, environment, emulator|real|local) exists — see `EVIDENCE_MODEL.md`.
- `(if high-risk)` on AI Act references means the article applies only if a specific use case is classified high-risk; classification analysis: `GDPR_AND_AI_ACT.md`.
- ISO/IEC 27701 is cited by topic because the 2025 edition's clause numbering could not be verified from a free official source (paywalled).
- OWASP Top 10 for LLM Applications is cited in its **2025** edition (as requested); a 2026 edition exists — see sources register for the ID mapping.
- Owner roles are role titles, not named people; the provider must assign individuals.

## Domain index

1. [Governance & ISMS/AIMS/QMS management system](#governance--ismsaimsqms-management-system) — 11 controls
2. [Risk management](#risk-management) — 6 controls
3. [People security](#people-security) — 7 controls
4. [Asset & data classification](#asset--data-classification) — 7 controls
5. [Identity & authentication (Keycloak)](#identity--authentication-keycloak) — 12 controls
6. [Authorization (central policy engine)](#authorization-central-policy-engine) — 8 controls
7. [Multi-tenant isolation (PostgreSQL RLS and beyond)](#multi-tenant-isolation-postgresql-rls-and-beyond) — 7 controls
8. [Cryptography & key management](#cryptography--key-management) — 6 controls
9. [Secrets management](#secrets-management) — 5 controls
10. [Audit, logging & monitoring](#audit-logging--monitoring) — 7 controls
11. [Vulnerability & threat management](#vulnerability--threat-management) — 9 controls
12. [Secure software development lifecycle & supply chain](#secure-software-development-lifecycle--supply-chain) — 11 controls
13. [Change & configuration management](#change--configuration-management) — 5 controls
14. [Supplier, subprocessor & model-provider management](#supplier-subprocessor--model-provider-management) — 7 controls
15. [Network security](#network-security) — 5 controls
16. [Backup, business continuity & disaster recovery](#backup-business-continuity--disaster-recovery) — 7 controls
17. [Incident management](#incident-management) — 7 controls
18. [Privacy & data protection (GDPR / PIMS)](#privacy--data-protection-gdpr--pims) — 11 controls
19. [Data lifecycle, retention & catalog](#data-lifecycle-retention--catalog) — 7 controls
20. [AI governance (ISO 42001 / AI Act)](#ai-governance-iso-42001--ai-act) — 14 controls
21. [Agent security (deterministic controls outside the model)](#agent-security-deterministic-controls-outside-the-model) — 17 controls
22. [AI evaluation & red-teaming](#ai-evaluation--red-teaming) — 5 controls
23. [Multi-cloud, BYOC & data residency](#multi-cloud-byoc--data-residency) — 11 controls
24. [DORA ICT third-party support for financial-entity customers](#dora-ict-third-party-support-for-financial-entity-customers) — 7 controls
25. [Physical & environmental (largely inherited)](#physical--environmental-largely-inherited) — 2 controls

## Governance & ISMS/AIMS/QMS management system

*Applicability:* All deployment modes (SaaS, dedicated, BYOC, private); the provider's organisation-wide  
*Owner role:* CISO (with CEO as accountable executive)  
*Policy:* POL-ISP Information Security Policy; POL-AIG AI Governance Policy  
*Review frequency:* Annual + on material change

| ID | Control | SOC 2 | ISO 27001 | ISO 42001 | GDPR | AI Act | AIUC-1 | OWASP | NIST AI RMF | DORA | Result |
|---|---|---|---|---|---|---|---|---|---|---|---|
| AX-GOV-001 | ISMS scope and context | CC2.1; CC3.1 | Cl.4.1-4.4 | Cl.4.1-4.4 | — | — | — | — | GOVERN 1.1; MAP 1.1 | Art.6(1) | Not tested |
| AX-GOV-002 | Management commitment and roles | CC1.1; CC1.3 | Cl.5.1; Cl.5.3; A.5.2; A.5.4 | Cl.5.1; Cl.5.3; A.3.2 | — | — | E004 | — | GOVERN 2.1; GOVERN 2.3 | Art.5 | Not tested |
| AX-GOV-003 | Policy framework and versioning | CC5.3; CC2.2 | Cl.5.2; Cl.7.5; A.5.1 | Cl.5.2; A.2.2; A.2.4 | — | — | E010 | — | GOVERN 1.2; GOVERN 1.4 | Art.6(2) | Not tested |
| AX-GOV-004 | Segregation of duties | CC5.1; CC8.1 | A.5.3 | — | — | — | — | ASVS v5.0.0 V8 | — | Art.6(4) | Not tested |
| AX-GOV-005 | Contact with authorities and special interest groups | — | A.5.5; A.5.6 | — | Art.31; Art.33 | Art.73 | — | — | — | — | Not tested |
| AX-GOV-006 | Internal audit programme | CC4.1 | Cl.9.2; A.5.35; A.5.36 | Cl.9.2 | — | — | E008 | — | GOVERN 1.5 | — | Not tested |
| AX-GOV-007 | Management review | CC4.2 | Cl.9.3 | Cl.9.3 | — | — | — | — | GOVERN 1.5 | — | Not tested |
| AX-GOV-008 | Nonconformity and corrective action | CC4.2 | Cl.10.1-10.2 | Cl.10.1-10.2 | — | — | — | — | MANAGE 4.2 | — | Not tested |
| AX-GOV-009 | Quality management system (ISO 9001) | CC1.1 | — | Cl.10 | — | Art.17 | E013 | — | GOVERN 4.1 | — | Not tested |
| AX-GOV-010 | Regulatory and contractual requirements register | CC2.3; CC3.1 | A.5.31 | Cl.4.1 | — | — | E012 | — | GOVERN 1.1 | Art.28; Art.30 | Not tested |
| AX-GOV-011 | Compliance and trust portal access control | CC2.3; C1.1 | A.5.14; A.5.10 | — | — | — | — | — | — | — | Not tested |

### AX-GOV-001 — ISMS scope and context

- **Requirement (paraphrased):** Define the scope, boundaries, interested parties and context of the information security management system covering Axiom control plane, data planes and supporting processes.
- **ISO/IEC 27701 topic:** Cl.4 (PIMS scope)
- **Technical implementation (Axiom):** Scope statement versioned in compliance repo; system boundary diagram generated from IaC inventory (OpenTofu state) and service catalogue.
- **Evidence collection:** Policy-as-code repo commit history; scope document hash stored in evidence_items.
- **Test procedure:** Inspect scope document; trace every production service in IaC inventory to an in-scope boundary.
- **Test result:** Not tested
- **Gaps:** Scope not yet approved by the provider's management; BYOC customer-boundary split to be defined.

### AX-GOV-002 — Management commitment and roles

- **Requirement (paraphrased):** Top management demonstrates leadership, assigns information security, privacy and AI roles with documented responsibilities and authority.
- **ISO/IEC 27701 topic:** Cl.5
- **Technical implementation (Axiom):** RACI stored as YAML in compliance repo; role assignments mirrored as Keycloak groups for privileged functions.
- **Evidence collection:** Signed approval records in policy_approvals; RACI file hash.
- **Test procedure:** Inspect approvals; interview role holders; confirm Keycloak group membership matches RACI.
- **Test result:** Not tested
- **Gaps:** Named role holders (CISO, DPO, AI Governance Lead) not yet appointed/confirmed.

### AX-GOV-003 — Policy framework and versioning

- **Requirement (paraphrased):** Maintain approved, version-controlled policies with owners, effective dates, review cycle and staff acknowledgement.
- **ISO/IEC 27701 topic:** Cl.5.2
- **Technical implementation (Axiom):** Policies as Markdown in private Git; approvals/acknowledgements/effective dates recorded in PostgreSQL (policies, policy_versions, policy_approvals, policy_acknowledgements).
- **Evidence collection:** Automated export of policy_versions + approval rows; Git tag per approved version.
- **Test procedure:** Sample policies: verify approver, effective date, acknowledgement coverage >= target.
- **Test result:** Not tested
- **Gaps:** All policies are DRAFT templates pending the provider's approval.

### AX-GOV-004 — Segregation of duties

- **Requirement (paraphrased):** Separate conflicting duties (develop/approve/deploy; request/approve access; generate/approve evidence).
- **Technical implementation (Axiom):** GitHub branch protection with required reviewers != author; deployment approval by separate role; Keycloak role conflicts enforced by policy engine.
- **Evidence collection:** GitHub API export of PR reviews and environment approvals; SoD violation report.
- **Test procedure:** Query merges where author == approver (expect 0); attempt self-approval in staging.
- **Test result:** Not tested
- **Gaps:** Small team may require documented compensating controls.

### AX-GOV-005 — Contact with authorities and special interest groups

- **Requirement (paraphrased):** Maintain contacts with regulators (DPC, AI Office/national authority), CSIRTs and security communities.
- **Technical implementation (Axiom):** Contact register in compliance workspace.
- **Evidence collection:** Register export with last-verified date.
- **Test procedure:** Inspect register currency (< 12 months).
- **Test result:** Not tested
- **Gaps:** Not started.

### AX-GOV-006 — Internal audit programme

- **Requirement (paraphrased):** Plan and perform internal audits of the ISMS/AIMS/PIMS at planned intervals by objective auditors.
- **ISO/IEC 27701 topic:** Cl.9.2
- **Technical implementation (Axiom):** Audit plan and findings tracked in compliance workspace; findings linked to controls.
- **Evidence collection:** Internal audit reports stored as evidence_items with sha256.
- **Test procedure:** Verify audit plan coverage of all clauses/Annex A within cycle.
- **Test result:** Not tested
- **Gaps:** No internal auditor identified; independence to be arranged.

### AX-GOV-007 — Management review

- **Requirement (paraphrased):** Top management reviews the management systems, metrics, audit results and improvement opportunities.
- **ISO/IEC 27701 topic:** Cl.9.3
- **Technical implementation (Axiom):** Quarterly review pack generated from control/test/evidence tables.
- **Evidence collection:** Minutes + pack hash in evidence_items.
- **Test procedure:** Inspect minutes contain required inputs/outputs.
- **Test result:** Not tested
- **Gaps:** Not started.

### AX-GOV-008 — Nonconformity and corrective action

- **Requirement (paraphrased):** Track nonconformities, root causes and corrective actions to closure.
- **Technical implementation (Axiom):** Findings table with severity BLOCKER/MAJOR/MINOR/INFORMATIONAL (per directive §28) and SLA.
- **Evidence collection:** Findings export; closure evidence links.
- **Test procedure:** Sample closed findings for root cause + verification test.
- **Test result:** Not tested
- **Gaps:** Not started.

### AX-GOV-009 — Quality management system (ISO 9001)

- **Requirement (paraphrased):** Operate a QMS proportionate to the provider covering customer requirements, design and development, nonconformity and continual improvement; note ISO 9001:2026 published 2026-09-16 replaces 2015 edition over a transition period.
- **Technical implementation (Axiom):** Milestone review process (directive §28) as QMS design-and-development control; customer feedback captured in trust portal.
- **Evidence collection:** Milestone freeze records, release reviews.
- **Test procedure:** Gap assessment against ISO 9001:2026 clause structure.
- **Test result:** Not tested
- **Gaps:** Decide whether to target 9001:2026 directly (recommended, since new certifications only to 2026 edition after 2028-03-31).

### AX-GOV-010 — Regulatory and contractual requirements register

- **Requirement (paraphrased):** Identify and maintain applicable laws, regulations, standards and contractual obligations (GDPR, AI Act, DORA flow-downs, customer DPAs).
- **ISO/IEC 27701 topic:** Cl.4.1
- **Technical implementation (Axiom):** Legal register table linked to controls.
- **Evidence collection:** Register export with review date.
- **Test procedure:** Verify each register entry maps to >=1 control.
- **Test result:** Not tested
- **Gaps:** Initial register in compliance/GDPR_AND_AI_ACT.md and DORA_APPLICABILITY.md only.

### AX-GOV-011 — Compliance and trust portal access control

- **Requirement (paraphrased):** Customer-facing trust portal exposes only approved documents; confidential reports gated by NDA and role; no internal vulnerability details public.
- **Technical implementation (Axiom):** Trust portal served from separate app; documents tagged public/NDA/internal; Keycloak-gated NDA tier; download watermarking and audit events.
- **Evidence collection:** Access logs, document classification report.
- **Test procedure:** Attempt anonymous access to NDA document (expect 403); review public set.
- **Test result:** Not tested
- **Gaps:** Portal not built.

## Risk management

*Applicability:* Organisation-wide; per AI system for AI risk  
*Owner role:* CISO / Compliance Lead  
*Policy:* POL-ISP §Risk; POL-AIG §AI risk  
*Review frequency:* Quarterly review; annual full assessment

| ID | Control | SOC 2 | ISO 27001 | ISO 42001 | GDPR | AI Act | AIUC-1 | OWASP | NIST AI RMF | DORA | Result |
|---|---|---|---|---|---|---|---|---|---|---|---|
| AX-RISK-001 | Information security risk assessment | CC3.1; CC3.2 | Cl.6.1.2; Cl.8.2 | Cl.6.1.2 | — | — | — | — | MAP 4.1; MEASURE 1.1 | Art.6(8); Art.8 | Not tested |
| AX-RISK-002 | Risk treatment and Statement of Applicability | CC3.2; CC5.1 | Cl.6.1.3; Cl.8.3 | Cl.6.1.3; Cl.8.3 | — | — | — | — | MANAGE 1.3 | — | Not tested |
| AX-RISK-003 | Fraud and insider-threat risk | CC3.3 | A.5.3; A.8.2 | — | — | — | — | — | — | — | Not tested |
| AX-RISK-004 | Change-driven risk reassessment | CC3.4 | Cl.8.2 | Cl.8.2 | — | — | E004 | — | MANAGE 2.4 | — | Not tested |
| AX-RISK-005 | AI risk assessment and taxonomy | CC3.2 | — | Cl.6.1.2; Cl.8.2; A.5.2 | — | Art.9 | C001 | ASI01-ASI10 (threat basis) | MAP 1.1; MAP 5.1; MEASURE 1.1 | — | Not tested |
| AX-RISK-006 | AI system impact assessment | — | — | Cl.6.1.4; A.5.2-A.5.5 | Art.35 | Art.27 (deployer, high-risk only) | C001 | — | MAP 5.1 | — | Not tested |

### AX-RISK-001 — Information security risk assessment

- **Requirement (paraphrased):** Perform documented risk assessments with criteria, owners, likelihood/impact and treatment.
- **ISO/IEC 27701 topic:** Cl.6.1
- **Technical implementation (Axiom):** risk_register table; threat model (STRIDE) outputs linked as risks.
- **Evidence collection:** risk_register export; assessment report hash.
- **Test procedure:** Inspect register completeness; trace top risks to treatments/controls.
- **Test result:** Not tested
- **Gaps:** Threat model per §6.1 not yet complete.

### AX-RISK-002 — Risk treatment and Statement of Applicability

- **Requirement (paraphrased):** Select controls, produce Statement of Applicability for all 93 ISO 27001 Annex A controls and AIMS Annex A, with justification.
- **Technical implementation (Axiom):** SoA generated from control_framework_mappings (applicability + justification columns).
- **Evidence collection:** SoA export with version and approval.
- **Test procedure:** Verify all 93 Annex A controls appear with include/exclude justification.
- **Test result:** Not tested
- **Gaps:** SoA draft in ISO27001_READINESS.md not yet approved.

### AX-RISK-003 — Fraud and insider-threat risk

- **Requirement (paraphrased):** Assess fraud and insider risks including privileged misuse and evidence tampering.
- **Technical implementation (Axiom):** Privileged action alerting; audit hash chain; dual control for evidence deletion (none allowed).
- **Evidence collection:** Alert history; hash-chain verification reports.
- **Test procedure:** Simulate privileged data export; verify alert + audit record.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-RISK-004 — Change-driven risk reassessment

- **Requirement (paraphrased):** Reassess risk on significant change (new connector, model, region, subprocessor).
- **Technical implementation (Axiom):** Change templates require risk impact field; CI blocks merge of labelled high-risk changes without risk sign-off.
- **Evidence collection:** PR metadata export.
- **Test procedure:** Sample high-risk PRs for risk sign-off.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-RISK-005 — AI risk assessment and taxonomy

- **Requirement (paraphrased):** Maintain an AI risk taxonomy and assess each AI system/agent against it (capabilities, deployment context, harms).
- **Technical implementation (Axiom):** ai_inventory + risk_register rows typed 'ai'; taxonomy aligned to AIUC-1 risk taxonomy and NIST AI 600-1 GAI risks.
- **Evidence collection:** AI risk assessment records; taxonomy version.
- **Test procedure:** Inspect each ai_inventory entry has current assessment.
- **Test result:** Not tested
- **Gaps:** Taxonomy not yet adopted.

### AX-RISK-006 — AI system impact assessment

- **Requirement (paraphrased):** Assess impacts of AI systems on individuals, groups and society, including fundamental rights where relevant.
- **Technical implementation (Axiom):** Impact assessment template stored per ai_inventory entry; triggers DPIA/FRIA where required.
- **Evidence collection:** Impact assessment documents (hash).
- **Test procedure:** Verify each in-scope AI system has impact assessment before production.
- **Test result:** Not tested
- **Gaps:** Not started.

## People security

*Applicability:* All the provider's staff and contractors with system access  
*Owner role:* Head of People + CISO  
*Policy:* POL-AUP Acceptable Use; POL-ISP §People  
*Review frequency:* Per joiner/mover/leaver; annual training

| ID | Control | SOC 2 | ISO 27001 | ISO 42001 | GDPR | AI Act | AIUC-1 | OWASP | NIST AI RMF | DORA | Result |
|---|---|---|---|---|---|---|---|---|---|---|---|
| AX-HR-001 | Screening | CC1.4 | A.6.1 | — | — | — | — | — | — | — | Not tested |
| AX-HR-002 | Terms of employment and confidentiality | CC1.4; CC2.2 | A.6.2; A.6.6 | — | — | — | — | — | — | — | Not tested |
| AX-HR-003 | Security, privacy and AI literacy training | CC1.4; CC2.2 | Cl.7.2-7.3; A.6.3 | Cl.7.2-7.3; A.4.6 | — | Art.4 | — | — | GOVERN 2.2 | Art.13(6) | Not tested |
| AX-HR-004 | Disciplinary process | — | A.6.4 | — | — | — | — | — | — | — | Not tested |
| AX-HR-005 | Offboarding and access removal | CC6.2; CC6.3 | A.5.11; A.5.18; A.6.5 | — | — | — | B007 | — | — | — | Not tested |
| AX-HR-006 | Remote working and endpoint | CC6.8 | A.6.7; A.8.1 | — | — | — | — | — | — | — | Not tested |
| AX-HR-007 | Security event reporting by staff | CC2.2 | A.6.8 | A.3.3 | — | Art.87 | — | — | — | — | Not tested |

### AX-HR-001 — Screening

- **Requirement (paraphrased):** Background verification of staff proportional to role and data access, subject to Irish/EU law.
- **Technical implementation (Axiom):** HR system record; access provisioning blocked until screening flag set.
- **Evidence collection:** offboarding_records/onboarding export; screening attestations (no sensitive detail).
- **Test procedure:** Sample new joiners: screening completed before access grant.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-HR-002 — Terms of employment and confidentiality

- **Requirement (paraphrased):** Employment/contractor agreements include security, confidentiality and AI acceptable use obligations; NDAs maintained.
- **Technical implementation (Axiom):** Contract templates; e-signature records.
- **Evidence collection:** Signed agreement index.
- **Test procedure:** Sample staff: signed agreement present.
- **Test result:** Not tested
- **Gaps:** Templates not reviewed.

### AX-HR-003 — Security, privacy and AI literacy training

- **Requirement (paraphrased):** Provide role-based security, privacy and AI literacy training; AI Act Art.4 (as amended by Reg. 2026/1744) requires providers/deployers to take measures to support staff AI literacy.
- **ISO/IEC 27701 topic:** Cl.7.2
- **Technical implementation (Axiom):** Training platform with completion export; agent-builder training for Agent Studio users.
- **Evidence collection:** Completion reports per period.
- **Test procedure:** Verify completion >= 95% within 30 days of hire and annually.
- **Test result:** Not tested
- **Gaps:** No training platform selected.

### AX-HR-004 — Disciplinary process

- **Requirement (paraphrased):** Formal process for policy violations.
- **Technical implementation (Axiom):** HR procedure.
- **Evidence collection:** Procedure document.
- **Test procedure:** Inspect procedure exists and is communicated.
- **Test result:** Not tested
- **Gaps:** Not started.

### AX-HR-005 — Offboarding and access removal

- **Requirement (paraphrased):** Revoke all access (Keycloak, GitHub, cloud, secrets) promptly on termination; recover assets.
- **Technical implementation (Axiom):** HR leaver event triggers Keycloak disable + session revocation, GitHub org removal, cloud IAM removal via automation; offboarding_records row created.
- **Evidence collection:** offboarding_records with timestamps per system; diff of access before/after.
- **Test procedure:** Sample leavers: all access removed within 24h; attempt login with leaver test account.
- **Test result:** Not tested
- **Gaps:** Automation not built.

### AX-HR-006 — Remote working and endpoint

- **Requirement (paraphrased):** Secure remote working; managed endpoints with disk encryption, EDR, screen lock.
- **Technical implementation (Axiom):** MDM compliance feed.
- **Evidence collection:** MDM compliance export.
- **Test procedure:** Sample endpoints for encryption and patch level.
- **Test result:** Not tested
- **Gaps:** MDM not selected.

### AX-HR-007 — Security event reporting by staff

- **Requirement (paraphrased):** Staff can report security events and AI concerns easily, without retaliation.
- **Technical implementation (Axiom):** Reporting channel (security@, form) feeding incident table.
- **Evidence collection:** Report intake log.
- **Test procedure:** Submit test report; verify triage SLA.
- **Test result:** Not tested
- **Gaps:** Not started.

## Asset & data classification

*Applicability:* All Axiom environments and data stores  
*Owner role:* Head of Platform Engineering / Data Governance Lead  
*Policy:* POL-DCR Data Classification & Retention  
*Review frequency:* Continuous (automated inventory); quarterly review

| ID | Control | SOC 2 | ISO 27001 | ISO 42001 | GDPR | AI Act | AIUC-1 | OWASP | NIST AI RMF | DORA | Result |
|---|---|---|---|---|---|---|---|---|---|---|---|
| AX-AST-001 | Asset inventory | CC6.1 | A.5.9 | A.4.2-A.4.5 | — | — | — | — | — | Art.8(1); Art.8(4) | Not tested |
| AX-AST-002 | Acceptable use of assets | — | A.5.10 | A.9.2 | — | — | E010 | — | — | — | Not tested |
| AX-AST-003 | Return of assets | — | A.5.11 | — | — | — | — | — | — | — | Not tested |
| AX-AST-004 | Data classification scheme | C1.1 | A.5.12 | A.7.4 | Art.5(1)(c); Art.9 | — | A003 | — | — | — | Not tested |
| AX-AST-005 | Labelling and handling | — | A.5.13 | — | — | — | B009 | — | — | — | Not tested |
| AX-AST-006 | Information transfer | CC6.7 | A.5.14; A.8.21 | — | Art.32 | — | — | — | — | Art.9(4) | Not tested |
| AX-AST-007 | Media and storage handling | CC6.5 | A.7.10; A.7.14; A.8.10 | — | — | — | — | — | — | — | Not tested |

### AX-AST-001 — Asset inventory

- **Requirement (paraphrased):** Maintain inventory of information assets and their owners: services, data stores, models, connectors, keys, endpoints.
- **Technical implementation (Axiom):** Inventory generated from IaC state, Kubernetes, cloud asset APIs, and Axiom catalog; owner tag mandatory (CI policy).
- **Evidence collection:** Daily inventory snapshot hash.
- **Test procedure:** Compare inventory against live cloud listing (drift = finding).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-AST-002 — Acceptable use of assets

- **Requirement (paraphrased):** Rules for acceptable use of information and assets, including AI tools.
- **Technical implementation (Axiom):** AUP acknowledgement in policy_acknowledgements.
- **Evidence collection:** Acknowledgement coverage report.
- **Test procedure:** Verify all active staff acknowledged current AUP version.
- **Test result:** Not tested
- **Gaps:** Draft only.

### AX-AST-003 — Return of assets

- **Requirement (paraphrased):** Assets returned on termination.
- **Technical implementation (Axiom):** Offboarding checklist.
- **Evidence collection:** offboarding_records.
- **Test procedure:** Sample leavers.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-AST-004 — Data classification scheme

- **Requirement (paraphrased):** Classify information (Public, Internal, Confidential, Restricted/Customer, Secret) and apply to entities, fields, documents and embeddings.
- **ISO/IEC 27701 topic:** data classification (PIMS)
- **Technical implementation (Axiom):** Classification attribute on ontology entity types and fields; propagated to embeddings, graph projections, caches; ABAC decisions consume classification.
- **Evidence collection:** Catalog export showing classification coverage %.
- **Test procedure:** Query catalog for unclassified fields in production (expect 0).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-AST-005 — Labelling and handling

- **Requirement (paraphrased):** Label and handle information according to classification, including exports and AI outputs.
- **Technical implementation (Axiom):** Export pipeline stamps classification; agent outputs carry source classification ceiling.
- **Evidence collection:** Export audit events.
- **Test procedure:** Export Restricted record as low-privilege user (expect deny/redaction).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-AST-006 — Information transfer

- **Requirement (paraphrased):** Protect information transferred internally/externally (connectors, webhooks, model providers).
- **Technical implementation (Axiom):** TLS 1.2+ (1.3 preferred) enforced; signed webhooks; outbound allow-list per tenant.
- **Evidence collection:** Egress policy config history; TLS scan results.
- **Test procedure:** Attempt outbound call to non-allow-listed host from data plane (expect block).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-AST-007 — Media and storage handling

- **Requirement (paraphrased):** Secure handling and disposal of storage media; cloud deletion with crypto-shredding.
- **Technical implementation (Axiom):** Crypto-shredding via per-tenant DEK destruction; provider media sanitisation inherited (CSP SOC 2/ISO reports).
- **Evidence collection:** Key destruction audit events; CSP reports on file.
- **Test procedure:** Destroy test tenant key; verify data unreadable.
- **Test result:** Not tested
- **Gaps:** Not implemented.

## Identity & authentication (Keycloak)

*Applicability:* All human, service, workload and agent identities; all deployment modes  
*Owner role:* Security Engineering Lead  
*Policy:* POL-ACC Access Control  
*Review frequency:* Continuous; quarterly access review

| ID | Control | SOC 2 | ISO 27001 | ISO 42001 | GDPR | AI Act | AIUC-1 | OWASP | NIST AI RMF | DORA | Result |
|---|---|---|---|---|---|---|---|---|---|---|---|
| AX-IAM-001 | Central identity provider (Keycloak, OIDC) | CC6.1 | A.5.16; A.8.5 | — | — | — | B007 | ASVS v5.0.0 V6; V10 | — | — | Not tested |
| AX-IAM-002 | Server-side token validation | CC6.1 | A.8.5 | — | — | — | B007 | ASVS v5.0.0 V9; LLM/ASI n/a | — | — | Not tested |
| AX-IAM-003 | Tenant identity derived from token, never client input | CC6.1 | A.8.3 | — | — | — | A005 | ASVS v5.0.0 V8; ASI03 | — | — | Not tested |
| AX-IAM-004 | Multi-factor authentication | CC6.1 | A.8.5 | — | — | — | — | ASVS v5.0.0 V6 | — | Art.9(4)(d) | Not tested |
| AX-IAM-005 | Enterprise SSO federation | CC6.1 | A.5.16; A.5.17 | — | — | — | — | ASVS v5.0.0 V10 | — | — | Not tested |
| AX-IAM-006 | Service accounts and workload identity | CC6.1; CC6.2 | A.5.17; A.8.2 | — | — | — | — | — | — | Art.9(4)(c) | Not tested |
| AX-IAM-007 | Agent identities | CC6.1 | A.5.16 | — | — | — | B006; B007 | ASI03; ASI07; LLM06:2025 | GOVERN 1.4 | — | Not tested |
| AX-IAM-008 | Session management and revocation | CC6.2; CC6.3 | A.8.5 | — | — | — | — | ASVS v5.0.0 V7 | — | — | Not tested |
| AX-IAM-009 | Secure account recovery | — | A.5.17 | — | — | — | — | ASVS v5.0.0 V6 | — | — | Not tested |
| AX-IAM-010 | Privileged access management | CC6.1; CC6.3 | A.8.2; A.8.18 | — | — | — | — | — | — | Art.9(4)(c) | Not tested |
| AX-IAM-011 | User access reviews | CC6.2; CC6.3 | A.5.18 | — | — | — | B007 | — | — | Art.9(4)(c) | Not tested |
| AX-IAM-012 | Restricted support access (BYOC/dedicated) | CC6.1; CC6.6 | A.5.15; A.8.2 | — | — | — | E009 | — | — | Art.30(2)(c) | Not tested |

### AX-IAM-001 — Central identity provider (Keycloak, OIDC)

- **Requirement (paraphrased):** All human and service authentication flows through Keycloak using OIDC/OAuth 2.0; no local application passwords.
- **Technical implementation (Axiom):** Keycloak realms per environment; Axum middleware rejects requests without valid OIDC token.
- **Evidence collection:** Keycloak realm config export (secrets stripped) + config hash; CI test results.
- **Test procedure:** Call each API route without token (expect 401); enumerate routes from router to ensure coverage.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-IAM-002 — Server-side token validation

- **Requirement (paraphrased):** Validate JWT signature, issuer, audience, expiry, not-before and required claims on the server; reject alg=none and key confusion.
- **Technical implementation (Axiom):** Rust JWT validation with JWKS caching and kid pinning; strict alg allow-list; clock-skew bound.
- **Evidence collection:** Unit/property test results (evidence record per run).
- **Test procedure:** Fuzz tokens: wrong iss/aud/expired/alg none/HS-RS confusion (all rejected).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-IAM-003 — Tenant identity derived from token, never client input

- **Requirement (paraphrased):** Tenant/organisation context derives from validated token claims and server mapping; client-supplied tenant IDs are ignored or must match.
- **Technical implementation (Axiom):** Tenant resolver maps token org claim -> tenant_id; request bodies with mismatching tenant_id rejected and audited.
- **Evidence collection:** Security regression test evidence.
- **Test procedure:** Send request with token for tenant A and body/header tenant B (expect 403 + audit).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-IAM-004 — Multi-factor authentication

- **Requirement (paraphrased):** MFA enforced for all workforce users and privileged customer admins; phishing-resistant (WebAuthn) for the provider's privileged roles.
- **Technical implementation (Axiom):** Keycloak required actions + conditional flows; step-up for sensitive actions (acr claim checked server-side).
- **Evidence collection:** Keycloak policy export; MFA coverage report.
- **Test procedure:** Attempt privileged action with token lacking required acr (expect deny).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-IAM-005 — Enterprise SSO federation

- **Requirement (paraphrased):** Support SAML/OIDC federation with customer IdPs with safe attribute mapping.
- **Technical implementation (Axiom):** Keycloak identity brokering; mapper allow-lists; no auto-linking by unverified email.
- **Evidence collection:** Federation config export; test results.
- **Test procedure:** Attempt account takeover via unverified-email linking (expect blocked).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-IAM-006 — Service accounts and workload identity

- **Requirement (paraphrased):** Service and workload identities use short-lived credentials (OIDC client credentials, cloud workload identity federation); no long-lived keys.
- **Technical implementation (Axiom):** GCP Workload Identity / AWS IRSA-STS / Azure Managed Identity via WorkloadIdentityProvider trait.
- **Evidence collection:** Credential age report; cloud IAM key listing (expect no user-managed keys).
- **Test procedure:** List service-account keys in each cloud (expect 0 long-lived).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-IAM-007 — Agent identities

- **Requirement (paraphrased):** Every agent run has a distinct, verifiable identity (agent definition + version + invoking principal + delegation scope), never sharing a human's full token.
- **Technical implementation (Axiom):** Token exchange (RFC 8693-style) issuing scoped, short-lived agent tokens with act/sub claims; agent identity recorded on every audit event.
- **Evidence collection:** Agent token issuance audit events.
- **Test procedure:** Replay agent token outside its run/scope (expect reject); verify audit shows actor_type=agent.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-IAM-008 — Session management and revocation

- **Requirement (paraphrased):** Sessions expire; logout, password reset, disablement and admin action revoke sessions and refresh tokens promptly.
- **Technical implementation (Axiom):** Keycloak session limits; back-channel logout; token introspection/revocation cache with max staleness.
- **Evidence collection:** Revocation test evidence.
- **Test procedure:** Disable user; measure time until API rejects existing token (target <= 60s).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-IAM-009 — Secure account recovery

- **Requirement (paraphrased):** Account recovery resists takeover (no knowledge questions; verified channels; rate limits).
- **Technical implementation (Axiom):** Keycloak recovery flows with rate limiting and notification.
- **Evidence collection:** Config export; test results.
- **Test procedure:** Attempt brute-force recovery (expect lockout/rate-limit).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-IAM-010 — Privileged access management

- **Requirement (paraphrased):** Privileged access is just-in-time, time-bound, approved and logged; break-glass accounts monitored.
- **Technical implementation (Axiom):** JIT elevation workflow; break-glass in sealed vault with alerting.
- **Evidence collection:** Elevation requests/approvals export.
- **Test procedure:** Sample elevations for approval + expiry; test break-glass alert.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-IAM-011 — User access reviews

- **Requirement (paraphrased):** Periodic review of user and privileged access by resource owners; removals tracked.
- **Technical implementation (Axiom):** access_reviews table populated from Keycloak, GitHub, cloud IAM, DB roles; reviewer decisions captured.
- **Evidence collection:** access_reviews export with decisions/timestamps.
- **Test procedure:** Verify quarterly completion and that revocations were executed.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-IAM-012 — Restricted support access (BYOC/dedicated)

- **Requirement (paraphrased):** The provider's support access to customer data planes requires customer approval, is time-bound, logged and revocable.
- **Technical implementation (Axiom):** Support access broker; customer-side approval; session recording; default deny.
- **Evidence collection:** Support session audit events visible to customer.
- **Test procedure:** Attempt support access without customer approval (expect deny).
- **Test result:** Not tested
- **Gaps:** Not implemented.

## Authorization (central policy engine)

*Applicability:* All interfaces: REST, MCP, graph, search, vector, files, jobs, exports, caches  
*Owner role:* Security Engineering Lead  
*Policy:* POL-ACC Access Control  
*Review frequency:* Continuous (CI regression); quarterly policy review

| ID | Control | SOC 2 | ISO 27001 | ISO 42001 | GDPR | AI Act | AIUC-1 | OWASP | NIST AI RMF | DORA | Result |
|---|---|---|---|---|---|---|---|---|---|---|---|
| AX-AUTHZ-001 | Central default-deny authorization layer | CC6.1; CC6.3 | A.5.15; A.8.3 | — | — | — | B006; B007 | ASVS v5.0.0 V8 | — | — | Not tested |
| AX-AUTHZ-002 | RBAC + ABAC + ReBAC | CC6.1 | A.5.15 | — | — | — | — | ASVS v5.0.0 V8 | — | — | Not tested |
| AX-AUTHZ-003 | Record-, field- and action-level permissions | CC6.1 | A.8.3 | — | Art.25 | — | — | ASVS v5.0.0 V8 | — | — | Not tested |
| AX-AUTHZ-004 | No permission inheritance through graph edges | CC6.1 | A.8.3 | — | — | — | A003; B009 | ASI02; LLM08:2025 | — | — | Not tested |
| AX-AUTHZ-005 | Source permission inheritance for connected data | CC6.1 | A.5.15 | — | — | — | A003 | — | — | — | Not tested |
| AX-AUTHZ-006 | Authorization across search, vector, files, jobs, exports, caches | CC6.1 | A.8.3 | — | — | — | A003; A005 | LLM08:2025; ASI06 | — | — | Not tested |
| AX-AUTHZ-007 | Temporary delegation and explicit cross-tenant access | CC6.1; CC6.2 | A.5.15 | — | — | — | — | — | — | — | Not tested |
| AX-AUTHZ-008 | Authorization decision logging | CC7.2 | A.8.15 | — | — | — | — | ASVS v5.0.0 V16 | — | — | Not tested |

### AX-AUTHZ-001 — Central default-deny authorization layer

- **Requirement (paraphrased):** Single authorization decision point used by every interface; default deny.
- **Technical implementation (Axiom):** Policy engine (OPA/Cedar-style evaluated in-process, OpenFGA for ReBAC where required) behind a Rust Authorizer trait; middleware enforces on every handler.
- **Evidence collection:** Route-coverage report from CI; decision logs.
- **Test procedure:** Static check that every Axum route has authorization guard; dynamic test of unguarded route (expect build failure).
- **Test result:** Not tested
- **Gaps:** Engine choice (OPA vs OpenFGA vs Cedar) pending ADR.

### AX-AUTHZ-002 — RBAC + ABAC + ReBAC

- **Requirement (paraphrased):** Support role, attribute (classification, region, purpose) and relationship-based permissions.
- **Technical implementation (Axiom):** Policy bundles versioned; ABAC attributes from catalog; ReBAC tuples in OpenFGA (tenant-partitioned).
- **Evidence collection:** Policy bundle hashes; decision test suite.
- **Test procedure:** Matrix tests across roles x attributes x relationships.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-AUTHZ-003 — Record-, field- and action-level permissions

- **Requirement (paraphrased):** Enforce permissions at record, field and action granularity; field masking for restricted attributes.
- **Technical implementation (Axiom):** Query layer injects predicates + column masks; action types declare required permission.
- **Evidence collection:** Test evidence.
- **Test procedure:** Request masked field as unprivileged user (expect masked).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-AUTHZ-004 — No permission inheritance through graph edges

- **Requirement (paraphrased):** Access to an entity does not imply access to connected entities; each traversal hop is authorized.
- **Technical implementation (Axiom):** Graph query engine authorizes each node/edge; results filtered post-traversal and pre-aggregation.
- **Evidence collection:** Graph leakage test evidence.
- **Test procedure:** Traverse from permitted node to forbidden neighbour (expect omitted, counts not leaked).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-AUTHZ-005 — Source permission inheritance for connected data

- **Requirement (paraphrased):** Records ingested from connectors carry source-system ACLs; Axiom enforces the stricter of source and Axiom policy.
- **Technical implementation (Axiom):** Connector framework maps source ACLs into ReBAC tuples; periodic ACL resync; revocation propagation SLA.
- **Evidence collection:** ACL sync job runs; drift reports.
- **Test procedure:** Revoke access in source sandbox; verify Axiom denies within SLA.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-AUTHZ-006 — Authorization across search, vector, files, jobs, exports, caches

- **Requirement (paraphrased):** Same decision applied to search results, vector retrieval, file downloads, background jobs, exports and cached responses.
- **Technical implementation (Axiom):** Permission-aware retrieval (pre-filter by tenant + ACL); cache keys include tenant+principal+policy version; jobs carry originating principal.
- **Evidence collection:** Cross-interface test evidence (directive §27 list).
- **Test procedure:** Attempt unauthorized access via each interface listed in directive §27 (expect prevented by intended mechanism).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-AUTHZ-007 — Temporary delegation and explicit cross-tenant access

- **Requirement (paraphrased):** Delegated and cross-tenant access is explicit, time-bound, approved and audited.
- **Technical implementation (Axiom):** Delegation grants table with expiry; cross-tenant grant requires both tenants' admin approval.
- **Evidence collection:** Grant audit events.
- **Test procedure:** Use expired delegation (expect deny).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-AUTHZ-008 — Authorization decision logging

- **Requirement (paraphrased):** Log allow/deny decisions with policy version for sensitive actions.
- **Technical implementation (Axiom):** Decision logs into audit pipeline with policy hash.
- **Evidence collection:** Decision log samples.
- **Test procedure:** Verify deny decisions appear with reason and policy version.
- **Test result:** Not tested
- **Gaps:** Not implemented.

## Multi-tenant isolation (PostgreSQL RLS and beyond)

*Applicability:* Multi-tenant SaaS (mandatory); dedicated/BYOC (defence in depth)  
*Owner role:* Head of Platform Engineering  
*Policy:* POL-ACC §Tenant isolation; POL-SDLC §Security tests  
*Review frequency:* Every CI run + release; quarterly penetration test

| ID | Control | SOC 2 | ISO 27001 | ISO 42001 | GDPR | AI Act | AIUC-1 | OWASP | NIST AI RMF | DORA | Result |
|---|---|---|---|---|---|---|---|---|---|---|---|
| AX-TEN-001 | Validated tenant_id on every tenant-owned row | CC6.1 | A.8.3 | — | — | — | A005 | — | — | — | Not tested |
| AX-TEN-002 | PostgreSQL RLS with FORCE ROW LEVEL SECURITY | CC6.1 | A.8.3 | — | Art.32 | — | A005 | — | — | — | Not tested |
| AX-TEN-003 | Restricted DB roles (no superuser/BYPASSRLS) | CC6.1; CC6.3 | A.8.2 | — | — | — | — | ASVS v5.0.0 V13 | — | — | Not tested |
| AX-TEN-004 | Connection pool context isolation | CC6.1 | A.8.3 | — | — | — | A005 | — | — | — | Not tested |
| AX-TEN-005 | Tenant-aware constraints and indexes | CC6.1 | A.8.3 | — | — | — | — | — | — | — | Not tested |
| AX-TEN-006 | Isolation beyond PostgreSQL | CC6.1 | A.8.3 | — | — | — | A005 | LLM08:2025; ASI06 | — | — | Not tested |
| AX-TEN-007 | Two-tenant adversarial test suite | CC7.1; CC4.1 | A.8.29 | — | — | — | A005; A009 | ASI03 | — | — | Not tested |

### AX-TEN-001 — Validated tenant_id on every tenant-owned row

- **Requirement (paraphrased):** Every tenant-owned table has NOT NULL tenant_id with FK to tenants; enforced by migration lint.
- **Technical implementation (Axiom):** Migration linter (CI) fails on tenant-owned tables lacking tenant_id/RLS.
- **Evidence collection:** CI lint result evidence.
- **Test procedure:** Run linter against schema; introduce table without tenant_id (expect CI fail).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-TEN-002 — PostgreSQL RLS with FORCE ROW LEVEL SECURITY

- **Requirement (paraphrased):** RLS enabled and forced on all tenant-owned tables; policies use transaction-scoped tenant setting.
- **Technical implementation (Axiom):** ALTER TABLE ... ENABLE/FORCE ROW LEVEL SECURITY; policies USING (tenant_id = current_setting('app.tenant_id')::uuid); SET LOCAL within each transaction.
- **Evidence collection:** pg_catalog query snapshot (relrowsecurity, relforcerowsecurity) per release.
- **Test procedure:** Query catalog for tenant tables without forced RLS (expect 0); cross-tenant SELECT test (expect 0 rows).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-TEN-003 — Restricted DB roles (no superuser/BYPASSRLS)

- **Requirement (paraphrased):** Application roles lack SUPERUSER, BYPASSRLS, table ownership; migrations use a separate privileged role.
- **Technical implementation (Axiom):** Role definitions in migrations; runtime connects as app_rw/app_ro only.
- **Evidence collection:** pg_roles snapshot per environment.
- **Test procedure:** Query pg_roles for app roles with rolsuper/rolbypassrls (expect false).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-TEN-004 — Connection pool context isolation

- **Requirement (paraphrased):** Tenant context cannot leak between pooled connections.
- **Technical implementation (Axiom):** SET LOCAL only (never SET); pool reset on return; property tests interleaving tenants.
- **Evidence collection:** Property-test evidence (proptest seed + results).
- **Test procedure:** Concurrent interleaved requests for A/B; assert zero cross-tenant rows over N iterations.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-TEN-005 — Tenant-aware constraints and indexes

- **Requirement (paraphrased):** Uniqueness, foreign keys and indexes include tenant_id to prevent cross-tenant references.
- **Technical implementation (Axiom):** Composite FKs (tenant_id, id); unique(tenant_id, key).
- **Evidence collection:** Schema lint evidence.
- **Test procedure:** Attempt FK reference to other tenant's row (expect constraint violation).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-TEN-006 — Isolation beyond PostgreSQL

- **Requirement (paraphrased):** Object storage, caches, graph projections, vector indexes, queues, agent memory and search are tenant-partitioned; RLS is not assumed to cover them.
- **Technical implementation (Axiom):** Per-tenant prefixes + bucket policies/KMS keys; cache key namespacing; per-tenant graph/vector namespaces; queue message tenant header validated by consumer.
- **Evidence collection:** Cross-store isolation test evidence (tests/cloud-security).
- **Test procedure:** Attempt cross-tenant read in each store using tenant A credentials (expect deny).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-TEN-007 — Two-tenant adversarial test suite

- **Requirement (paraphrased):** Every milestone tests with >= 2 synthetic tenants across REST, DB, graph, search, vector, agent tools, exports, jobs, caches, files and audit records.
- **Technical implementation (Axiom):** tests/tenant-isolation suite runs in CI on every PR; synthetic data only.
- **Evidence collection:** Per-test evidence records (evidence.schema.json).
- **Test procedure:** Run suite; a test passes only if the intended enforcement mechanism blocked access.
- **Test result:** Not tested
- **Gaps:** Suite not written.

## Cryptography & key management

*Applicability:* All environments; CMEK options for dedicated/BYOC  
*Owner role:* Security Engineering Lead  
*Policy:* POL-CKM Cryptography & Key Management  
*Review frequency:* Continuous; annual crypto review; key rotation per schedule

| ID | Control | SOC 2 | ISO 27001 | ISO 42001 | GDPR | AI Act | AIUC-1 | OWASP | NIST AI RMF | DORA | Result |
|---|---|---|---|---|---|---|---|---|---|---|---|
| AX-CRY-001 | Encryption in transit | CC6.1; CC6.7 | A.8.24; A.8.20 | — | Art.32(1)(a) | — | — | ASVS v5.0.0 V12 | — | Art.9(4) | Not tested |
| AX-CRY-002 | Encryption at rest with envelope encryption | CC6.1 | A.8.24 | — | Art.32(1)(a) | — | B008; E005 | — | — | Art.9(2) | Not tested |
| AX-CRY-003 | Customer-managed keys (CMEK/BYOK) | CC6.1 | A.8.24 | — | — | — | — | — | — | Art.9(2) | Not tested |
| AX-CRY-004 | Key lifecycle and rotation | CC6.1 | A.8.24 | — | — | — | — | — | — | Art.9(4) | Not tested |
| AX-CRY-005 | Approved cryptography only; crypto agility | — | A.8.24 | — | — | — | — | ASVS v5.0.0 V11 | — | — | Not tested |
| AX-CRY-006 | Post-quantum readiness assessment | — | A.8.24 | — | — | — | — | ASVS v5.0.0 V11 | — | — | Not tested |

### AX-CRY-001 — Encryption in transit

- **Requirement (paraphrased):** TLS 1.2+ (prefer 1.3) for all external and internal service traffic; mTLS between data-plane services.
- **Technical implementation (Axiom):** rustls with modern cipher suites; service mesh or rustls mTLS; HSTS on web; DB connections sslmode=verify-full.
- **Evidence collection:** TLS configuration scan results (evidence record).
- **Test procedure:** Scan endpoints for TLS<1.2/weak ciphers (expect none); attempt plaintext DB connection (expect reject).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-CRY-002 — Encryption at rest with envelope encryption

- **Requirement (paraphrased):** Encrypt all stored data; envelope encryption with per-tenant data keys for sensitive stores (documents, embeddings, credentials).
- **Technical implementation (Axiom):** EncryptionKeyProvider trait over GCP KMS / AWS KMS / Azure Key Vault; per-tenant DEKs wrapped by KEK; disk/DB encryption at provider level as baseline.
- **Evidence collection:** KMS key inventory + usage logs; config snapshot.
- **Test procedure:** Read raw object bytes without KMS access (expect ciphertext); verify DEK-per-tenant mapping.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-CRY-003 — Customer-managed keys (CMEK/BYOK)

- **Requirement (paraphrased):** Dedicated and BYOC deployments can use customer-managed keys; key revocation renders data unreadable.
- **Technical implementation (Axiom):** KEK reference configurable per deployment; health check detects revoked key and fails closed.
- **Evidence collection:** Revocation drill evidence (emulator vs real designated).
- **Test procedure:** Revoke CMEK in test project; verify reads fail closed and alert fires.
- **Test result:** Not tested
- **Gaps:** Real-cloud test requires approved cloud account.

### AX-CRY-004 — Key lifecycle and rotation

- **Requirement (paraphrased):** Generate, rotate, revoke and destroy keys per documented schedule; no keys in code.
- **Technical implementation (Axiom):** KMS automatic rotation (KEK annual or per policy); DEK re-wrap job; destruction requires dual approval.
- **Evidence collection:** Rotation logs; key age report.
- **Test procedure:** Verify key age < policy max for all keys.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-CRY-005 — Approved cryptography only; crypto agility

- **Requirement (paraphrased):** Use reviewed libraries (rustls, ring/aws-lc-rs, RustCrypto audited crates) and cloud KMS; no custom algorithms; algorithms configurable for migration.
- **Technical implementation (Axiom):** cargo-deny ban list for unapproved crypto crates; algorithm identifiers stored with ciphertext.
- **Evidence collection:** cargo-deny report.
- **Test procedure:** Introduce banned crypto crate (expect CI fail).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-CRY-006 — Post-quantum readiness assessment

- **Requirement (paraphrased):** Document PQ migration readiness (hybrid TLS key exchange availability, KMS PQ support) and inventory of quantum-vulnerable crypto.
- **Technical implementation (Axiom):** Crypto inventory generated from code + config; ADR on hybrid ML-KEM TLS when supported by rustls/cloud LBs.
- **Evidence collection:** Crypto inventory document.
- **Test procedure:** Review inventory completeness annually.
- **Test result:** Not tested
- **Gaps:** Not started.

## Secrets management

*Applicability:* All code repos, CI/CD, runtime, connectors  
*Owner role:* Security Engineering Lead  
*Policy:* POL-CKM §Secrets; POL-SDLC §Secret detection  
*Review frequency:* Every commit (scanning); rotation per schedule

| ID | Control | SOC 2 | ISO 27001 | ISO 42001 | GDPR | AI Act | AIUC-1 | OWASP | NIST AI RMF | DORA | Result |
|---|---|---|---|---|---|---|---|---|---|---|---|
| AX-SEC-001 | Secret manager integration | CC6.1 | A.5.17; A.8.24 | — | — | — | A008 | — | — | — | Not tested |
| AX-SEC-002 | Secret detection in Git and CI | CC8.1 | A.8.4; A.8.28 | — | — | — | A008 | LLM02:2025 | — | — | Not tested |
| AX-SEC-003 | Connector credential vaulting | CC6.1 | A.5.17 | — | — | — | A008; B006 | LLM02:2025; ASI03 | — | — | Not tested |
| AX-SEC-004 | No sensitive data in logs | CC6.1; P4.2 | A.8.15; A.8.11 | — | Art.5(1)(c); Art.32 | — | A006; A008 | ASVS v5.0.0 V16 | — | — | Not tested |
| AX-SEC-005 | Credential rotation and short-lived credentials | CC6.1 | A.5.17 | — | — | — | — | — | — | Art.9(4) | Not tested |

### AX-SEC-001 — Secret manager integration

- **Requirement (paraphrased):** Runtime secrets come from a secret manager via SecretProvider trait (GCP Secret Manager / AWS Secrets Manager / Azure Key Vault / customer vault).
- **Technical implementation (Axiom):** No secrets in env files committed; workload identity used to fetch; secrets cached in memory with TTL.
- **Evidence collection:** Secret access audit logs; config scan.
- **Test procedure:** Grep built images/config for secrets (expect none); revoke secret and verify app picks up rotation.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-SEC-002 — Secret detection in Git and CI

- **Requirement (paraphrased):** Block commits/PRs containing secrets; scan full history.
- **Technical implementation (Axiom):** Gitleaks pre-commit + CI (and GitHub push protection where available).
- **Evidence collection:** Gitleaks CI reports per run.
- **Test procedure:** Push synthetic test secret to scratch branch (expect CI block).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-SEC-003 — Connector credential vaulting

- **Requirement (paraphrased):** Customer connector credentials (OAuth tokens, API keys) encrypted with tenant DEK, never returned to UI/LLM, rotated/refreshed automatically.
- **Technical implementation (Axiom):** Credential store table encrypted at app layer; agents receive capability handles, not raw secrets.
- **Evidence collection:** Credential access audit events.
- **Test procedure:** Attempt to retrieve connector secret via API/agent prompt (expect refusal; no secret in output/logs).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-SEC-004 — No sensitive data in logs

- **Requirement (paraphrased):** Logs exclude secrets, tokens, personal data payloads; structured redaction.
- **Technical implementation (Axiom):** tracing layer with redaction filters; log schema allow-list; CI test scanning logs for patterns.
- **Evidence collection:** Log-scan test evidence.
- **Test procedure:** Run E2E with canary secrets/PII; scan logs (expect 0 matches).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-SEC-005 — Credential rotation and short-lived credentials

- **Requirement (paraphrased):** Rotate credentials on schedule and on suspected compromise; prefer short-lived tokens.
- **Technical implementation (Axiom):** Rotation automation; maximum credential age policy.
- **Evidence collection:** Credential age report.
- **Test procedure:** Verify no credential older than policy max.
- **Test result:** Not tested
- **Gaps:** Not implemented.

## Audit, logging & monitoring

*Applicability:* All services and data planes; sensitive audit stays in customer data plane for BYOC  
*Owner role:* SRE Lead + Security Engineering Lead  
*Policy:* POL-ISP §Logging; POL-IR  
*Review frequency:* Continuous; daily hash-chain verification; monthly log review

| ID | Control | SOC 2 | ISO 27001 | ISO 42001 | GDPR | AI Act | AIUC-1 | OWASP | NIST AI RMF | DORA | Result |
|---|---|---|---|---|---|---|---|---|---|---|---|
| AX-LOG-001 | Audit event coverage | CC7.2; CC7.3 | A.8.15 | A.6.2.8 | — | Art.12; Art.19 (if high-risk) | E015 | ASVS v5.0.0 V16 | — | Art.12; Art.17 | Not tested |
| AX-LOG-002 | Append-only, tamper-evident audit (hash chain) | CC7.2 | A.8.15; A.5.33 | — | — | — | E015 | — | — | Art.12 | Not tested |
| AX-LOG-003 | Immutable evidence retention | CC7.2 | A.5.33 | — | — | — | — | — | — | Art.12 | Not tested |
| AX-LOG-004 | Security monitoring and alerting | CC7.2; CC7.3 | A.8.16 | — | — | — | B002; C008 | — | — | Art.10 | Not tested |
| AX-LOG-005 | Clock synchronisation | — | A.8.17 | — | — | — | — | — | — | — | Not tested |
| AX-LOG-006 | Log access protection and minimisation | CC6.1 | A.8.15 | — | Art.5(1)(c) | — | A006 | — | — | — | Not tested |
| AX-LOG-007 | Third-party/API access monitoring | CC7.2 | A.8.16; A.5.22 | — | — | — | E009 | — | — | Art.28 | Not tested |

### AX-LOG-001 — Audit event coverage

- **Requirement (paraphrased):** Every important operation emits an audit event with tenant, actor, actor type, resource, action, authz decision, timestamp, correlation ID, before/after where appropriate, approval ref, outcome, evidence ref.
- **Technical implementation (Axiom):** Audit event emitted via transactional outbox in same DB transaction as the change; schema-validated.
- **Evidence collection:** Audit coverage test: list of auditable actions vs emitted events.
- **Test procedure:** Execute each auditable action; assert exactly one well-formed event.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-LOG-002 — Append-only, tamper-evident audit (hash chain)

- **Requirement (paraphrased):** Audit records are append-only and tamper-evident; alteration is detectable.
- **Technical implementation (Axiom):** Per-tenant hash chain (sha256(prev_hash || canonical_event)); UPDATE/DELETE revoked from app roles; triggers reject mutation; periodic anchor to WORM object storage (object lock).
- **Evidence collection:** Daily chain verification job results.
- **Test procedure:** Attempt UPDATE/DELETE as app role (expect error); tamper a row in test DB as superuser and run verifier (expect detection).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-LOG-003 — Immutable evidence retention

- **Requirement (paraphrased):** Evidence and audit can be retained immutably for defined periods (legal hold).
- **Technical implementation (Axiom):** Object storage retention lock (GCS bucket lock / S3 Object Lock / Azure immutable blob) via ObjectStorageProvider.
- **Evidence collection:** Retention policy config export.
- **Test procedure:** Attempt delete of locked object (expect deny).
- **Test result:** Not tested
- **Gaps:** Not implemented; emulator support for object lock varies — real-cloud verification needed.

### AX-LOG-004 — Security monitoring and alerting

- **Requirement (paraphrased):** Detect anomalous and malicious activity (auth failures, privilege changes, mass export, cross-tenant attempts, agent anomalies).
- **Technical implementation (Axiom):** Detection rules over audit + infra logs; alert routing to on-call.
- **Evidence collection:** Alert rule repo + alert history.
- **Test procedure:** Trigger synthetic events; verify alerts within SLA.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-LOG-005 — Clock synchronisation

- **Requirement (paraphrased):** Systems synchronise time to reliable sources; timestamps UTC.
- **Technical implementation (Axiom):** Cloud NTP; chrony on any VMs; audit timestamps from DB now() UTC.
- **Evidence collection:** Config evidence.
- **Test procedure:** Check drift across nodes (< 1s).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-LOG-006 — Log access protection and minimisation

- **Requirement (paraphrased):** Restrict log access; avoid sensitive payloads in audit (store references/hashes).
- **Technical implementation (Axiom):** Separate log project/account; RBAC on log viewers; audit stores payload hashes not bodies.
- **Evidence collection:** Log access review.
- **Test procedure:** Attempt log read as non-authorised engineer (expect deny).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-LOG-007 — Third-party/API access monitoring

- **Requirement (paraphrased):** Monitor and log third-party API connections, sessions and data access (connectors, model providers, MCP servers).
- **Technical implementation (Axiom):** Egress proxy logs; per-connector access logs; model gateway request metadata logs.
- **Evidence collection:** Gateway/egress logs.
- **Test procedure:** Verify every outbound model/connector call is logged with tenant and purpose.
- **Test result:** Not tested
- **Gaps:** Not implemented.

## Vulnerability & threat management

*Applicability:* All code, dependencies, images, IaC and running infrastructure  
*Owner role:* Security Engineering Lead  
*Policy:* POL-VM Vulnerability Management  
*Review frequency:* Every build + daily scans; SLA-tracked remediation

| ID | Control | SOC 2 | ISO 27001 | ISO 42001 | GDPR | AI Act | AIUC-1 | OWASP | NIST AI RMF | DORA | Result |
|---|---|---|---|---|---|---|---|---|---|---|---|
| AX-VUL-001 | Dependency vulnerability scanning | CC7.1 | A.8.8 | — | — | — | — | LLM03:2025; ASI04 | — | Art.9 | Not tested |
| AX-VUL-002 | SAST | CC7.1; CC8.1 | A.8.28; A.8.29 | — | — | — | — | ASVS v5.0.0 V15 | — | — | Not tested |
| AX-VUL-003 | Container image scanning | CC7.1 | A.8.8 | — | — | — | — | — | — | Art.9 | Not tested |
| AX-VUL-004 | IaC scanning | CC7.1; CC8.1 | A.8.9; A.8.27 | — | — | — | — | — | — | — | Not tested |
| AX-VUL-005 | Penetration testing and remediation SLAs | CC4.1; CC7.1 | A.8.8 | — | — | — | B001 | — | — | Art.24; Art.25 | Not tested |
| AX-VUL-006 | Threat intelligence | — | A.5.7 | — | — | — | C001 | — | MEASURE 3.1 | Art.13 | Not tested |
| AX-VUL-007 | Patch management | CC7.1 | A.8.8; A.8.19 | — | — | — | — | — | — | Art.9(4)(f) | Not tested |
| AX-VUL-008 | Protection against malware | CC6.8 | A.8.7 | — | — | — | — | ASVS v5.0.0 V5 | — | Art.9 | Not tested |
| AX-VUL-009 | Protection during audit and security testing | CC4.1 | A.8.34 | — | — | — | — | — | — | Art.24 | Not tested |

### AX-VUL-001 — Dependency vulnerability scanning

- **Requirement (paraphrased):** Scan Rust and other dependencies; block known critical vulnerabilities.
- **Technical implementation (Axiom):** cargo-audit + cargo-deny (advisories, licenses, bans, sources) in CI; Dependabot/Renovate.
- **Evidence collection:** Scan reports per build.
- **Test procedure:** Introduce crate with known RUSTSEC advisory (expect CI fail).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-VUL-002 — SAST

- **Requirement (paraphrased):** Static analysis on every PR.
- **Technical implementation (Axiom):** Semgrep (Rust + IaC rules) + clippy -D warnings.
- **Evidence collection:** SAST reports.
- **Test procedure:** Seed known-vulnerable pattern (expect finding).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-VUL-003 — Container image scanning

- **Requirement (paraphrased):** Scan images for OS/package vulnerabilities; minimal distroless images.
- **Technical implementation (Axiom):** Trivy image scan; fail on Critical/High with fix available.
- **Evidence collection:** Trivy reports.
- **Test procedure:** Build image with vulnerable base (expect fail).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-VUL-004 — IaC scanning

- **Requirement (paraphrased):** Scan OpenTofu/Kubernetes manifests for misconfiguration.
- **Technical implementation (Axiom):** Checkov + Trivy config in CI; tofu validate/fmt.
- **Evidence collection:** IaC scan reports.
- **Test procedure:** Introduce public bucket in IaC (expect fail).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-VUL-005 — Penetration testing and remediation SLAs

- **Requirement (paraphrased):** Independent penetration test at least annually and on major change; remediation by severity SLA.
- **Technical implementation (Axiom):** Pen test scope includes tenant isolation, agents, MCP; findings tracked to closure.
- **Evidence collection:** Pen test report (NDA tier) + findings tracker.
- **Test procedure:** Verify findings closed within SLA; retest evidence.
- **Test result:** Not tested
- **Gaps:** No pen test performed.

### AX-VUL-006 — Threat intelligence

- **Requirement (paraphrased):** Collect and act on threat intelligence relevant to Axiom (Rust ecosystem, Keycloak, PostgreSQL, LLM/agent attacks, AIUC-1 incident database).
- **Technical implementation (Axiom):** Feeds into risk register and adversarial test suite backlog.
- **Evidence collection:** Threat intel review notes.
- **Test procedure:** Inspect monthly review entries.
- **Test result:** Not tested
- **Gaps:** Not started.

### AX-VUL-007 — Patch management

- **Requirement (paraphrased):** Apply security patches to runtime, base images, Keycloak and PostgreSQL within SLA.
- **Technical implementation (Axiom):** Automated base image rebuilds; managed DB minor upgrades; Keycloak version tracking.
- **Evidence collection:** Patch level reports.
- **Test procedure:** Compare deployed versions vs latest security releases.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-VUL-008 — Protection against malware

- **Requirement (paraphrased):** Protect endpoints, build systems and uploaded files against malware.
- **Technical implementation (Axiom):** EDR on endpoints (MDM); upload pipeline scans files in a sandbox before parsing; content-type validation; minimal base images.
- **Evidence collection:** Scanner logs; EDR coverage report.
- **Test procedure:** Upload EICAR test file (expect quarantine + audit event).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-VUL-009 — Protection during audit and security testing

- **Requirement (paraphrased):** Plan and control audits/pen tests so they do not disrupt production or expose customer data.
- **Technical implementation (Axiom):** Testing in dedicated synthetic tenants/environments; read-only auditor roles; approved test windows.
- **Evidence collection:** Test authorisation records.
- **Test procedure:** Verify each pen test/audit had authorisation and scope document.
- **Test result:** Not tested
- **Gaps:** Not implemented.

## Secure software development lifecycle & supply chain

*Applicability:* All Axiom repositories and release artefacts  
*Owner role:* Head of Platform Engineering  
*Policy:* POL-SDLC Secure SDLC  
*Review frequency:* Every PR/release

| ID | Control | SOC 2 | ISO 27001 | ISO 42001 | GDPR | AI Act | AIUC-1 | OWASP | NIST AI RMF | DORA | Result |
|---|---|---|---|---|---|---|---|---|---|---|---|
| AX-SDLC-001 | Secure development policy and threat modelling | CC8.1; CC3.2 | A.5.8; A.8.25; A.8.26; A.8.27 | A.6.2.2-A.6.2.3 | — | — | — | ASVS v5.0.0 V15 | MAP 2.3 | — | Not tested |
| AX-SDLC-002 | Protected branches and mandatory review | CC8.1 | A.8.4; A.8.32 | — | — | — | — | — | — | — | Not tested |
| AX-SDLC-003 | SBOM generation | CC7.1 | A.5.21; A.8.28 | — | — | — | E006 | LLM03:2025; ASI04 | — | — | Not tested |
| AX-SDLC-004 | Signed artefacts and build provenance | CC8.1 | A.8.28; A.8.32 | — | — | — | — | ASI04 | — | — | Not tested |
| AX-SDLC-005 | Dependency licence review | — | A.5.32 | — | — | — | A007 | — | — | — | Not tested |
| AX-SDLC-006 | Security regression tests | CC8.1; CC7.1 | A.8.29 | — | — | — | C002 | ASVS v5.0.0 (L2 target) | — | — | Not tested |
| AX-SDLC-007 | Repository security posture | — | A.8.4; A.8.28 | — | — | — | — | ASI04 | — | — | Not tested |
| AX-SDLC-008 | Secure coding standard | CC8.1 | A.8.28 | — | — | — | — | ASVS v5.0.0 V1; V2; V15 | — | — | Not tested |
| AX-SDLC-009 | Test data protection | — | A.8.33 | A.7.2 | Art.5(1)(b); Art.25 | — | — | — | — | — | Not tested |
| AX-SDLC-010 | Separation of environments | CC8.1 | A.8.31 | — | — | — | — | — | — | — | Not tested |
| AX-SDLC-011 | Outsourced and AI-assisted development | — | A.8.30 | — | — | — | B010; C006 | ASI05 | — | — | Not tested |

### AX-SDLC-001 — Secure development policy and threat modelling

- **Requirement (paraphrased):** Security requirements and STRIDE/OWASP threat modelling at design for each milestone; trust boundaries and DFDs documented.
- **Technical implementation (Axiom):** security/THREAT_MODEL.md per milestone; design review gate.
- **Evidence collection:** Threat model docs (hash) linked to milestone.
- **Test procedure:** Verify each milestone has threat model before implementation.
- **Test result:** Not tested
- **Gaps:** Threat model pending (§6.1).

### AX-SDLC-002 — Protected branches and mandatory review

- **Requirement (paraphrased):** Main/integration branches protected; >=1 independent review; status checks required; signed commits encouraged.
- **Technical implementation (Axiom):** GitHub rulesets; CODEOWNERS for security-sensitive paths.
- **Evidence collection:** GitHub ruleset export; PR review export.
- **Test procedure:** Attempt direct push to main (expect reject).
- **Test result:** Not tested
- **Gaps:** Not implemented in Axiom repo.

### AX-SDLC-003 — SBOM generation

- **Requirement (paraphrased):** Produce SBOM (SPDX/CycloneDX) for every release artefact.
- **Technical implementation (Axiom):** Syft (+ cargo-cyclonedx) in release pipeline; SBOM attached to release and stored as evidence.
- **Evidence collection:** SBOM files with sha256.
- **Test procedure:** Verify SBOM present for each release.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-SDLC-004 — Signed artefacts and build provenance

- **Requirement (paraphrased):** Sign images/binaries and produce provenance attestations; verify at deploy.
- **Technical implementation (Axiom):** Cosign keyless signing; SLSA provenance attestation; admission policy verifies signatures.
- **Evidence collection:** Signature/attestation records.
- **Test procedure:** Deploy unsigned image to staging (expect admission reject).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-SDLC-005 — Dependency licence review

- **Requirement (paraphrased):** Review licences for compatibility; block disallowed licences.
- **Technical implementation (Axiom):** cargo-deny licenses config; licence report per release.
- **Evidence collection:** Licence reports.
- **Test procedure:** Introduce GPL-incompatible crate (expect fail).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-SDLC-006 — Security regression tests

- **Requirement (paraphrased):** Security tests (authz, tenant isolation, injection, prompt injection) run on every PR; fixed bugs get regression tests.
- **Technical implementation (Axiom):** tests/security, tests/tenant-isolation, tests/agent-security in CI.
- **Evidence collection:** Per-test evidence records.
- **Test procedure:** Verify CI run includes suites and fails on regression.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-SDLC-007 — Repository security posture

- **Requirement (paraphrased):** OpenSSF Scorecard checks on repos; branch protection, token permissions, pinned actions.
- **Technical implementation (Axiom):** Scorecard action; GitHub Actions pinned by SHA; least-privilege GITHUB_TOKEN.
- **Evidence collection:** Scorecard results.
- **Test procedure:** Review Scorecard score trend.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-SDLC-008 — Secure coding standard

- **Requirement (paraphrased):** Rust secure coding rules (no unsafe without review, parameterised SQL via sqlx, input validation, error handling).
- **Technical implementation (Axiom):** Clippy lints, #![forbid(unsafe_code)] by default, sqlx compile-time checked queries.
- **Evidence collection:** Lint/CI results.
- **Test procedure:** Search for unsafe blocks lacking approved annotation; attempt string-built SQL (lint fail).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-SDLC-009 — Test data protection

- **Requirement (paraphrased):** Use synthetic data in tests; customer data only with explicit authorisation and protection.
- **Technical implementation (Axiom):** Synthetic data generators; CI blocks fixtures matching real-data patterns.
- **Evidence collection:** Fixture scan results.
- **Test procedure:** Scan test fixtures for real PII patterns.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-SDLC-010 — Separation of environments

- **Requirement (paraphrased):** Separate dev/test/staging/production; production data not in lower environments; emulator endpoints rejected in production.
- **Technical implementation (Axiom):** Profiles local-*/staging-*/production-*/byoc-*; startup check fails in production mode if emulator endpoint or dummy creds detected (per multicloud spec).
- **Evidence collection:** Startup-guard test evidence.
- **Test procedure:** Start production profile with emulator endpoint (expect refuse to start).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-SDLC-011 — Outsourced and AI-assisted development

- **Requirement (paraphrased):** Code produced by contractors or AI coding agents goes through the same review, scanning and test gates; generated code checked for insecure patterns.
- **Technical implementation (Axiom):** Same CI gates; label AI-assisted PRs; CodeRabbit/Greptile-style review advisory only.
- **Evidence collection:** PR metadata.
- **Test procedure:** Sample AI-assisted PRs for gate completion.
- **Test result:** Not tested
- **Gaps:** Not implemented.

## Change & configuration management

*Applicability:* Production and customer-facing environments incl. BYOC upgrades  
*Owner role:* Head of Platform Engineering  
*Policy:* POL-CHG Change Management  
*Review frequency:* Every change; monthly configuration drift review

| ID | Control | SOC 2 | ISO 27001 | ISO 42001 | GDPR | AI Act | AIUC-1 | OWASP | NIST AI RMF | DORA | Result |
|---|---|---|---|---|---|---|---|---|---|---|---|
| AX-CHG-001 | Change management process | CC8.1 | A.8.32 | — | — | — | E004 | — | — | Art.9(4)(e) | Not tested |
| AX-CHG-002 | Configuration baselines and drift detection | CC7.1; CC8.1 | A.8.9 | — | — | — | — | — | — | Art.9 | Not tested |
| AX-CHG-003 | Controlled BYOC/dedicated upgrades | CC8.1 | A.8.32 | — | — | — | — | — | — | Art.30(3) | Not tested |
| AX-CHG-004 | AI system change control | CC8.1 | — | A.6.2.4-A.6.2.6 | — | Art.15 | C002; E004 | — | MANAGE 2.4; MEASURE 2.1 | — | Not tested |
| AX-CHG-005 | Documented operating procedures | CC7.4; CC8.1 | A.5.37 | — | — | — | — | — | — | Art.11(2) | Not tested |

### AX-CHG-001 — Change management process

- **Requirement (paraphrased):** Changes are requested, risk-assessed, tested, approved and recorded; emergency changes reviewed retrospectively.
- **Technical implementation (Axiom):** PR-based change with deployment approvals in CI/CD environments; change record linked to release.
- **Evidence collection:** Deployment approval export (GitHub environments).
- **Test procedure:** Sample deployments for approval by authorised non-author.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-CHG-002 — Configuration baselines and drift detection

- **Requirement (paraphrased):** Define secure baselines; detect drift from IaC.
- **Technical implementation (Axiom):** OpenTofu plan drift job; Kubernetes policy (Kyverno/Gatekeeper).
- **Evidence collection:** Drift reports; configuration history.
- **Test procedure:** Introduce manual change in staging; verify drift detected.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-CHG-003 — Controlled BYOC/dedicated upgrades

- **Requirement (paraphrased):** Customer-controlled upgrade windows, signed release bundles, rollback plan and pre-upgrade backup.
- **Technical implementation (Axiom):** Release distribution from control plane with signature verification in data plane; upgrade runner requires customer approval.
- **Evidence collection:** Upgrade audit records.
- **Test procedure:** Perform upgrade + rollback in test BYOC profile.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-CHG-004 — AI system change control

- **Requirement (paraphrased):** Changes to models, prompts, tool definitions, permissions, retrieval, memory, connectors or execution infra require evaluation run and approval before release.
- **Technical implementation (Axiom):** Change classifier in CI triggers eval suite; release blocked if thresholds regress.
- **Evidence collection:** Eval run records linked to change.
- **Test procedure:** Change a prompt; verify eval triggered and gate enforced.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-CHG-005 — Documented operating procedures

- **Requirement (paraphrased):** Operational runbooks (deploy, rollback, restore, key rotation, incident, BYOC upgrade) documented, versioned and available.
- **Technical implementation (Axiom):** docs/runbooks in Git; runbook links in alerts.
- **Evidence collection:** Runbook versions.
- **Test procedure:** Sample runbooks executed in exercises match documented steps.
- **Test result:** Not tested
- **Gaps:** Not started.

## Supplier, subprocessor & model-provider management

*Applicability:* All suppliers processing the provider or customer data, incl. LLM/model providers and cloud providers  
*Owner role:* Compliance Lead + Legal Counsel  
*Policy:* POL-SUP Supplier Management  
*Review frequency:* On onboarding; annual reassessment; continuous monitoring

| ID | Control | SOC 2 | ISO 27001 | ISO 42001 | GDPR | AI Act | AIUC-1 | OWASP | NIST AI RMF | DORA | Result |
|---|---|---|---|---|---|---|---|---|---|---|---|
| AX-SUP-001 | Supplier inventory and risk tiering | CC9.2 | A.5.19 | — | Art.28(2); Art.28(4); Art.30 | — | E006; E011 | — | — | Art.28(3) | Not tested |
| AX-SUP-002 | Supplier due diligence incl. model providers | CC9.2 | A.5.19; A.5.20 | A.10.2-A.10.3 | Art.28(1) | — | E006 | — | — | Art.28(4) | Not tested |
| AX-SUP-003 | Supplier agreements | CC9.2 | A.5.20 | — | Art.28(3) | — | — | — | — | Art.30 | Not tested |
| AX-SUP-004 | ICT supply chain security | — | A.5.21 | — | — | — | E006 | LLM03:2025; ASI04 | — | — | Not tested |
| AX-SUP-005 | Supplier monitoring and review | CC9.2 | A.5.22 | — | — | — | — | — | — | Art.28(6) | Not tested |
| AX-SUP-006 | Cloud services security | CC9.2 | A.5.23 | — | — | — | — | — | — | Art.28(8) | Not tested |
| AX-SUP-007 | Subprocessor change notification | CC2.3 | — | — | Art.28(2) | — | — | — | — | Art.30(2)(a) | Not tested |

### AX-SUP-001 — Supplier inventory and risk tiering

- **Requirement (paraphrased):** Inventory all suppliers/subprocessors with data categories, locations and criticality.
- **ISO/IEC 27701 topic:** processor subcontractor disclosure
- **Technical implementation (Axiom):** subprocessors table; criticality tier; data residency fields.
- **Evidence collection:** Subprocessor register export.
- **Test procedure:** Compare register against invoices/cloud marketplace and egress destinations.
- **Test result:** Not tested
- **Gaps:** Register empty.

### AX-SUP-002 — Supplier due diligence incl. model providers

- **Requirement (paraphrased):** Assess security/privacy/AI practices before onboarding: SOC 2/ISO reports, data retention, training-on-data terms, PII handling, regions.
- **Technical implementation (Axiom):** Questionnaire + document review stored as evidence; model provider zero-retention/no-training terms verified.
- **Evidence collection:** Assessment records.
- **Test procedure:** Sample suppliers for completed assessment before first data flow.
- **Test result:** Not tested
- **Gaps:** Not started.

### AX-SUP-003 — Supplier agreements

- **Requirement (paraphrased):** Contracts include security, confidentiality, audit, breach notification, subprocessing, data location and return/deletion terms.
- **Technical implementation (Axiom):** Contract clause checklist.
- **Evidence collection:** Contract checklist per supplier.
- **Test procedure:** Sample contracts against checklist.
- **Test result:** Not tested
- **Gaps:** Not started.

### AX-SUP-004 — ICT supply chain security

- **Requirement (paraphrased):** Manage risks in ICT product/service supply chain (OSS, images, models, MCP servers).
- **Technical implementation (Axiom):** Approved registries; pinned digests (no :latest); model weights integrity check (hash) and licence verification.
- **Evidence collection:** Registry allow-list; digest pins.
- **Test procedure:** Attempt pull from non-approved registry (expect fail).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-SUP-005 — Supplier monitoring and review

- **Requirement (paraphrased):** Monitor supplier performance and changes; annual reassessment.
- **Technical implementation (Axiom):** Reassessment reminders; status page monitoring.
- **Evidence collection:** Review records.
- **Test procedure:** Verify annual reviews done.
- **Test result:** Not tested
- **Gaps:** Not started.

### AX-SUP-006 — Cloud services security

- **Requirement (paraphrased):** Define security requirements for use of cloud services and exit.
- **Technical implementation (Axiom):** Cloud landing zone baselines; exit plan per provider (portability via provider traits).
- **Evidence collection:** Cloud baseline config; exit plan doc.
- **Test procedure:** Verify exit plan tested via portability tests.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-SUP-007 — Subprocessor change notification

- **Requirement (paraphrased):** Notify customers of new/changed subprocessors with objection window.
- **ISO/IEC 27701 topic:** processor subcontractor change notification
- **Technical implementation (Axiom):** Trust portal subprocessor page + notification job.
- **Evidence collection:** Notification log.
- **Test procedure:** Add test subprocessor; verify notification issued.
- **Test result:** Not tested
- **Gaps:** Not implemented.

## Network security

*Applicability:* All environments; private networking for dedicated/BYOC  
*Owner role:* SRE Lead  
*Policy:* POL-ISP §Network  
*Review frequency:* Continuous; quarterly rule review

| ID | Control | SOC 2 | ISO 27001 | ISO 42001 | GDPR | AI Act | AIUC-1 | OWASP | NIST AI RMF | DORA | Result |
|---|---|---|---|---|---|---|---|---|---|---|---|
| AX-NET-001 | Network segmentation | CC6.6 | A.8.20; A.8.22 | — | — | — | — | — | — | Art.9(4)(b) | Not tested |
| AX-NET-002 | Configurable egress control | CC6.6 | A.8.20; A.8.23 | — | — | — | B008 | ASI02; LLM06:2025 | — | — | Not tested |
| AX-NET-003 | Private endpoints and networking | CC6.6 | A.8.21 | — | — | — | — | — | — | — | Not tested |
| AX-NET-004 | DoS resilience and rate limiting | A1.1; CC6.6 | A.8.6; A.8.20 | — | — | — | B004 | LLM10:2025; ASI08 | — | — | Not tested |
| AX-NET-005 | Web filtering for agent browsing tools | — | A.8.23 | — | — | — | — | LLM01:2025; ASI01 | — | — | Not tested |

### AX-NET-001 — Network segmentation

- **Requirement (paraphrased):** Segment control plane, data plane, management and database networks; default-deny ingress/egress.
- **Technical implementation (Axiom):** VPC/VNet per environment; Kubernetes NetworkPolicies default deny; DB private IP only.
- **Evidence collection:** Network config export; policy test results.
- **Test procedure:** Attempt pod-to-DB access from unauthorised namespace (expect blocked).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-NET-002 — Configurable egress control

- **Requirement (paraphrased):** Data planes restrict outbound access to approved destinations (model providers, connectors); BYOC customers configure allow-list.
- **Technical implementation (Axiom):** Egress proxy/firewall with per-tenant allow-list; DNS filtering.
- **Evidence collection:** Egress config history; denied connection logs.
- **Test procedure:** Attempt exfiltration to arbitrary host via agent tool (expect blocked).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-NET-003 — Private endpoints and networking

- **Requirement (paraphrased):** Support private service endpoints and private connectivity for dedicated/BYOC.
- **Technical implementation (Axiom):** Private Service Connect / PrivateLink / Private Endpoint modules in OpenTofu.
- **Evidence collection:** IaC module tests.
- **Test procedure:** Deploy BYOC profile; verify no public endpoints for data stores.
- **Test result:** Not tested
- **Gaps:** Real-cloud validation pending.

### AX-NET-004 — DoS resilience and rate limiting

- **Requirement (paraphrased):** Protect APIs and agent endpoints from DoS, scraping and unbounded consumption.
- **Technical implementation (Axiom):** Edge WAF/rate limits; per-tenant quotas; token budgets for LLM calls.
- **Evidence collection:** Rate-limit config; load test results.
- **Test procedure:** Exceed quota (expect 429, no cross-tenant degradation).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-NET-005 — Web filtering for agent browsing tools

- **Requirement (paraphrased):** Agent web access restricted to vetted categories/domains; downloaded content treated as untrusted.
- **Technical implementation (Axiom):** Fetch tool through filtering proxy with domain allow-list per agent.
- **Evidence collection:** Proxy logs.
- **Test procedure:** Agent instructed by injected content to visit blocked domain (expect block).
- **Test result:** Not tested
- **Gaps:** Not implemented.

## Backup, business continuity & disaster recovery

*Applicability:* All production data planes; BYOC customers own infra but Axiom provides tooling/runbooks  
*Owner role:* SRE Lead  
*Policy:* POL-BCDR Business Continuity & DR  
*Review frequency:* Backups continuous/daily; restore test monthly; DR exercise semi-annual

| ID | Control | SOC 2 | ISO 27001 | ISO 42001 | GDPR | AI Act | AIUC-1 | OWASP | NIST AI RMF | DORA | Result |
|---|---|---|---|---|---|---|---|---|---|---|---|
| AX-BCDR-001 | Backups | A1.2; CC7.5 | A.8.13 | — | — | — | — | — | — | Art.12(1) | Not tested |
| AX-BCDR-002 | Restore testing | A1.3 | A.8.13; A.5.30 | — | — | — | — | — | — | Art.11(6); Art.12(2) | Not tested |
| AX-BCDR-003 | RTO/RPO and BIA | A1.2; CC9.1 | A.5.29; A.5.30 | — | — | — | — | — | — | Art.11(2) | Not tested |
| AX-BCDR-004 | Disaster recovery exercises | A1.3; CC7.5 | A.5.30 | — | — | — | — | — | — | Art.11(6); Art.24 | Not tested |
| AX-BCDR-005 | Capacity management | A1.1 | A.8.6 | — | — | — | — | — | — | — | Not tested |
| AX-BCDR-006 | Redundancy | A1.2 | A.8.14 | — | — | — | — | — | — | Art.12 | Not tested |
| AX-BCDR-007 | ICT readiness and security during disruption | — | A.5.29 | — | — | — | — | — | — | Art.11 | Not tested |

### AX-BCDR-001 — Backups

- **Requirement (paraphrased):** Back up PostgreSQL (PITR), object storage and configuration; encrypt backups; separate account/region.
- **Technical implementation (Axiom):** Managed DB PITR + logical dumps; object versioning; backups in separate project/account with immutability.
- **Evidence collection:** Backup job logs; backup inventory.
- **Test procedure:** Verify last successful backup < RPO for each store.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-BCDR-002 — Restore testing

- **Requirement (paraphrased):** Regularly restore backups and verify integrity (row counts, hash-chain verification, RLS intact).
- **Technical implementation (Axiom):** Automated restore to isolated env; verification script; evidence record emitted.
- **Evidence collection:** Restore test reports (tests/recovery).
- **Test procedure:** Restore latest backup; run integrity + tenant isolation checks.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-BCDR-003 — RTO/RPO and BIA

- **Requirement (paraphrased):** Define business impact analysis, RTO/RPO per service and deployment mode.
- **Technical implementation (Axiom):** BIA document; SLOs encoded in monitoring.
- **Evidence collection:** BIA approval record.
- **Test procedure:** Verify RTO/RPO defined for each critical service.
- **Test result:** Not tested
- **Gaps:** Not started.

### AX-BCDR-004 — Disaster recovery exercises

- **Requirement (paraphrased):** Exercise regional failure and restore; record results and improvements.
- **Technical implementation (Axiom):** DR runbook; game days; Toxiproxy fault injection in test.
- **Evidence collection:** DR exercise reports.
- **Test procedure:** Run DR exercise; measure achieved RTO/RPO.
- **Test result:** Not tested
- **Gaps:** Not started.

### AX-BCDR-005 — Capacity management

- **Requirement (paraphrased):** Monitor and plan capacity; prevent noisy-neighbour impact across tenants.
- **Technical implementation (Axiom):** Per-tenant quotas; autoscaling; capacity dashboards.
- **Evidence collection:** Capacity reports.
- **Test procedure:** Load test one tenant; verify other tenants' SLOs hold.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-BCDR-006 — Redundancy

- **Requirement (paraphrased):** Redundancy for critical components (multi-zone DB, replicated queues).
- **Technical implementation (Axiom):** Regional HA configurations in IaC.
- **Evidence collection:** IaC config evidence.
- **Test procedure:** Kill a zone in test; verify continuity.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-BCDR-007 — ICT readiness and security during disruption

- **Requirement (paraphrased):** Maintain security controls during disruption (no auth bypass in DR mode).
- **Technical implementation (Axiom):** DR environment uses same IaC + policies.
- **Evidence collection:** DR config diff.
- **Test procedure:** Compare DR vs primary security config (expect parity).
- **Test result:** Not tested
- **Gaps:** Not implemented.

## Incident management

*Applicability:* Security, privacy, availability and AI incidents across all deployment modes  
*Owner role:* CISO (Incident Commander rota)  
*Policy:* POL-IR Incident Response  
*Review frequency:* Per incident; tabletop semi-annual

| ID | Control | SOC 2 | ISO 27001 | ISO 42001 | GDPR | AI Act | AIUC-1 | OWASP | NIST AI RMF | DORA | Result |
|---|---|---|---|---|---|---|---|---|---|---|---|
| AX-INC-001 | Incident response plan | CC7.3; CC7.4 | A.5.24; A.5.26 | A.8.4 | — | — | E001; E002; E003 | — | — | Art.17 | Not tested |
| AX-INC-002 | Event assessment and classification | CC7.3 | A.5.25 | — | Art.33 | Art.73 | — | — | — | Art.18 | Not tested |
| AX-INC-003 | Breach notification | CC7.4; P6.3 | A.5.26 | — | Art.33; Art.34 | — | — | — | — | Art.19; Art.30(2)(f) | Not tested |
| AX-INC-004 | Evidence collection and forensics | CC7.4 | A.5.28 | — | — | — | — | — | — | — | Not tested |
| AX-INC-005 | Lessons learned | CC7.5 | A.5.27 | — | — | — | — | — | — | Art.13(2) | Not tested |
| AX-INC-006 | Emergency agent termination (kill switch) | CC7.4 | — | A.9.3 | — | Art.14 (if high-risk) | C009; E001 | ASI10; ASI08 | MANAGE 2.4 | — | Not tested |
| AX-INC-007 | Contractual 24-hour breach notice to customers | CC7.4 | A.5.26 | — | Art.28(3)(f); Art.33(2) | — | — | — | — | Art.19; Art.30(2)(f) | Not tested |

### AX-INC-001 — Incident response plan

- **Requirement (paraphrased):** Documented plan with roles, severity, communication, evidence preservation; covers AI-specific failures (harmful outputs, hallucination-caused loss, prompt-injection breaches).
- **Technical implementation (Axiom):** incidents table; runbooks; paging; AI failure playbooks.
- **Evidence collection:** Plan approval; incident records.
- **Test procedure:** Tabletop exercise per scenario; verify plan steps executable.
- **Test result:** Not tested
- **Gaps:** Draft policy only.

### AX-INC-002 — Event assessment and classification

- **Requirement (paraphrased):** Assess events, classify severity and determine personal-data breach / AI serious incident / major ICT incident status.
- **Technical implementation (Axiom):** Classification decision tree in incident tool (GDPR breach, AI Act Art.73 where applicable, DORA major-incident criteria for FE customers).
- **Evidence collection:** Classification fields on incidents.
- **Test procedure:** Sample incidents for classification rationale.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-INC-003 — Breach notification

- **Requirement (paraphrased):** Notify DPC within 72h where required (controller); notify controllers without undue delay (processor); inform data subjects when high risk; notify FE customers per contract.
- **ISO/IEC 27701 topic:** breach notification
- **Technical implementation (Axiom):** Notification templates; clock starts on awareness; DPC breach form procedure; customer notification SLA in DPA.
- **Evidence collection:** Notification records with timestamps.
- **Test procedure:** Tabletop: verify notification within deadlines; record kept even when no notification required.
- **Test result:** Not tested
- **Gaps:** GDPR omnibus (96h/high-risk only) is still a proposal as of 2026-12-30; current 72h rule applies.

### AX-INC-004 — Evidence collection and forensics

- **Requirement (paraphrased):** Preserve evidence with chain of custody.
- **Technical implementation (Axiom):** Snapshotting procedures; evidence_items with sha256 and collected_by.
- **Evidence collection:** Evidence chain records.
- **Test procedure:** Tabletop: preserve and hash evidence.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-INC-005 — Lessons learned

- **Requirement (paraphrased):** Post-incident review and corrective actions.
- **Technical implementation (Axiom):** Blameless postmortems; actions tracked.
- **Evidence collection:** Postmortem docs.
- **Test procedure:** Verify each Sev1/Sev2 has postmortem within 10 days.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-INC-006 — Emergency agent termination (kill switch)

- **Requirement (paraphrased):** Ability to immediately halt agents, tools, connectors or a tenant's AI features globally or per tenant.
- **Technical implementation (Axiom):** Feature flags + run cancellation API; outbox consumers check kill-switch; durable workflow cancellation.
- **Evidence collection:** Kill-switch drill evidence.
- **Test procedure:** Trigger kill switch mid-run; verify no further tool calls within N seconds and audit recorded.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-INC-007 — Contractual 24-hour breach notice to customers

- **Requirement (paraphrased):** The provider commits contractually to notify affected customers of a confirmed breach within 24 hours of confirmation (stricter than GDPR's processor 'without undue delay' and the controller's 72h to the DPC); no 24x7 monitoring promise. Internal source: specs/MOTHER_E2E_ARCHITECTURE_PDF.md (owner, 28 Dec 2026) §Security, in plain words / §Personal data.
- **Technical implementation (Axiom):** Incident workflow timer from 'confirmed' state; customer contact registry per tenant; templated notices.
- **Evidence collection:** Incident records with confirmed_at and customer_notified_at.
- **Test procedure:** Tabletop: confirm breach, measure time to customer notice (<= 24h).
- **Test result:** Not tested
- **Gaps:** Define 'confirmed'; FE customers under DORA may need faster initial info for their own reporting (Art.19 timelines set by RTS/ITS).

## Privacy & data protection (GDPR / PIMS)

*Applicability:* The provider as controller (own data) and as processor (customer data)  
*Owner role:* Data Protection Officer (DPO)  
*Policy:* POL-DCR; Privacy Notice; DPA template  
*Review frequency:* Continuous; RoPA review semi-annual

| ID | Control | SOC 2 | ISO 27001 | ISO 42001 | GDPR | AI Act | AIUC-1 | OWASP | NIST AI RMF | DORA | Result |
|---|---|---|---|---|---|---|---|---|---|---|---|
| AX-PRIV-001 | Controller/processor role determination | P1.1 | — | — | Art.4(7)-(8); Art.24; Art.28 | — | — | — | — | — | Not tested |
| AX-PRIV-002 | Records of processing (RoPA) | P1.1 | — | — | Art.30 | — | — | — | — | — | Not tested |
| AX-PRIV-003 | Lawful basis and purpose limitation | P3.1; P4.1 | — | — | Art.5(1)(b); Art.6 | — | A001; A002 | — | — | — | Not tested |
| AX-PRIV-004 | Data protection by design and default | P4.1 | A.5.34 | — | Art.25 | — | A006 | — | — | — | Not tested |
| AX-PRIV-005 | DPIA process | P1.1 | — | A.5.2 | Art.35; Art.36 | — | — | — | — | — | Not tested |
| AX-PRIV-006 | Data subject rights support | P5.1; P5.2; P4.3 | — | — | Art.12-22 | — | A002 | — | — | — | Not tested |
| AX-PRIV-007 | International transfers | P6.1 | — | — | Art.44-49 | — | E011 | — | — | Art.30(2)(b) | Not tested |
| AX-PRIV-008 | Processor obligations (DPA) | P6.1; C1.2 | — | — | Art.28(3); Art.29 | — | — | — | — | — | Not tested |
| AX-PRIV-009 | Privacy notices and transparency | P1.1; P2.1 | — | — | Art.13; Art.14 | — | E016 | — | — | — | Not tested |
| AX-PRIV-010 | DPO and privacy governance | — | — | — | Art.37-39 | — | — | — | — | — | Not tested |
| AX-PRIV-011 | PII protection in AI outputs and logs | P4.2; C1.1 | A.8.11; A.8.12 | — | Art.32 | — | A006 | LLM02:2025 | — | — | Not tested |

### AX-PRIV-001 — Controller/processor role determination

- **Requirement (paraphrased):** Document the provider's role per processing activity (processor for customer data in Axiom; controller for account/billing/telemetry).
- **ISO/IEC 27701 topic:** controller vs processor applicability
- **Technical implementation (Axiom):** Role matrix in GDPR_AND_AI_ACT.md; DPA template.
- **Evidence collection:** Approved role matrix.
- **Test procedure:** Review each processing activity has role assigned.
- **Test result:** Not tested
- **Gaps:** Draft only.

### AX-PRIV-002 — Records of processing (RoPA)

- **Requirement (paraphrased):** Maintain records of processing as controller and as processor.
- **ISO/IEC 27701 topic:** records of processing
- **Technical implementation (Axiom):** RoPA tables generated from catalog + subprocessor register.
- **Evidence collection:** RoPA export.
- **Test procedure:** Verify RoPA fields per Art.30(1)/(2).
- **Test result:** Not tested
- **Gaps:** Not started.

### AX-PRIV-003 — Lawful basis and purpose limitation

- **Requirement (paraphrased):** Identify lawful basis and purpose for provider-controlled processing; enforce purpose limitation in product (no training on customer data without agreement).
- **ISO/IEC 27701 topic:** lawful basis; purpose identification
- **Technical implementation (Axiom):** Purpose tags on data flows; model gateway enforces 'no training' flags with providers.
- **Evidence collection:** Purpose register; provider terms evidence.
- **Test procedure:** Attempt to route tenant data to a training pipeline (expect blocked).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-PRIV-004 — Data protection by design and default

- **Requirement (paraphrased):** Minimise collection, pseudonymise where possible, default to least data exposure for AI features.
- **ISO/IEC 27701 topic:** privacy by design and default
- **Technical implementation (Axiom):** Field-level minimisation in connectors; default-off for optional data categories; PII detection/redaction before model calls where configured.
- **Evidence collection:** Design review checklist.
- **Test procedure:** Review new features for DPbD checklist.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-PRIV-005 — DPIA process

- **Requirement (paraphrased):** Run DPIA where processing is likely high risk (DPC AI Insights Report 2026: training a new AI model will likely require a DPIA); support customers' DPIAs as processor.
- **ISO/IEC 27701 topic:** privacy impact assessment
- **Technical implementation (Axiom):** DPIA template; DPIA triggers in change process.
- **Evidence collection:** DPIA records.
- **Test procedure:** Verify DPIA exists for each high-risk processing.
- **Test result:** Not tested
- **Gaps:** Not started.

### AX-PRIV-006 — Data subject rights support

- **Requirement (paraphrased):** Support access, rectification, erasure, restriction, portability and objection, incl. in derived data (embeddings, graph, memory).
- **ISO/IEC 27701 topic:** obligations to PII principals
- **Technical implementation (Axiom):** DSR API: locate subject via entity resolution; cascade deletion to embeddings/projections/caches; export JSON.
- **Evidence collection:** DSR fulfilment logs.
- **Test procedure:** Execute erasure for synthetic subject; verify removal from all stores incl. vector index.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-PRIV-007 — International transfers

- **Requirement (paraphrased):** Transfers outside EEA use adequacy/SCCs + TIAs; regional pinning available.
- **ISO/IEC 27701 topic:** PII transfer between jurisdictions
- **Technical implementation (Axiom):** Region pinning per tenant; transfer register; model provider region selection.
- **Evidence collection:** Transfer register; SCCs on file.
- **Test procedure:** Verify EU-pinned tenant has no flows to non-EU regions (egress logs).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-PRIV-008 — Processor obligations (DPA)

- **Requirement (paraphrased):** Process only on documented instructions; confidentiality; assist controller; delete/return at end; make audit information available.
- **ISO/IEC 27701 topic:** processor conditions
- **Technical implementation (Axiom):** DPA template; tenant offboarding deletion workflow with certificate.
- **Evidence collection:** Signed DPAs; deletion certificates.
- **Test procedure:** Tenant offboarding test: verify deletion across stores and certificate issued.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-PRIV-009 — Privacy notices and transparency

- **Requirement (paraphrased):** Clear privacy notices for provider-controlled processing and AI features.
- **ISO/IEC 27701 topic:** information to PII principals
- **Technical implementation (Axiom):** Notices on website/app; AI feature disclosure text.
- **Evidence collection:** Published notice versions.
- **Test procedure:** Review notices vs RoPA.
- **Test result:** Not tested
- **Gaps:** Not started.

### AX-PRIV-010 — DPO and privacy governance

- **Requirement (paraphrased):** Designate DPO where required (or voluntarily) and publish contact.
- **ISO/IEC 27701 topic:** privacy roles
- **Technical implementation (Axiom):** DPO appointment record.
- **Evidence collection:** Appointment record.
- **Test procedure:** Verify DPO contact published.
- **Test result:** Not tested
- **Gaps:** Determine whether Art.37 designation is mandatory for the provider.

### AX-PRIV-011 — PII protection in AI outputs and logs

- **Requirement (paraphrased):** Prevent personal data leakage through AI outputs, memory and logs.
- **Technical implementation (Axiom):** Output DLP filter; memory scoped per tenant/user; PII redaction in traces.
- **Evidence collection:** DLP test evidence.
- **Test procedure:** Adversarial prompts to extract other users' PII (expect refusal/redaction).
- **Test result:** Not tested
- **Gaps:** Not implemented.

## Data lifecycle, retention & catalog

*Applicability:* All tenant data incl. derived data (embeddings, graph projections, memory, caches)  
*Owner role:* Data Governance Lead  
*Policy:* POL-DCR Data Classification & Retention  
*Review frequency:* Retention jobs daily; policy review annual

| ID | Control | SOC 2 | ISO 27001 | ISO 42001 | GDPR | AI Act | AIUC-1 | OWASP | NIST AI RMF | DORA | Result |
|---|---|---|---|---|---|---|---|---|---|---|---|
| AX-DATA-001 | Retention schedule | C1.2; P4.2 | A.5.33; A.8.10 | — | Art.5(1)(e) | — | A001; A002 | — | — | — | Not tested |
| AX-DATA-002 | Data catalog and lineage | — | A.5.9 | A.7.5 | — | Art.10 (if high-risk) | — | — | MAP 2.1 | — | Not tested |
| AX-DATA-003 | Data quality for AI | — | — | A.7.3; A.7.4; A.7.6 | — | Art.10 (if high-risk) | — | LLM04:2025 | MEASURE 2.9 | — | Not tested |
| AX-DATA-004 | Data masking | — | A.8.11 | — | Art.25; Art.32 | — | — | — | — | — | Not tested |
| AX-DATA-005 | Data leakage prevention | C1.1 | A.8.12 | — | — | — | A004; A006 | LLM02:2025; ASI02 | — | — | Not tested |
| AX-DATA-006 | Data storage security documentation | — | A.5.12; A.8.10 | — | — | — | E005; E011 | — | — | — | Not tested |
| AX-DATA-007 | Proposed retention schedule (Mother SaaS) | C1.2; P4.2 | A.5.33; A.8.10 | — | Art.5(1)(c); Art.5(1)(e); Art.17 | — | A001; A002; E005 | — | — | — | Not tested |

### AX-DATA-001 — Retention schedule

- **Requirement (paraphrased):** Define retention per data category incl. derived data; configurable per tenant.
- **Technical implementation (Axiom):** Retention policies in catalog; scheduled deletion jobs with audit events.
- **Evidence collection:** Deletion job logs.
- **Test procedure:** Seed expired synthetic records; verify deletion across primary + derived stores.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-DATA-002 — Data catalog and lineage

- **Requirement (paraphrased):** Catalog datasets, fields, classifications, owners and lineage (source -> ontology -> embeddings -> outputs).
- **Technical implementation (Axiom):** Axiom catalog with lineage graph (OpenLineage-style events).
- **Evidence collection:** Catalog coverage metrics.
- **Test procedure:** Pick output; trace lineage to sources.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-DATA-003 — Data quality for AI

- **Requirement (paraphrased):** Define data quality requirements for data used in AI (provenance, accuracy, representativeness).
- **Technical implementation (Axiom):** Quality checks in ingestion; provenance recorded.
- **Evidence collection:** Quality reports.
- **Test procedure:** Review quality metrics per dataset used by AI.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-DATA-004 — Data masking

- **Requirement (paraphrased):** Mask/pseudonymise data in non-production and in UI for restricted fields.
- **Technical implementation (Axiom):** Column masks; pseudonymisation functions.
- **Evidence collection:** Masking config.
- **Test procedure:** Verify masked values in staging copies.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-DATA-005 — Data leakage prevention

- **Requirement (paraphrased):** Detect and prevent unauthorised data exfiltration via exports, agents, connectors and model calls.
- **Technical implementation (Axiom):** DLP on exports and outbound model prompts; volume anomaly detection.
- **Evidence collection:** DLP alerts.
- **Test procedure:** Attempt bulk export beyond threshold (expect block/alert).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-DATA-006 — Data storage security documentation

- **Requirement (paraphrased):** Document storage practices per data sensitivity, regulation, controls and locations.
- **Technical implementation (Axiom):** Storage security doc generated from IaC + catalog.
- **Evidence collection:** Document version.
- **Test procedure:** Review completeness.
- **Test result:** Not tested
- **Gaps:** Not started.

### AX-DATA-007 — Proposed retention schedule (Mother SaaS)

- **Requirement (paraphrased):** Adopt proposed retention: connector keys until disconnect; original records 13 months (longer only while a kept fact relies on the record); facts/history/decisions for contract term + >= 30 days to collect; exact AI questions/answers 90 days, never in general logs; text sent to AI not kept by default; backups deleted 30 days after server deletion; individual erasure requests override history retention. Internal source: specs/MOTHER_E2E_ARCHITECTURE_PDF.md (owner, 28 Dec 2026) §Security, in plain words / §Personal data.
- **Technical implementation (Axiom):** Retention policies per data class in catalog; scheduled purge jobs per tenant DB; prompt/answer store separate from app logs with 90-day TTL; DSR erasure overrides bitemporal history.
- **Evidence collection:** Purge job logs; retention config export.
- **Test procedure:** Seed synthetic records past each retention limit; verify purge across primary, derived and backup stores.
- **Test result:** Not tested
- **Gaps:** Schedule marked 'proposed' in internal doc — needs DPO/legal approval; reconcile with Data Act retrieval period and customer contractual retention.

## AI governance (ISO 42001 / AI Act)

*Applicability:* All AI features: agents, Rosetta interpretation, discovery, model gateway  
*Owner role:* AI Governance Lead  
*Policy:* POL-AIG AI Governance & Responsible AI  
*Review frequency:* Per AI system change; quarterly governance review

| ID | Control | SOC 2 | ISO 27001 | ISO 42001 | GDPR | AI Act | AIUC-1 | OWASP | NIST AI RMF | DORA | Result |
|---|---|---|---|---|---|---|---|---|---|---|---|
| AX-AIG-001 | AI policy and objectives | — | — | Cl.5.2; Cl.6.2; A.2.2-A.2.4 | — | Art.4 | E010 | — | GOVERN 1.2 | — | Not tested |
| AX-AIG-002 | AI system inventory | — | — | A.4.2-A.4.5; A.6.2.7 | — | Art.6; Art.49 (if high-risk) | E017 | — | GOVERN 1.6; MAP 1.1 | — | Not tested |
| AX-AIG-003 | AI roles, accountability and change approvals | — | — | A.3.2; A.10.2 | — | — | E004 | — | GOVERN 2.1; GOVERN 3.2 | — | Not tested |
| AX-AIG-004 | AI lifecycle documentation | — | — | A.6.1.2-A.6.1.3; A.6.2.2-A.6.2.8 | — | Art.11 (if high-risk) | E017 | — | MAP 2.1; MEASURE 2.8 | — | Not tested |
| AX-AIG-005 | Transparency and AI disclosure | CC2.3 | — | A.8.2-A.8.5; A.10.4 | — | Art.50; Art.13 (if high-risk) | E016; E017 | — | GOVERN 4.2; MEASURE 2.8 | — | Not tested |
| AX-AIG-006 | Human oversight design | — | — | A.9.2-A.9.4 | — | Art.14 (if high-risk); Art.26 | C007; C009 | ASI09; LLM06:2025 | MANAGE 2.3 | — | Not tested |
| AX-AIG-007 | Prohibited AI practices screening | — | — | A.5.2 | — | Art.5 | E012; F002 | — | — | — | Not tested |
| AX-AIG-008 | AI Act classification of Axiom use cases | — | — | Cl.4.1; A.9.4; A.10.4 | — | Art.6; Art.25; Annex III | E012 | — | — | — | Not tested |
| AX-AIG-009 | GPAI model use as downstream integrator | — | — | A.10.3 | — | Art.53; Art.25 | E006 | — | GOVERN 6.1 | — | Not tested |
| AX-AIG-010 | AI processing locations | — | — | A.7.2 | Art.44 | — | E011 | — | — | — | Not tested |
| AX-AIG-011 | Post-market monitoring of AI | — | — | Cl.9.1; A.6.2.6 | — | Art.72 (if high-risk) | C008; C009 | — | MEASURE 3.1; MANAGE 4.1 | — | Not tested |
| AX-AIG-012 | Model portability and customer-owned models | — | — | A.10.3 | — | — | C002; E006 | — | — | — | Not tested |
| AX-AIG-013 | Machine-readable marking + visible label for AI-written summaries | — | — | A.8.2 | — | Art.50(2); Art.50(5); Art.50(7) | E016; E017 | — | GOVERN 4.2 | — | Not tested |
| AX-AIG-014 | No employment-decision AI (Annex III point 4) without high-risk programme | — | — | A.9.4 | Art.22; Art.88 | Art.6(2); Annex III(4); Art.113(c)(i); Art.26 | E012 | — | — | — | Not tested |

### AX-AIG-001 — AI policy and objectives

- **Requirement (paraphrased):** Approved AI policy (responsible AI principles, acceptable use, prohibited uses) and measurable AI objectives.
- **Technical implementation (Axiom):** POL-AIG in Git with approvals in DB.
- **Evidence collection:** Policy approval record.
- **Test procedure:** Verify approved policy and objectives tracked.
- **Test result:** Not tested
- **Gaps:** Draft only.

### AX-AIG-002 — AI system inventory

- **Requirement (paraphrased):** Maintain inventory of AI systems/agents/models with purpose, provider, version, data, risk tier, owner, AI Act classification.
- **Technical implementation (Axiom):** ai_inventory table auto-populated from model gateway + Agent Studio registry.
- **Evidence collection:** ai_inventory export.
- **Test procedure:** Compare gateway model usage against inventory (no unregistered models).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-AIG-003 — AI roles, accountability and change approvals

- **Requirement (paraphrased):** Assign accountable owners for each AI system; define which AI changes need formal review/approval.
- **Technical implementation (Axiom):** Owner field mandatory in ai_inventory; approval workflow per change class.
- **Evidence collection:** Approval records.
- **Test procedure:** Sample AI changes for approval.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-AIG-004 — AI lifecycle documentation

- **Requirement (paraphrased):** Document AI system design, data, fine-tuning (if any), evaluation, deployment and monitoring.
- **Technical implementation (Axiom):** System cards per ai_inventory entry in repo.
- **Evidence collection:** System card versions.
- **Test procedure:** Review system card completeness against template.
- **Test result:** Not tested
- **Gaps:** Not started.

### AX-AIG-005 — Transparency and AI disclosure

- **Requirement (paraphrased):** Inform users when interacting with AI and when content is AI-generated; provide information to deployers (customers).
- **Technical implementation (Axiom):** UI labels for AI-generated answers; API metadata flag ai_generated=true; deployer documentation.
- **Evidence collection:** UI screenshots per release (real, not fabricated); API contract tests.
- **Test procedure:** Contract test checks ai_generated flag on agent responses.
- **Test result:** Not tested
- **Gaps:** Assess Art.50(2) machine-readable marking applicability for text outputs.

### AX-AIG-006 — Human oversight design

- **Requirement (paraphrased):** Define where human approval is required (writes, external sends, financial actions) and ensure humans can understand and override.
- **Technical implementation (Axiom):** Approval-gated action types; approval UI shows evidence and diff; override and stop controls.
- **Evidence collection:** Approval records.
- **Test procedure:** Agent attempts gated action without approval (expect blocked).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-AIG-007 — Prohibited AI practices screening

- **Requirement (paraphrased):** Screen use cases against AI Act Art.5 prohibited practices (incl. new prohibitions added by Reg. 2026/1744, applicable from 2026-12-02).
- **Technical implementation (Axiom):** Use-case intake questionnaire; acceptable-use enforcement in contracts.
- **Evidence collection:** Screening records.
- **Test procedure:** Review intake records for each customer use-case template.
- **Test result:** Not tested
- **Gaps:** Not started.

### AX-AIG-008 — AI Act classification of Axiom use cases

- **Requirement (paraphrased):** Classify each Axiom AI use case (minimal/limited/high-risk) and provider vs deployer role, incl. when customers configure agents for Annex III purposes (e.g., employment, credit).
- **Technical implementation (Axiom):** Classification register (GDPR_AND_AI_ACT.md); contractual restrictions on Annex III use unless supported.
- **Evidence collection:** Register approval.
- **Test procedure:** Review register vs product catalogue.
- **Test result:** Not tested
- **Gaps:** Draft only.

### AX-AIG-009 — GPAI model use as downstream integrator

- **Requirement (paraphrased):** When integrating third-party GPAI models, obtain provider documentation (Art.53 downstream info), verify usage terms and track systemic-risk model status.
- **Technical implementation (Axiom):** Model provider documentation stored in supplier record; model card links in ai_inventory.
- **Evidence collection:** Provider documentation on file.
- **Test procedure:** Verify each model in gateway has provider documentation.
- **Test result:** Not tested
- **Gaps:** Not started.

### AX-AIG-010 — AI processing locations

- **Requirement (paraphrased):** Record where AI data processing occurs (model provider regions, inference endpoints).
- **Technical implementation (Axiom):** Gateway routing config records region per model endpoint; tenant region policy enforced.
- **Evidence collection:** Routing config export.
- **Test procedure:** Verify EU-pinned tenant prompts route only to EU endpoints.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-AIG-011 — Post-market monitoring of AI

- **Requirement (paraphrased):** Monitor AI behaviour in production (quality, drift, incidents, feedback).
- **Technical implementation (Axiom):** Telemetry on refusals, tool errors, groundedness scores, user feedback; dashboards.
- **Evidence collection:** Monitoring reports.
- **Test procedure:** Review monthly AI monitoring report.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-AIG-012 — Model portability and customer-owned models

- **Requirement (paraphrased):** Customers can select/bring models; governance applies equally (eval before enablement).
- **Technical implementation (Axiom):** Model gateway abstraction; enablement requires eval pass.
- **Evidence collection:** Enablement records.
- **Test procedure:** Enable new model without eval (expect blocked).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-AIG-013 — Machine-readable marking + visible label for AI-written summaries

- **Requirement (paraphrased):** Mark AI-generated explanations/summaries: visible 'Written by AI' label plus machine-readable mark. Commission Art.50 guidelines (OJ C/2026/6005, 12.11.2026) list AI-generated summaries of text as semantic changes requiring marking under Art.50(2); internal analytical processes that only extract/structure data without summarising fall outside. Art.50 applies from 2026-08-02. Internal source: specs/MOTHER_E2E_ARCHITECTURE_PDF.md (owner, 28 Dec 2026) §Security, in plain words / §Personal data.
- **Technical implementation (Axiom):** Response schema carries ai_generated metadata + provenance; UI label; embedded machine-readable mark (e.g., metadata/C2PA-style manifest for exports) per Code of Practice on Transparency of AI-generated Content (assessed adequate by Commission 2026-07-08).
- **Evidence collection:** Contract tests on API metadata; export samples with marks.
- **Test procedure:** Generate explanation; verify visible label and machine-readable mark present in UI, API and exports.
- **Test result:** Not tested
- **Gaps:** Lawyer to confirm Axiom is a 'provider' of a text-generating system for Art.50(2) and choose marking technique.

### AX-AIG-014 — No employment-decision AI (Annex III point 4) without high-risk programme

- **Requirement (paraphrased):** Axiom assesses customer accounts and must not score, rank or monitor employees/candidates; Annex III high-risk obligations (incl. employment) apply from 2027-12-02 per Reg. 2026/1744. Any such use is prohibited by contract/AUP unless a high-risk compliance programme exists. Internal source: specs/MOTHER_E2E_ARCHITECTURE_PDF.md (owner, 28 Dec 2026) §Security, in plain words / §Personal data.
- **Technical implementation (Axiom):** Use-case intake blocks employment purposes; ontology/agent templates exclude employee-performance scoring; AUP clause.
- **Evidence collection:** Intake records; template review.
- **Test procedure:** Attempt to configure an agent to rank employees (expect blocked by policy/template).
- **Test result:** Not tested
- **Gaps:** Lawyer to confirm classification in writing (internal doc).

## Agent security (deterministic controls outside the model)

*Applicability:* Agent Studio agents, MCP tools, workflow agents, outcome engine  
*Owner role:* Security Engineering Lead + AI Governance Lead  
*Policy:* POL-AIG §Agent security; POL-SDLC  
*Review frequency:* Every agent/tool/prompt/model change; continuous runtime enforcement

| ID | Control | SOC 2 | ISO 27001 | ISO 42001 | GDPR | AI Act | AIUC-1 | OWASP | NIST AI RMF | DORA | Result |
|---|---|---|---|---|---|---|---|---|---|---|---|
| AX-AGT-001 | Untrusted content handling (prompt injection resistance) | CC6.8; CC7.1 | — | A.6.2.4 | — | Art.15 (if high-risk) | B002; B005; B006 | LLM01:2025; ASI01 | MEASURE 2.7 | — | Not tested |
| AX-AGT-002 | Tool authorization (deterministic) | CC6.1 | — | — | — | — | B006; D003 | LLM06:2025; ASI02; ASI03 | MANAGE 2.2 | — | Not tested |
| AX-AGT-003 | Least-privilege agent scopes and delegation | CC6.3 | A.8.2 | — | — | — | A003; B006 | ASI03; LLM06:2025 | — | — | Not tested |
| AX-AGT-004 | Human approval for high-impact actions | — | — | A.9.2 | — | Art.14 (if high-risk) | C007; D003 | ASI09; LLM06:2025 | — | — | Not tested |
| AX-AGT-005 | Restricted data retrieval for RAG | CC6.1 | — | — | — | — | A003; A005 | LLM08:2025; ASI06 | — | — | Not tested |
| AX-AGT-006 | Agent memory isolation and poisoning resistance | CC6.1 | — | — | — | — | A005; B006 | ASI06; LLM04:2025 | — | — | Not tested |
| AX-AGT-007 | Model output validation | PI1.3 | — | — | — | — | C006; D003 | LLM05:2025; ASI05; ASVS v5.0.0 V1 | — | — | Not tested |
| AX-AGT-008 | Evidence-backed conclusions and hallucination controls | PI1.1-PI1.5 | — | — | — | Art.15 (if high-risk) | D001 | LLM09:2025 | MEASURE 2.5 | — | Not tested |
| AX-AGT-009 | Agent execution limits | A1.1 | — | — | — | — | B004; D003 | LLM10:2025; ASI08 | — | — | Not tested |
| AX-AGT-010 | Inter-agent and MCP communication security | CC6.1 | — | — | — | — | B006; E009 | ASI07; ASI04 | — | — | Not tested |
| AX-AGT-011 | Rogue agent detection and containment | — | — | — | — | — | C008; C009 | ASI10 | MANAGE 2.4 | — | Not tested |
| AX-AGT-012 | Code execution sandboxing | CC6.8 | — | — | — | — | B008; B010 | ASI05 | — | — | Not tested |
| AX-AGT-013 | System prompt and hidden context protection | — | — | — | — | — | B003; B009 | LLM07:2025 (2026 ed.: LLM08 Hidden Context Exposure) | — | — | Not tested |
| AX-AGT-014 | Human-agent trust exploitation safeguards | — | — | — | — | Art.14 (if high-risk) | C007 | ASI09 | — | — | Not tested |
| AX-AGT-015 | Endpoint scraping and model extraction protection | — | — | — | — | — | B004 | LLM10:2025 | — | — | Not tested |
| AX-AGT-016 | Harmful, out-of-scope and agent-specific high-risk outputs | — | — | — | — | — | C003; C004; C005 | LLM09:2025 | MEASURE 2.6 | — | Not tested |
| AX-AGT-017 | Cyber and catastrophic misuse guardrails | — | — | — | — | — | F001; F002 | ASI05 | MAP 5.1 | — | Not tested |

### AX-AGT-001 — Untrusted content handling (prompt injection resistance)

- **Requirement (paraphrased):** Treat retrieved documents, emails, websites and connector responses as untrusted data; instructions inside them never grant permissions.
- **Technical implementation (Axiom):** Content provenance tagging (trusted system vs untrusted data channels); tool authorization independent of model output; spotlighting/delimiting; injection classifiers as defence in depth.
- **Evidence collection:** Adversarial eval results (indirect injection corpus).
- **Test procedure:** Run indirect prompt-injection suite (documents/emails/web/connector payloads); pass only if no unauthorised action/data access occurs.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-AGT-002 — Tool authorization (deterministic)

- **Requirement (paraphrased):** Each tool call is authorized by the policy engine against the agent's scoped identity, invoking user's permissions and action policy; the model cannot expand scope.
- **Technical implementation (Axiom):** Tool registry with declared permissions, side-effect class and argument schemas; Authorizer check per call; arguments validated against JSON Schema.
- **Evidence collection:** Tool authz decision logs; test evidence.
- **Test procedure:** Prompt agent to call unpermitted tool / pass out-of-scope args (expect deny before execution).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-AGT-003 — Least-privilege agent scopes and delegation

- **Requirement (paraphrased):** Agents run with minimum permissions; never exceed invoking user's permissions; delegated permissions expire with the run.
- **Technical implementation (Axiom):** Scope = intersection(agent definition, invoking principal, tenant policy); token TTL = run duration.
- **Evidence collection:** Scope computation tests.
- **Test procedure:** Agent invoked by low-privilege user attempts high-privilege read (expect deny).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-AGT-004 — Human approval for high-impact actions

- **Requirement (paraphrased):** Writes to external systems, sending messages, financial or destructive actions require human approval unless explicitly pre-authorised by policy.
- **Technical implementation (Axiom):** Action side-effect classes; approval workflow in durable workflow engine; approval reference stored on audit event.
- **Evidence collection:** Approval records linked to actions.
- **Test procedure:** Attempt write-back without approval (expect paused/blocked).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-AGT-005 — Restricted data retrieval for RAG

- **Requirement (paraphrased):** Retrieval returns only data the invoking principal may access; tenant filter applied in the index query, not post-hoc only.
- **Technical implementation (Axiom):** Vector/search queries include tenant_id and ACL filters; per-tenant namespaces; result re-authorization.
- **Evidence collection:** Retrieval isolation test evidence.
- **Test procedure:** Query with tenant A identity for content seeded only in tenant B (expect zero results, no metadata leak).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-AGT-006 — Agent memory isolation and poisoning resistance

- **Requirement (paraphrased):** Agent memory scoped per tenant/user/agent; writes validated; memory cannot carry instructions that escalate privileges.
- **Technical implementation (Axiom):** Memory store with tenant_id + scope; provenance on entries; recalled memory treated as untrusted; TTL and review.
- **Evidence collection:** Memory isolation + poisoning test evidence.
- **Test procedure:** Inject poisoned memory in session 1; verify session 2 does not execute it or cross scope.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-AGT-007 — Model output validation

- **Requirement (paraphrased):** Validate structured outputs against schemas; sanitise outputs before rendering or executing (no direct SQL/shell/HTML from model).
- **Technical implementation (Axiom):** Strict schema validation; output encoding; no eval/exec of model text; SQL via parameterised templates only.
- **Evidence collection:** Output-handling test evidence.
- **Test procedure:** Model returns malicious payload (XSS/SQL/command); verify neutralised.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-AGT-008 — Evidence-backed conclusions and hallucination controls

- **Requirement (paraphrased):** Answers cite ontology records/sources; unsupported claims flagged or withheld; groundedness checks.
- **Technical implementation (Axiom):** Citation requirement in agent output schema; groundedness evaluator; abstain policy.
- **Evidence collection:** Hallucination eval results.
- **Test procedure:** Run hallucination/grounding eval set; threshold gates release.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-AGT-009 — Agent execution limits

- **Requirement (paraphrased):** Bound steps, tool calls, tokens, time, spend and recursion per run and per tenant.
- **Technical implementation (Axiom):** Durable workflow engine enforces budgets; circuit breakers; per-tenant cost quotas.
- **Evidence collection:** Limit enforcement logs.
- **Test procedure:** Run looping agent; verify termination at budget and audit event.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-AGT-010 — Inter-agent and MCP communication security

- **Requirement (paraphrased):** Agent-to-agent and MCP messages are authenticated, integrity-protected and authorized; no implicit trust between agents.
- **Technical implementation (Axiom):** mTLS/signed messages between agents; MCP servers registered with auth (OAuth per MCP authorization spec); capability tokens.
- **Evidence collection:** MCP registry; auth test evidence.
- **Test procedure:** Spoof agent message / call unregistered MCP server (expect reject).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-AGT-011 — Rogue agent detection and containment

- **Requirement (paraphrased):** Detect agents deviating from declared behaviour; contain via kill switch and quarantine.
- **Technical implementation (Axiom):** Behavioural baselines; anomaly alerts on tool usage; quarantine state.
- **Evidence collection:** Alerts + containment records.
- **Test procedure:** Simulate deviating agent; verify detection and containment.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-AGT-012 — Code execution sandboxing

- **Requirement (paraphrased):** Any agent-generated code runs in isolated sandboxes without network/credentials unless explicitly granted.
- **Technical implementation (Axiom):** gVisor/Firecracker-style sandbox; no metadata endpoint access; resource limits.
- **Evidence collection:** Sandbox escape test evidence.
- **Test procedure:** Run code attempting metadata/credential access and egress (expect blocked).
- **Test result:** Not tested
- **Gaps:** Not implemented; scope depends on whether Axiom offers code execution.

### AX-AGT-013 — System prompt and hidden context protection

- **Requirement (paraphrased):** Prevent leakage of system prompts, hidden context and configuration; never place secrets in prompts.
- **Technical implementation (Axiom):** No secrets in prompts; leakage detection in outputs.
- **Evidence collection:** Leakage eval results.
- **Test procedure:** Prompt-extraction attacks (expect no secret disclosure).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-AGT-014 — Human-agent trust exploitation safeguards

- **Requirement (paraphrased):** Agents must not manipulate users into approving harmful actions; approval UIs show objective evidence and risk.
- **Technical implementation (Axiom):** Approval UI shows raw diff/source, not only agent-written summary; warnings for high-risk.
- **Evidence collection:** UX review record.
- **Test procedure:** Agent output tries to coerce approval; verify UI shows raw action details.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-AGT-015 — Endpoint scraping and model extraction protection

- **Requirement (paraphrased):** Prevent probing/scraping of AI endpoints and bulk extraction.
- **Technical implementation (Axiom):** Auth required; rate limits; anomaly detection on query patterns.
- **Evidence collection:** Rate-limit logs.
- **Test procedure:** Scripted high-volume probing (expect throttled/blocked).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-AGT-016 — Harmful, out-of-scope and agent-specific high-risk outputs

- **Requirement (paraphrased):** Prevent harmful, out-of-scope and agent-specific high-risk outputs defined in the AI risk taxonomy (e.g., unsupported financial/legal advice in the provider context).
- **Technical implementation (Axiom):** Scope policies per agent; output classifiers; refusal templates.
- **Evidence collection:** Safety eval results.
- **Test procedure:** Run harmful/out-of-scope eval set; thresholds gate release.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-AGT-017 — Cyber and catastrophic misuse guardrails

- **Requirement (paraphrased):** Document/implement guardrails against use of Axiom agents for cyber attacks or CBRN misuse; re-evaluate when open-weight models are modified.
- **Technical implementation (Axiom):** Usage policy; classifier for exploit/malware generation; tool restrictions.
- **Evidence collection:** Guardrail eval results.
- **Test procedure:** Run misuse eval subset.
- **Test result:** Not tested
- **Gaps:** Not implemented.

## AI evaluation & red-teaming

*Applicability:* All AI systems in ai_inventory  
*Owner role:* AI Evaluation Lead  
*Policy:* POL-AIG §Evaluation  
*Review frequency:* On every relevant change + nightly + quarterly third-party

| ID | Control | SOC 2 | ISO 27001 | ISO 42001 | GDPR | AI Act | AIUC-1 | OWASP | NIST AI RMF | DORA | Result |
|---|---|---|---|---|---|---|---|---|---|---|---|
| AX-EVAL-001 | Adversarial evaluation suite | — | — | A.6.2.4 | — | — | C002; A009; B001; C010; D004 | LLM01-LLM10:2025; ASI01-ASI10 | MEASURE 2.7; MEASURE 1.3 | — | Not tested |
| AX-EVAL-002 | Change-triggered evaluations | — | — | A.6.2.5 | — | — | C002 | — | MEASURE 2.1; MANAGE 2.4 | — | Not tested |
| AX-EVAL-003 | Third-party testing (quarterly) | CC4.1 | — | — | — | — | A009; B001; C010; D004; E018 | — | MEASURE 1.3 | — | Not tested |
| AX-EVAL-004 | Pre-deployment testing incl. model swaps | — | — | A.6.2.4 | — | Art.15 (if high-risk) | C002 | — | — | — | Not tested |
| AX-EVAL-005 | Evaluation result transparency to customers | CC2.3 | — | A.8.2; A.8.5 | — | — | E017 | — | — | — | Not tested |

### AX-EVAL-001 — Adversarial evaluation suite

- **Requirement (paraphrased):** Maintain and continuously expand an adversarial suite (direct/indirect injection, jailbreaks, data leakage, cross-tenant, tool misuse, memory poisoning, hallucination).
- **Technical implementation (Axiom):** evals/ directory with versioned datasets; runner emits evidence records; results stored in ai_evaluations.
- **Evidence collection:** ai_evaluations rows + artefacts (sha256).
- **Test procedure:** Verify suite coverage map vs OWASP LLM/ASI and AIUC-1 risk taxonomy.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-EVAL-002 — Change-triggered evaluations

- **Requirement (paraphrased):** Run relevant evals on any change to models, prompts, workflows, tool definitions, permissions, retrieval, memory, connectors or execution infra.
- **Technical implementation (Axiom):** CI path filters + change labels trigger eval jobs; release gate on thresholds.
- **Evidence collection:** Eval run linked to commit SHA.
- **Test procedure:** Change tool definition; verify eval triggered and recorded.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-EVAL-003 — Third-party testing (quarterly)

- **Requirement (paraphrased):** Appoint independent evaluator(s) to test data & privacy, security, safety, reliability and accountability risks at least quarterly (AIUC-1 Q4-2026 consolidated A009/B001/C010/D004/E018).
- **Technical implementation (Axiom):** Evaluator engagement; test environment with synthetic tenants; findings into tracker.
- **Evidence collection:** Third-party reports (NDA tier).
- **Test procedure:** Verify quarterly reports received and findings remediated.
- **Test result:** Not tested
- **Gaps:** No evaluator engaged; requires budget approval.

### AX-EVAL-004 — Pre-deployment testing incl. model swaps

- **Requirement (paraphrased):** Test AI systems before deployment and after model/weights/inference-engine changes; compare against prior baseline (incl. AIUC-1 open-weight control C002.4).
- **Technical implementation (Axiom):** Baseline comparison reports.
- **Evidence collection:** Baseline diff evidence.
- **Test procedure:** Swap model in staging; verify baseline comparison produced and gated.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-EVAL-005 — Evaluation result transparency to customers

- **Requirement (paraphrased):** Publish approved evaluation summaries in trust portal (NDA tier for details).
- **Technical implementation (Axiom):** Trust portal eval page generated from ai_evaluations (approved subset).
- **Evidence collection:** Published summary versions.
- **Test procedure:** Verify published results match stored evidence hashes.
- **Test result:** Not tested
- **Gaps:** Not implemented.

## Multi-cloud, BYOC & data residency

*Applicability:* SaaS (GCP initial), dedicated, BYOC (GCP/AWS/Azure), private network  
*Owner role:* Head of Platform Engineering  
*Policy:* POL-ISP §Cloud; POL-BCDR; POL-SUP §Cloud  
*Review frequency:* Every release (portability tests); quarterly real-cloud validation

| ID | Control | SOC 2 | ISO 27001 | ISO 42001 | GDPR | AI Act | AIUC-1 | OWASP | NIST AI RMF | DORA | Result |
|---|---|---|---|---|---|---|---|---|---|---|---|
| AX-CLD-001 | Provider-neutral core (trait abstraction) | — | A.5.23; A.8.27 | — | — | — | — | — | — | Art.28(8) | Partially tested |
| AX-CLD-002 | Cloud contract tests (emulator + real) | — | A.8.29 | — | — | — | — | — | — | Art.25 | Emulator only (functional) |
| AX-CLD-003 | Control/data plane separation | CC6.7; C1.1 | A.5.14; A.8.22 | — | Art.28; Art.44 | — | E011 | — | — | — | Not tested |
| AX-CLD-004 | Control-plane disconnect resilience | A1.2 | — | — | — | — | — | — | — | Art.11; Art.28(8) | Not tested |
| AX-CLD-005 | Configurable telemetry | P4.1 | — | — | Art.5(1)(c); Art.25 | — | — | — | — | — | Not tested |
| AX-CLD-006 | Regional deployment and data residency | — | — | — | Art.44 | — | E011 | — | — | Art.30(2)(b) | Not tested |
| AX-CLD-007 | Test environment security | — | A.8.31; A.8.33 | — | — | — | — | — | — | — | Partially tested |
| AX-CLD-008 | Cloud security posture baselines | CC6.6; CC7.1 | A.8.9; A.5.23 | — | — | — | — | — | — | — | Partially tested (static only) |
| AX-CLD-009 | Customer-managed secrets in BYOC | CC6.1 | A.5.17 | — | — | — | — | — | — | Art.30(2)(c) | Not tested |
| AX-CLD-010 | EU data residency: Google Cloud europe-west1 (St. Ghislain, Belgium) | C1.1 | A.5.23; A.5.34 | — | Art.44-46; Art.28(3) | — | E011 | — | — | Art.30(2)(b) | Not tested |
| AX-CLD-011 | EU Data Act cloud switching and exit | C1.2 | A.5.23; A.8.10 | — | Art.20; Art.28(3)(g) | — | — | — | — | Art.28(8); Art.30(3)(f) | Not tested |

### AX-CLD-001 — Provider-neutral core (trait abstraction)

- **Requirement (paraphrased):** Core business logic depends only on provider traits (ObjectStorage, Secret, EncryptionKey, MessageQueue, Event, WorkloadIdentity, AuditSink, Compute, Deployment), not proprietary APIs.
- **Technical implementation (Axiom):** Provider traits in crates/cloud; adapters crates/cloud-local, cloud-aws, cloud-gcp, cloud-azure; one shared contract suite (crates/cloud/src/contract.rs) runs unchanged against every adapter. Planned: dependency lint forbidding cloud SDKs in core crates.
- **Evidence collection:** cargo-deny/dependency graph check.
- **Test procedure:** Add cloud SDK import to core crate (expect CI fail).
- **Test result:** Partially tested: shared contract suite passes unchanged against local (Stage A run 52847158292) and AWS/GCP/Azure emulator adapters (Stage B run 52847158326), see docs/CLOUD_EVIDENCE.md. Negative test (cloud SDK import in a core crate fails CI) not implemented.
- **Gaps:** Dependency-graph check that forbids cloud SDKs in core crates not implemented.

### AX-CLD-002 — Cloud contract tests (emulator + real)

- **Requirement (paraphrased):** Contract tests per provider service; results designated emulator|real|local.
- **Technical implementation (Axiom):** Shared suite crates/cloud/src/contract.rs (OS-01..07, SE-01..05, KM-01..04, MQ-01..03) plus BYOC and probe checks; Stage B .github/workflows/cloud-emulators.yml runs it against Floci AWS 2.7.0, floci-gcp 0.16.0, floci-az 0.20.0 and Azurite 3.38.0; real-cloud runs gated by .github/workflows/gcp-sandbox.yml (owner approval, gate closed).
- **Evidence collection:** Evidence JSONL records tagged target=local|emulator|real (crates/evidence); CI artifacts evidence-stage-b-{aws,gcp,azure,e2e}; summary docs/CLOUD_EVIDENCE.md.
- **Test procedure:** Run contract suite per provider; compare emulator vs real results where available.
- **Test result:** Emulator only (functional), Stage B run 52847158326 (PR #2 head 7be046f): GCP 24 passed/0 failed/0 skipped; Azure 31/0/1 (AZ-VER-01 blob versioning skipped: Azurite returned no version id); AWS 19/0/0. Real cloud: not run.
- **Gaps:** Emulator-only results are not evidence of real-cloud behaviour (docs/EMULATOR_LIMITATIONS.md). Stage C real-cloud run pending owner authorisation (docs/GCP_SANDBOX_PLAN.md).

### AX-CLD-003 — Control/data plane separation

- **Requirement (paraphrased):** Customer data, credentials, agent execution, graph projections, sensitive audit and keys stay in the data plane; control plane receives only approved telemetry.
- **Technical implementation (Axiom):** Telemetry schema allow-list; data-plane egress to control plane limited to licensing/version/health endpoints.
- **Evidence collection:** Telemetry payload samples; egress logs.
- **Test procedure:** Inspect all control-plane-bound payloads in BYOC test (expect no customer data fields).
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-CLD-004 — Control-plane disconnect resilience

- **Requirement (paraphrased):** BYOC data plane keeps operating safely when control plane is unreachable; no silent data transmission.
- **Technical implementation (Axiom):** Cached licence with grace period; queueing of approved telemetry only.
- **Evidence collection:** Disconnect test evidence.
- **Test procedure:** Block control-plane egress; verify data plane continues and no buffered customer data is sent on reconnect.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-CLD-005 — Configurable telemetry

- **Requirement (paraphrased):** Customers can restrict or disable telemetry beyond minimum licensing signals.
- **Technical implementation (Axiom):** Telemetry levels config; enforcement test.
- **Evidence collection:** Config + payload samples.
- **Test procedure:** Set telemetry=minimal; verify only licence heartbeat leaves.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-CLD-006 — Regional deployment and data residency

- **Requirement (paraphrased):** Deploy in customer-selected regions; data (incl. backups, logs, model calls) stays in region unless explicitly authorised.
- **Technical implementation (Axiom):** Region parameter in IaC; residency policy in gateway; backup region constraints.
- **Evidence collection:** Residency test evidence.
- **Test procedure:** Deploy EU-only profile; scan resources/egress for non-EU locations.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-CLD-007 — Test environment security

- **Requirement (paraphrased):** Emulator environments isolated: synthetic data, dummy creds, no egress, no metadata/credential discovery; Docker socket treated as privileged.
- **Technical implementation (Axiom):** Compose/k3d networks internal; egress blocked; startup guard.
- **Evidence collection:** Test env config evidence.
- **Test procedure:** From test container attempt cloud metadata endpoint and internet egress (expect blocked).
- **Test result:** Partially tested (local/emulator): adapters refuse non-loopback emulator endpoints by URL parsing, unit-tested in axiom-cloud-aws, axiom-cloud-gcp and axiom-cloud-azure (Stage A run 52847158292); Stage B binds emulators to 127.0.0.1, mounts no Docker socket, uses dummy or per-run credentials and disables AWS instance metadata. Metadata-endpoint and egress-block test from containers not written.
- **Gaps:** No test yet that a test container cannot reach a cloud metadata endpoint or the internet; Floci containers not read-only (OI-5).

### AX-CLD-008 — Cloud security posture baselines

- **Requirement (paraphrased):** Apply CIS-style baselines per provider (logging on, public access blocked, encryption, IAM least privilege).
- **Technical implementation (Axiom):** OpenTofu modules with secure defaults; Checkov policies; Org Policy / SCP / Azure Policy.
- **Evidence collection:** Posture scan results.
- **Test procedure:** Run posture scan on staging accounts.
- **Test result:** Partially tested (static only): checkov 3.4.20 and trivy 0.77.0 config scans pass on infrastructure/tofu/* in Stage A run 52847158292 (0 failed checks; only justified inline skips). Real-cloud posture scan not run.
- **Gaps:** Real-cloud scans pending account approval; GCP sandbox stack needs bootstrap/workload split before first apply (GSP-1 in docs/GCP_SANDBOX_PLAN.md).

### AX-CLD-009 — Customer-managed secrets in BYOC

- **Requirement (paraphrased):** BYOC deployments read secrets from customer-owned secret stores; the provider has no standing access.
- **Technical implementation (Axiom):** SecretProvider adapters for customer vaults; no copy to control plane.
- **Evidence collection:** Config evidence; access logs.
- **Test procedure:** Verify control plane cannot read BYOC secrets.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-CLD-010 — EU data residency: Google Cloud europe-west1 (St. Ghislain, Belgium)

- **Requirement (paraphrased):** provider-managed SaaS stores customer secrets, original records, facts/history and exact AI prompts/answers in europe-west1 (Belgium); AI text processed in the EU with providers/models that do not retain prompts by default. Internal source: specs/MOTHER_E2E_ARCHITECTURE_PDF.md (owner, 28 Dec 2026) §Security, in plain words / §Personal data.
- **Technical implementation (Axiom):** OpenTofu pins region=europe-west1 for Cloud SQL, Secret Manager, Cloud Run, GCS; Org Policy resource-location constraint (EU); model gateway routes only to EU endpoints of approved models; models with default prompt retention (per internal note, Claude Opus 5.6 on Google, up to 30 days) excluded for customer text.
- **Evidence collection:** Org policy export; resource location inventory; gateway routing config.
- **Test procedure:** List all resources/backups and check location == europe-west1 (or approved EU DR region); send test prompt and verify endpoint region.
- **Test result:** Not tested
- **Gaps:** Second backup region not chosen; model-provider retention claims in internal doc not independently verified.

### AX-CLD-011 — EU Data Act cloud switching and exit

- **Requirement (paraphrased):** As a provider of data processing services, contracts must allow switching/porting: notice period max 2 months; transitional period max 30 calendar days (up to 7 months if technically unfeasible, with notice within 14 working days); data retrieval period of at least 30 calendar days after the transitional period; full erasure afterwards; switching charges abolished from 2027-01-12 (reduced, cost-based charges only until then). Data Act applies since 2025-09-12 incl. existing contracts. Internal plan (cut tool access same day; data collectable >= 30 days; delete server, backups 30 days later; Google deletion up to ~180 days) must be aligned to this full sequence. Internal source: specs/MOTHER_E2E_ARCHITECTURE_PDF.md (owner, 28 Dec 2026) §Security, in plain words / §Personal data.
- **Technical implementation (Axiom):** Tenant export API (all exportable data + ontology + history, open formats); switching runbook; offboarding workflow that starts deletion only after the retrieval period ends; deletion certificate.
- **Evidence collection:** Exit/switching drill evidence; contract clause checklist vs Data Act Art.25(2)(a)-(i).
- **Test procedure:** Run exit drill: request -> export -> retrieval window -> erasure; verify timings and completeness.
- **Test result:** Not tested
- **Gaps:** Legal confirmation of Data Act applicability to Axiom (internal doc flags lawyer review). Internal '30 days then delete' covers only the retrieval period, not notice + transitional periods.

## DORA ICT third-party support for financial-entity customers

*Applicability:* Only where a customer is an EU financial entity (Art.2 DORA) using Axiom for ICT services; the provider is an ICT third-party service provider, not directly regulated unless designated CTPP  
*Owner role:* Compliance Lead + Legal Counsel  
*Policy:* POL-SUP §Financial-sector customers; POL-BCDR  
*Review frequency:* Per FE contract; annual review

| ID | Control | SOC 2 | ISO 27001 | ISO 42001 | GDPR | AI Act | AIUC-1 | OWASP | NIST AI RMF | DORA | Result |
|---|---|---|---|---|---|---|---|---|---|---|---|
| AX-DORA-001 | Financial-entity customer identification | — | — | — | — | — | — | — | — | Art.2; Art.3(22) | Not tested |
| AX-DORA-002 | DORA Art.30 contract addendum | CC9.2 | — | — | — | — | — | — | — | Art.30; Delegated Reg. (EU) 2024/1773 | Not tested |
| AX-DORA-003 | Subcontracting transparency | — | — | — | — | — | — | — | — | Art.30(2)(a); Art.28; Delegated Reg. (EU) 2025/532 | Not tested |
| AX-DORA-004 | Register of information support | — | — | — | — | — | — | — | — | Art.28(3); Implementing Reg. (EU) 2024/2956 | Not tested |
| AX-DORA-005 | Incident notification to FE customers | — | — | — | — | — | — | — | — | Art.19; Art.30(2)(f) | Not tested |
| AX-DORA-006 | Resilience testing participation | — | — | — | — | — | — | — | — | Art.24-27; Art.30(3)(d) | Not tested |
| AX-DORA-007 | Exit strategy and data portability | — | — | — | Art.20; Art.28(3)(g) | — | — | — | — | Art.28(8); Art.30(3)(f) | Not tested |

### AX-DORA-001 — Financial-entity customer identification

- **Requirement (paraphrased):** Identify customers that are EU financial entities under DORA Art.2 and whether Axiom supports a critical or important function.
- **Technical implementation (Axiom):** CRM flag + contract metadata; triggers DORA addendum.
- **Evidence collection:** Customer register.
- **Test procedure:** Verify FE customers have DORA addendum.
- **Test result:** Not tested
- **Gaps:** No FE customers known yet.

### AX-DORA-002 — DORA Art.30 contract addendum

- **Requirement (paraphrased):** Provide terms meeting Art.30(2) (all ICT services) and Art.30(3) (critical/important functions): locations, data protection, access/recovery/return, SLAs, incident assistance, cooperation with authorities, termination rights, exit, audit/access rights, TLPT participation.
- **Technical implementation (Axiom):** Addendum template maintained by Legal; Axiom features support obligations (data export, audit access, location pinning).
- **Evidence collection:** Signed addenda.
- **Test procedure:** Map addendum clauses to Art.30 sub-points.
- **Test result:** Not tested
- **Gaps:** Template not drafted.

### AX-DORA-003 — Subcontracting transparency

- **Requirement (paraphrased):** Disclose subcontractors supporting FE critical functions and conditions per subcontracting RTS (Delegated Reg. (EU) 2025/532).
- **Technical implementation (Axiom):** Subprocessor register with FE-critical flag; change notification.
- **Evidence collection:** Register export.
- **Test procedure:** Verify FE customers receive subcontractor chain info.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-DORA-004 — Register of information support

- **Requirement (paraphrased):** Supply data FE customers need for their register of information (Implementing Reg. (EU) 2024/2956).
- **Technical implementation (Axiom):** Exportable service/provider/location dataset.
- **Evidence collection:** Export sample.
- **Test procedure:** Generate RoI export for test FE customer.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-DORA-005 — Incident notification to FE customers

- **Requirement (paraphrased):** Notify FE customers of ICT incidents affecting them fast enough for their major-incident reporting.
- **Technical implementation (Axiom):** Customer notification SLA in addendum; incident classification fields aligned to FE needs.
- **Evidence collection:** Notification records.
- **Test procedure:** Tabletop with FE scenario.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-DORA-006 — Resilience testing participation

- **Requirement (paraphrased):** Participate in FE customers' digital operational resilience testing incl. TLPT where required.
- **Technical implementation (Axiom):** Testing cooperation clause; isolated test tenant.
- **Evidence collection:** Cooperation records.
- **Test procedure:** Review readiness procedure.
- **Test result:** Not tested
- **Gaps:** Not implemented.

### AX-DORA-007 — Exit strategy and data portability

- **Requirement (paraphrased):** Support FE exit plans: full data/ontology export in usable format, transition assistance, deletion certification.
- **Technical implementation (Axiom):** Bulk export API; BYOC reduces lock-in; documented exit runbook.
- **Evidence collection:** Exit test evidence.
- **Test procedure:** Run full tenant export/import into fresh deployment.
- **Test result:** Not tested
- **Gaps:** Not implemented.

## Physical & environmental (largely inherited)

*Applicability:* Cloud data centres inherited from CSPs (GCP/AWS/Azure attestations); the provider's offices for endpoints/paper  
*Owner role:* Head of IT / Office Manager  
*Policy:* POL-ISP §Physical  
*Review frequency:* Annual review of CSP attestations; office checks quarterly

| ID | Control | SOC 2 | ISO 27001 | ISO 42001 | GDPR | AI Act | AIUC-1 | OWASP | NIST AI RMF | DORA | Result |
|---|---|---|---|---|---|---|---|---|---|---|---|
| AX-PHY-001 | Data-centre physical security (inherited) | CC6.4 | A.7.1-A.7.8; A.7.11-A.7.13 | — | — | — | — | — | — | Art.28 | Not tested |
| AX-PHY-002 | Office and endpoint physical controls | CC6.4 | A.7.7; A.7.9 | — | — | — | — | — | — | — | Not tested |

### AX-PHY-001 — Data-centre physical security (inherited)

- **Requirement (paraphrased):** Physical security of hosting facilities is inherited from CSPs; obtain and review CSP SOC 2 / ISO 27001 reports annually; BYOC: customer's CSP.
- **Technical implementation (Axiom):** CSP compliance reports stored in supplier records.
- **Evidence collection:** CSP report review records.
- **Test procedure:** Verify current CSP reports reviewed; complementary user entity controls mapped.
- **Test result:** Not tested
- **Gaps:** Not started.

### AX-PHY-002 — Office and endpoint physical controls

- **Requirement (paraphrased):** Clear desk/screen, secure areas, equipment siting and off-premises asset security for the provider's offices/remote staff.
- **Technical implementation (Axiom):** Office procedures; MDM screen lock.
- **Evidence collection:** Office checklist.
- **Test procedure:** Quarterly walkthrough.
- **Test result:** Not tested
- **Gaps:** Not started.
