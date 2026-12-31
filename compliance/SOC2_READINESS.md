# SOC 2 Readiness — Axiom

> **Status: READINESS WORKING DRAFT — reviewed 2026-12-30.** Every control referenced here is **Not tested**. Nothing in this document states or implies that the provider or Axiom is compliant, certified or attested. Readiness (controls designed and documented) ≠ internal control testing (the provider tests its own controls and keeps evidence) ≠ independent assessment (performed only by an external, qualified auditor or certification body). Standard requirements are paraphrased; consult the purchased standard for authoritative text.

Machine-readable control source: `compliance/control_matrix.csv` (201 controls, AX-* IDs). Sources: `docs/research/COMPLIANCE_SOURCES.md`.

## 1. What a SOC 2 report is (and is not)

- A SOC 2 examination is an attestation engagement performed by an independent licensed CPA firm under AICPA attestation standards, reporting on controls at a service organisation relevant to the Trust Services Criteria (TSC, 2017 edition with points of focus revised 2022).
- **Type 1** reports on the suitability of control *design* as of a single date. **Type 2** additionally reports on *operating effectiveness* across a period (commonly 3–12 months; a first period is often 3–6 months).
- There is no SOC 2 "certification". The provider may say only that it is *preparing for* a SOC 2 examination until a CPA firm issues a report; the report itself is restricted-use and is shared under NDA (trust portal, gated).
- Internal source (owner, 28 Dec 2026): "SOC 2 or any other certificate … usually takes 6 to 14 months"; an outside auditor's report is planned "when a large company asks".

## 2. Proposed scope (for the provider's management decision)

| Item | Proposal | Reason |
|---|---|---|
| Categories | Security (Common Criteria, mandatory) + Availability + Confidentiality | Enterprise buyers of a customer-data platform ask for these; Processing Integrity and Privacy add cost — revisit after first Type 2 |
| System | Axiom control plane + provider-managed SaaS data planes on Google Cloud europe-west1 (one Cloud Run service/worker + Cloud SQL per customer) | Matches the April-2027 architecture (MOTHER_E2E §Security) |
| Carve-outs | Google Cloud (infrastructure, physical — AX-PHY-001), model providers via Vertex AI, Keycloak hosting if managed | Subservice organisations: carve-out method with complementary subservice organisation controls (CSOCs) listed |
| Excluded | BYOC data planes run in customer clouds | Customer-operated; the provider supplies complementary user entity controls (CUECs) list |
| Path | Readiness → internal testing (≥1 quarter of evidence) → Type 1 → Type 2 (6-month first period) | Avoids a Type 2 period starting before evidence automation exists |

## 3. Readiness sequence

1. Approve scope, system description boundaries and owner roles (AX-GOV-001/002).
2. Approve the 12 policies in `compliance/policies/` (all DRAFT today) and record approvals/acknowledgements in PostgreSQL (`policy_approvals`, `policy_acknowledgements`).
3. Turn on automated evidence (see `EVIDENCE_MODEL.md`): CI gate results, access reviews, offboarding, backups/restores, change approvals, incidents.
4. Run internal control tests per control `test_procedure`; record `test_runs` + `evidence_items` (sha256, environment, emulator|real|local). Emulator evidence never counts for access-control criteria (CC6.x) — see `CLOUD_CONTROL_MATRIX.md`.
5. Gap remediation; pen test by an outside tester with serious findings fixed (also a pre-real-data gate in MOTHER_E2E).
6. Select CPA firm; readiness assessment; Type 1; start Type 2 observation window.

## 4. Criterion → AX control mapping

Criterion topics are short paraphrases written by the provider. Result for every row: **Not tested**.

| Criterion | Area | Topic (paraphrased) | AX controls | Result |
|---|---|---|---|---|
| CC1.1 | Control environment | Commitment to integrity and ethical values | AX-GOV-002, AX-GOV-009 | Not tested |
| CC1.2 | Control environment | Board/oversight body independence and oversight of controls | **GAP — no AX control mapped** | Not tested |
| CC1.3 | Control environment | Structures, reporting lines, authorities and responsibilities | AX-GOV-002 | Not tested |
| CC1.4 | Control environment | Attracting, developing and retaining competent people | AX-HR-001, AX-HR-002, AX-HR-003 | Not tested |
| CC1.5 | Control environment | Holding individuals accountable for control responsibilities | **GAP — no AX control mapped** | Not tested |
| CC2.1 | Communication & information | Quality information to support controls | AX-GOV-001 | Not tested |
| CC2.2 | Communication & information | Internal communication of objectives and responsibilities | AX-GOV-003, AX-HR-002, AX-HR-003, AX-HR-007 | Not tested |
| CC2.3 | Communication & information | Communication with external parties | AX-GOV-010, AX-GOV-011, AX-SUP-007, AX-AIG-005, AX-EVAL-005 | Not tested |
| CC3.1 | Risk assessment | Objectives specified clearly enough to identify risks | AX-GOV-001, AX-GOV-010, AX-RISK-001 | Not tested |
| CC3.2 | Risk assessment | Risk identification and analysis | AX-RISK-001, AX-RISK-002, AX-RISK-005, AX-SDLC-001 | Not tested |
| CC3.3 | Risk assessment | Fraud risk consideration | AX-RISK-003 | Not tested |
| CC3.4 | Risk assessment | Assessment of significant changes | AX-RISK-004 | Not tested |
| CC4.1 | Monitoring | Ongoing and/or separate evaluations of controls | AX-GOV-006, AX-TEN-007, AX-VUL-005, AX-VUL-009, AX-EVAL-003 | Not tested |
| CC4.2 | Monitoring | Communication and remediation of control deficiencies | AX-GOV-007, AX-GOV-008 | Not tested |
| CC5.1 | Control activities | Selection of control activities that mitigate risk | AX-GOV-004, AX-RISK-002 | Not tested |
| CC5.2 | Control activities | General controls over technology | **GAP — no AX control mapped** | Not tested |
| CC5.3 | Control activities | Deployment through policies and procedures | AX-GOV-003 | Not tested |
| CC6.1 | Logical & physical access | Logical access security architecture over protected assets | AX-AST-001, AX-IAM-001, AX-IAM-002, AX-IAM-003, AX-IAM-004, AX-IAM-005, AX-IAM-006, AX-IAM-007, AX-IAM-010, AX-IAM-012, AX-AUTHZ-001, AX-AUTHZ-002, AX-AUTHZ-003, AX-AUTHZ-004, AX-AUTHZ-005, AX-AUTHZ-006, AX-AUTHZ-007, AX-TEN-001, AX-TEN-002, AX-TEN-003, AX-TEN-004, AX-TEN-005, AX-TEN-006, AX-CRY-001, AX-CRY-002, AX-CRY-003, AX-CRY-004, AX-SEC-001, AX-SEC-003, AX-SEC-004, AX-SEC-005, AX-LOG-006, AX-AGT-002, AX-AGT-005, AX-AGT-006, AX-AGT-010, AX-CLD-009 | Not tested |
| CC6.2 | Logical & physical access | User registration and authorisation before access | AX-HR-005, AX-IAM-006, AX-IAM-008, AX-IAM-011, AX-AUTHZ-007 | Not tested |
| CC6.3 | Logical & physical access | Role-based access changes and removal; least privilege | AX-HR-005, AX-IAM-008, AX-IAM-010, AX-IAM-011, AX-AUTHZ-001, AX-TEN-003, AX-AGT-003 | Not tested |
| CC6.4 | Logical & physical access | Physical access restriction | AX-PHY-001, AX-PHY-002 | Not tested |
| CC6.5 | Logical & physical access | Secure disposal / removal of protections on retired assets | AX-AST-007 | Not tested |
| CC6.6 | Logical & physical access | Protection against threats from outside system boundaries | AX-IAM-012, AX-NET-001, AX-NET-002, AX-NET-003, AX-NET-004, AX-CLD-008 | Not tested |
| CC6.7 | Logical & physical access | Restriction of data transmission, movement and removal | AX-AST-006, AX-CRY-001, AX-CLD-003 | Not tested |
| CC6.8 | Logical & physical access | Prevention/detection of unauthorised or malicious software | AX-HR-006, AX-VUL-008, AX-AGT-001, AX-AGT-012 | Not tested |
| CC7.1 | System operations | Detection of configuration changes and new vulnerabilities | AX-TEN-007, AX-VUL-001, AX-VUL-002, AX-VUL-003, AX-VUL-004, AX-VUL-005, AX-VUL-007, AX-SDLC-003, AX-SDLC-006, AX-CHG-002, AX-AGT-001, AX-CLD-008 | Not tested |
| CC7.2 | System operations | Monitoring for anomalies indicating malicious acts or errors | AX-AUTHZ-008, AX-LOG-001, AX-LOG-002, AX-LOG-003, AX-LOG-004, AX-LOG-007 | Not tested |
| CC7.3 | System operations | Evaluation of security events to decide if they are incidents | AX-LOG-001, AX-LOG-004, AX-INC-001, AX-INC-002 | Not tested |
| CC7.4 | System operations | Incident response programme execution | AX-CHG-005, AX-INC-001, AX-INC-003, AX-INC-004, AX-INC-006, AX-INC-007 | Not tested |
| CC7.5 | System operations | Recovery from identified incidents | AX-BCDR-001, AX-BCDR-004, AX-INC-005 | Not tested |
| CC8.1 | Change management | Authorise, design, test, approve and implement changes | AX-GOV-004, AX-SEC-002, AX-VUL-002, AX-VUL-004, AX-SDLC-001, AX-SDLC-002, AX-SDLC-004, AX-SDLC-006, AX-SDLC-008, AX-SDLC-010, AX-CHG-001, AX-CHG-002, AX-CHG-003, AX-CHG-004, AX-CHG-005 | Not tested |
| CC9.1 | Risk mitigation | Mitigation of business-disruption risks | AX-BCDR-003 | Not tested |
| CC9.2 | Risk mitigation | Vendor and business-partner risk management | AX-SUP-001, AX-SUP-002, AX-SUP-003, AX-SUP-005, AX-SUP-006, AX-DORA-002 | Not tested |
| A1.1 | Availability | Capacity management against commitments | AX-NET-004, AX-BCDR-005, AX-AGT-009 | Not tested |
| A1.2 | Availability | Environmental protections, backup and recovery infrastructure | AX-BCDR-001, AX-BCDR-003, AX-BCDR-006, AX-CLD-004 | Not tested |
| A1.3 | Availability | Testing of recovery plan procedures | AX-BCDR-002, AX-BCDR-004 | Not tested |
| C1.1 | Confidentiality | Identification and maintenance of confidential information | AX-GOV-011, AX-AST-004, AX-PRIV-011, AX-DATA-005, AX-CLD-003, AX-CLD-010 | Not tested |
| C1.2 | Confidentiality | Disposal of confidential information | AX-PRIV-008, AX-DATA-001, AX-CLD-011, AX-DATA-007 | Not tested |
| PI1.1 | Processing integrity | Definitions of data processed and product specifications | AX-AGT-008 | Not tested |
| PI1.2 | Processing integrity | Complete, accurate input controls | **GAP — no AX control mapped** | Not tested |
| PI1.3 | Processing integrity | Complete, accurate, timely processing | AX-AGT-007 | Not tested |
| PI1.4 | Processing integrity | Complete, accurate, timely output delivery | **GAP — no AX control mapped** | Not tested |
| PI1.5 | Processing integrity | Storage of inputs and outputs completely and accurately | AX-AGT-008 | Not tested |
| P1.1 | Privacy | Notice of privacy practices | AX-PRIV-001, AX-PRIV-002, AX-PRIV-005, AX-PRIV-009 | Not tested |
| P2.1 | Privacy | Choice and consent | AX-PRIV-009 | Not tested |
| P3.1 | Privacy | Collection consistent with objectives | AX-PRIV-003 | Not tested |
| P3.2 | Privacy | Explicit consent where required for collection | **GAP — no AX control mapped** | Not tested |
| P4.1 | Privacy | Use limited to stated purposes | AX-PRIV-003, AX-PRIV-004, AX-CLD-005 | Not tested |
| P4.2 | Privacy | Retention | AX-SEC-004, AX-PRIV-011, AX-DATA-001, AX-DATA-007 | Not tested |
| P4.3 | Privacy | Secure disposal | AX-PRIV-006 | Not tested |
| P5.1 | Privacy | Data subject access | AX-PRIV-006 | Not tested |
| P5.2 | Privacy | Correction of personal information | AX-PRIV-006 | Not tested |
| P6.1 | Privacy | Disclosure to third parties with consent | AX-PRIV-007, AX-PRIV-008 | Not tested |
| P6.2 | Privacy | Record of authorised disclosures | **GAP — no AX control mapped** | Not tested |
| P6.3 | Privacy | Record of unauthorised disclosures | AX-INC-003 | Not tested |
| P6.4 | Privacy | Third-party privacy commitments | **GAP — no AX control mapped** | Not tested |
| P6.5 | Privacy | Third-party notification of unauthorised disclosures | **GAP — no AX control mapped** | Not tested |
| P6.6 | Privacy | Breach notification to affected parties | **GAP — no AX control mapped** | Not tested |
| P6.7 | Privacy | Accounting of disclosures on request | **GAP — no AX control mapped** | Not tested |
| P7.1 | Privacy | Quality: accurate, complete, relevant personal information | **GAP — no AX control mapped** | Not tested |
| P8.1 | Privacy | Inquiries, complaints and disputes | **GAP — no AX control mapped** | Not tested |

## 5. Gaps found by the mapping

- Criteria with **no AX control mapped**: CC1.2, CC1.5, CC5.2, PI1.2, PI1.4, P3.2, P6.2, P6.4, P6.5, P6.6, P6.7, P7.1, P8.1.
- CC1.2 (oversight body) and CC1.5 (accountability): the provider has no board-level security oversight record or performance-accountability process yet — add to AX-GOV-002/AX-GOV-007 when the governance structure exists.
- CC5.2 (technology general controls): covered in substance by IAM/SDLC/CHG controls but not explicitly mapped — map AX-SDLC-002, AX-CHG-001, AX-IAM-010 at next matrix revision.
- Processing Integrity and Privacy gaps are acceptable only if those categories stay out of scope (Section 2).
- Every mapped control is still **Not tested**; most are not implemented (see `gaps` column of the CSV).

## 6. Evidence Type 2 auditors typically sample (Axiom source)

| Evidence | Axiom table / source | Control |
|---|---|---|
| Quarterly access reviews | `access_reviews` | AX-IAM-011 |
| Joiner/leaver records | `offboarding_records` | AX-HR-005 |
| Change approvals (second-person release approval) | GitHub PR reviews → `evidence_items` | AX-SDLC-002, AX-CHG-001 |
| Vulnerability scans and remediation | CI (cargo-audit, cargo-deny, Trivy, Semgrep, Gitleaks) → `test_runs` | AX-VUL-001..004, AX-SEC-002 |
| Backup + restore tests | restore drill reports | AX-BCDR-001/002 |
| Incidents and post-mortems | `incidents` | AX-INC-001..007 |
| Policy approvals/acknowledgements | `policy_approvals`, `policy_acknowledgements` | AX-GOV-003, AX-HR-003 |
| Risk assessment | `risk_register` | AX-RISK-001/002 |
| Vendor reviews | `subprocessors`, supplier assessments | AX-SUP-001..007 |
