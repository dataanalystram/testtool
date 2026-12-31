# ISO/IEC 27001:2022 Readiness — Axiom ISMS

> **Status: READINESS WORKING DRAFT — reviewed 2026-12-30.** Every control referenced here is **Not tested**. Nothing in this document states or implies that the provider or Axiom is compliant, certified or attested. Readiness (controls designed and documented) ≠ internal control testing (the provider tests its own controls and keeps evidence) ≠ independent assessment (performed only by an external, qualified auditor or certification body). Standard requirements are paraphrased; consult the purchased standard for authoritative text.

## 1. Certification facts

- Certification is granted only by a certification body accredited for ISO/IEC 27001 (accreditation per ISO/IEC 27006-1). Two-stage initial audit (Stage 1 documentation/readiness, Stage 2 implementation and effectiveness), then a three-year cycle with annual surveillance audits and recertification.
- Current edition: ISO/IEC 27001:2022 plus Amendment 1:2024 (adds climate-change consideration to context and interested-party clauses). Annex A has 93 controls in four themes; requirement text is paraphrased here and must be read from the purchased standard.
- Nothing here is a Statement of Applicability (SoA) approved by management; Section 4 is a **draft** SoA input.

## 2. Proposed ISMS scope

"The design, development, operation and support of the Axiom platform (control plane and provider-managed SaaS data planes in Google Cloud europe-west1), including the people, processes and supporting suppliers." BYOC customer-run data planes are out of scope except for provider-supplied artefacts (images, IaC modules, upgrade process — AX-CHG-003).

## 3. Management-system clauses 4–10

| Clause | Topic (paraphrased) | AX controls | Result |
|---|---|---|---|
| 4 | Context, interested parties, scope, ISMS | AX-GOV-001 | Not tested |
| 5 | Leadership, policy, roles | AX-GOV-002, AX-GOV-003 | Not tested |
| 6 | Planning: risk assessment/treatment, objectives, changes | AX-RISK-001, AX-RISK-002 | Not tested |
| 7 | Support: resources, competence, awareness, communication, documented information | AX-GOV-003, AX-HR-003 | Not tested |
| 8 | Operation: planning, risk assessment and treatment execution | AX-RISK-001, AX-RISK-002, AX-RISK-004 | Not tested |
| 9 | Performance evaluation: monitoring, internal audit, management review | AX-GOV-006, AX-GOV-007 | Not tested |
| 10 | Improvement: nonconformity, corrective action, continual improvement | AX-GOV-008 | Not tested |

## 4. Draft Statement of Applicability input (Annex A, 93 controls)

Applicability is a **proposal**; justification and implementation status must be approved by management. Control titles are not reproduced; the AX control titles are the provider's own.

| Annex A | Theme | Proposed applicability | AX controls (the provider's titles) | Result |
|---|---|---|---|---|
| A.5.1 | Organisational | Applicable | AX-GOV-003 Policy framework and versioning | Not tested |
| A.5.2 | Organisational | Applicable | AX-GOV-002 Management commitment and roles | Not tested |
| A.5.3 | Organisational | Applicable | AX-GOV-004 Segregation of duties; AX-RISK-003 Fraud and insider-threat risk | Not tested |
| A.5.4 | Organisational | Applicable | AX-GOV-002 Management commitment and roles | Not tested |
| A.5.5 | Organisational | Applicable | AX-GOV-005 Contact with authorities and special interest groups | Not tested |
| A.5.6 | Organisational | Applicable | AX-GOV-005 Contact with authorities and special interest groups | Not tested |
| A.5.7 | Organisational | Applicable | AX-VUL-006 Threat intelligence | Not tested |
| A.5.8 | Organisational | Applicable | AX-SDLC-001 Secure development policy and threat modelling | Not tested |
| A.5.9 | Organisational | Applicable | AX-AST-001 Asset inventory; AX-DATA-002 Data catalog and lineage | Not tested |
| A.5.10 | Organisational | Applicable | AX-AST-002 Acceptable use of assets; AX-GOV-011 Compliance and trust portal access control | Not tested |
| A.5.11 | Organisational | Applicable | AX-AST-003 Return of assets; AX-HR-005 Offboarding and access removal | Not tested |
| A.5.12 | Organisational | Applicable | AX-AST-004 Data classification scheme; AX-DATA-006 Data storage security documentation | Not tested |
| A.5.13 | Organisational | Applicable | AX-AST-005 Labelling and handling | Not tested |
| A.5.14 | Organisational | Applicable | AX-AST-006 Information transfer; AX-CLD-003 Control/data plane separation; AX-GOV-011 Compliance and trust portal access control | Not tested |
| A.5.15 | Organisational | Applicable | AX-AUTHZ-001 Central default-deny authorization layer; AX-AUTHZ-002 RBAC + ABAC + ReBAC; AX-AUTHZ-005 Source permission inheritance for connected data; AX-AUTHZ-007 Temporary delegation and explicit cross-tenant access; AX-IAM-012 Restricted support access (BYOC/dedicated) | Not tested |
| A.5.16 | Organisational | Applicable | AX-IAM-001 Central identity provider (Keycloak, OIDC); AX-IAM-005 Enterprise SSO federation; AX-IAM-007 Agent identities | Not tested |
| A.5.17 | Organisational | Applicable | AX-CLD-009 Customer-managed secrets in BYOC; AX-IAM-005 Enterprise SSO federation; AX-IAM-006 Service accounts and workload identity; AX-IAM-009 Secure account recovery; AX-SEC-001 Secret manager integration; AX-SEC-003 Connector credential vaulting; AX-SEC-005 Credential rotation and short-lived credentials | Not tested |
| A.5.18 | Organisational | Applicable | AX-HR-005 Offboarding and access removal; AX-IAM-011 User access reviews | Not tested |
| A.5.19 | Organisational | Applicable | AX-SUP-001 Supplier inventory and risk tiering; AX-SUP-002 Supplier due diligence incl. model providers | Not tested |
| A.5.20 | Organisational | Applicable | AX-SUP-002 Supplier due diligence incl. model providers; AX-SUP-003 Supplier agreements | Not tested |
| A.5.21 | Organisational | Applicable | AX-SDLC-003 SBOM generation; AX-SUP-004 ICT supply chain security | Not tested |
| A.5.22 | Organisational | Applicable | AX-LOG-007 Third-party/API access monitoring; AX-SUP-005 Supplier monitoring and review | Not tested |
| A.5.23 | Organisational | Applicable | AX-CLD-001 Provider-neutral core (trait abstraction); AX-CLD-008 Cloud security posture baselines; AX-CLD-010 EU data residency: Google Cloud europe-west1 (St. Ghislain, Belgium); AX-CLD-011 EU Data Act cloud switching and exit; AX-SUP-006 Cloud services security | Not tested |
| A.5.24 | Organisational | Applicable | AX-INC-001 Incident response plan | Not tested |
| A.5.25 | Organisational | Applicable | AX-INC-002 Event assessment and classification | Not tested |
| A.5.26 | Organisational | Applicable | AX-INC-001 Incident response plan; AX-INC-003 Breach notification; AX-INC-007 Contractual 24-hour breach notice to customers | Not tested |
| A.5.27 | Organisational | Applicable | AX-INC-005 Lessons learned | Not tested |
| A.5.28 | Organisational | Applicable | AX-INC-004 Evidence collection and forensics | Not tested |
| A.5.29 | Organisational | Applicable | AX-BCDR-003 RTO/RPO and BIA; AX-BCDR-007 ICT readiness and security during disruption | Not tested |
| A.5.30 | Organisational | Applicable | AX-BCDR-002 Restore testing; AX-BCDR-003 RTO/RPO and BIA; AX-BCDR-004 Disaster recovery exercises | Not tested |
| A.5.31 | Organisational | Applicable | AX-GOV-010 Regulatory and contractual requirements register | Not tested |
| A.5.32 | Organisational | Applicable | AX-SDLC-005 Dependency licence review | Not tested |
| A.5.33 | Organisational | Applicable | AX-DATA-001 Retention schedule; AX-DATA-007 Proposed retention schedule (Mother SaaS); AX-LOG-002 Append-only, tamper-evident audit (hash chain); AX-LOG-003 Immutable evidence retention | Not tested |
| A.5.34 | Organisational | Applicable | AX-CLD-010 EU data residency: Google Cloud europe-west1 (St. Ghislain, Belgium); AX-PRIV-004 Data protection by design and default | Not tested |
| A.5.35 | Organisational | Applicable | AX-GOV-006 Internal audit programme | Not tested |
| A.5.36 | Organisational | Applicable | AX-GOV-006 Internal audit programme | Not tested |
| A.5.37 | Organisational | Applicable | AX-CHG-005 Documented operating procedures | Not tested |
| A.6.1 | People | Applicable | AX-HR-001 Screening | Not tested |
| A.6.2 | People | Applicable | AX-HR-002 Terms of employment and confidentiality | Not tested |
| A.6.3 | People | Applicable | AX-HR-003 Security, privacy and AI literacy training | Not tested |
| A.6.4 | People | Applicable | AX-HR-004 Disciplinary process | Not tested |
| A.6.5 | People | Applicable | AX-HR-005 Offboarding and access removal | Not tested |
| A.6.6 | People | Applicable | AX-HR-002 Terms of employment and confidentiality | Not tested |
| A.6.7 | People | Applicable | AX-HR-006 Remote working and endpoint | Not tested |
| A.6.8 | People | Applicable | AX-HR-007 Security event reporting by staff | Not tested |
| A.7.1 | Physical | Applicable — largely inherited from Google Cloud (carve-out) | AX-PHY-001 Data-centre physical security (inherited) | Not tested |
| A.7.2 | Physical | Applicable — largely inherited from Google Cloud (carve-out) | AX-PHY-001 Data-centre physical security (inherited) | Not tested |
| A.7.3 | Physical | Applicable — largely inherited from Google Cloud (carve-out) | AX-PHY-001 Data-centre physical security (inherited) | Not tested |
| A.7.4 | Physical | Applicable — largely inherited from Google Cloud (carve-out) | AX-PHY-001 Data-centre physical security (inherited) | Not tested |
| A.7.5 | Physical | Applicable — largely inherited from Google Cloud (carve-out) | AX-PHY-001 Data-centre physical security (inherited) | Not tested |
| A.7.6 | Physical | Applicable — largely inherited from Google Cloud (carve-out) | AX-PHY-001 Data-centre physical security (inherited) | Not tested |
| A.7.7 | Physical | Applicable | AX-PHY-001 Data-centre physical security (inherited); AX-PHY-002 Office and endpoint physical controls | Not tested |
| A.7.8 | Physical | Applicable — largely inherited from Google Cloud (carve-out) | AX-PHY-001 Data-centre physical security (inherited) | Not tested |
| A.7.9 | Physical | Applicable | AX-PHY-002 Office and endpoint physical controls | Not tested |
| A.7.10 | Physical | Applicable | AX-AST-007 Media and storage handling | Not tested |
| A.7.11 | Physical | Applicable — largely inherited from Google Cloud (carve-out) | AX-PHY-001 Data-centre physical security (inherited) | Not tested |
| A.7.12 | Physical | Applicable — largely inherited from Google Cloud (carve-out) | AX-PHY-001 Data-centre physical security (inherited) | Not tested |
| A.7.13 | Physical | Applicable — largely inherited from Google Cloud (carve-out) | AX-PHY-001 Data-centre physical security (inherited) | Not tested |
| A.7.14 | Physical | Applicable | AX-AST-007 Media and storage handling | Not tested |
| A.8.1 | Technological | Applicable | AX-HR-006 Remote working and endpoint | Not tested |
| A.8.2 | Technological | Applicable | AX-AGT-003 Least-privilege agent scopes and delegation; AX-IAM-006 Service accounts and workload identity; AX-IAM-010 Privileged access management; AX-IAM-012 Restricted support access (BYOC/dedicated); AX-RISK-003 Fraud and insider-threat risk; AX-TEN-003 Restricted DB roles (no superuser/BYPASSRLS) | Not tested |
| A.8.3 | Technological | Applicable | AX-AUTHZ-001 Central default-deny authorization layer; AX-AUTHZ-003 Record-, field- and action-level permissions; AX-AUTHZ-004 No permission inheritance through graph edges; AX-AUTHZ-006 Authorization across search, vector, files, jobs, exports, caches; AX-IAM-003 Tenant identity derived from token, never client input; AX-TEN-001 Validated tenant_id on every tenant-owned row; AX-TEN-002 PostgreSQL RLS with FORCE ROW LEVEL SECURITY; AX-TEN-004 Connection pool context isolation; AX-TEN-005 Tenant-aware constraints and indexes; AX-TEN-006 Isolation beyond PostgreSQL | Not tested |
| A.8.4 | Technological | Applicable | AX-SDLC-002 Protected branches and mandatory review; AX-SDLC-007 Repository security posture; AX-SEC-002 Secret detection in Git and CI | Not tested |
| A.8.5 | Technological | Applicable | AX-IAM-001 Central identity provider (Keycloak, OIDC); AX-IAM-002 Server-side token validation; AX-IAM-004 Multi-factor authentication; AX-IAM-008 Session management and revocation | Not tested |
| A.8.6 | Technological | Applicable | AX-BCDR-005 Capacity management; AX-NET-004 DoS resilience and rate limiting | Not tested |
| A.8.7 | Technological | Applicable | AX-VUL-008 Protection against malware | Not tested |
| A.8.8 | Technological | Applicable | AX-VUL-001 Dependency vulnerability scanning; AX-VUL-003 Container image scanning; AX-VUL-005 Penetration testing and remediation SLAs; AX-VUL-007 Patch management | Not tested |
| A.8.9 | Technological | Applicable | AX-CHG-002 Configuration baselines and drift detection; AX-CLD-008 Cloud security posture baselines; AX-VUL-004 IaC scanning | Not tested |
| A.8.10 | Technological | Applicable | AX-AST-007 Media and storage handling; AX-CLD-011 EU Data Act cloud switching and exit; AX-DATA-001 Retention schedule; AX-DATA-006 Data storage security documentation; AX-DATA-007 Proposed retention schedule (Mother SaaS) | Not tested |
| A.8.11 | Technological | Applicable | AX-DATA-004 Data masking; AX-PRIV-011 PII protection in AI outputs and logs; AX-SEC-004 No sensitive data in logs | Not tested |
| A.8.12 | Technological | Applicable | AX-DATA-005 Data leakage prevention; AX-PRIV-011 PII protection in AI outputs and logs | Not tested |
| A.8.13 | Technological | Applicable | AX-BCDR-001 Backups; AX-BCDR-002 Restore testing | Not tested |
| A.8.14 | Technological | Applicable | AX-BCDR-006 Redundancy | Not tested |
| A.8.15 | Technological | Applicable | AX-AUTHZ-008 Authorization decision logging; AX-LOG-001 Audit event coverage; AX-LOG-002 Append-only, tamper-evident audit (hash chain); AX-LOG-006 Log access protection and minimisation; AX-SEC-004 No sensitive data in logs | Not tested |
| A.8.16 | Technological | Applicable | AX-LOG-004 Security monitoring and alerting; AX-LOG-007 Third-party/API access monitoring | Not tested |
| A.8.17 | Technological | Applicable | AX-LOG-005 Clock synchronisation | Not tested |
| A.8.18 | Technological | Applicable | AX-IAM-010 Privileged access management | Not tested |
| A.8.19 | Technological | Applicable | AX-VUL-007 Patch management | Not tested |
| A.8.20 | Technological | Applicable | AX-CRY-001 Encryption in transit; AX-NET-001 Network segmentation; AX-NET-002 Configurable egress control; AX-NET-004 DoS resilience and rate limiting | Not tested |
| A.8.21 | Technological | Applicable | AX-AST-006 Information transfer; AX-NET-003 Private endpoints and networking | Not tested |
| A.8.22 | Technological | Applicable | AX-CLD-003 Control/data plane separation; AX-NET-001 Network segmentation | Not tested |
| A.8.23 | Technological | Applicable | AX-NET-002 Configurable egress control; AX-NET-005 Web filtering for agent browsing tools | Not tested |
| A.8.24 | Technological | Applicable | AX-CRY-001 Encryption in transit; AX-CRY-002 Encryption at rest with envelope encryption; AX-CRY-003 Customer-managed keys (CMEK/BYOK); AX-CRY-004 Key lifecycle and rotation; AX-CRY-005 Approved cryptography only; crypto agility; AX-CRY-006 Post-quantum readiness assessment; AX-SEC-001 Secret manager integration | Not tested |
| A.8.25 | Technological | Applicable | AX-SDLC-001 Secure development policy and threat modelling | Not tested |
| A.8.26 | Technological | Applicable | AX-SDLC-001 Secure development policy and threat modelling | Not tested |
| A.8.27 | Technological | Applicable | AX-CLD-001 Provider-neutral core (trait abstraction); AX-SDLC-001 Secure development policy and threat modelling; AX-VUL-004 IaC scanning | Not tested |
| A.8.28 | Technological | Applicable | AX-SDLC-003 SBOM generation; AX-SDLC-004 Signed artefacts and build provenance; AX-SDLC-007 Repository security posture; AX-SDLC-008 Secure coding standard; AX-SEC-002 Secret detection in Git and CI; AX-VUL-002 SAST | Not tested |
| A.8.29 | Technological | Applicable | AX-CLD-002 Cloud contract tests (emulator + real); AX-SDLC-006 Security regression tests; AX-TEN-007 Two-tenant adversarial test suite; AX-VUL-002 SAST | Not tested |
| A.8.30 | Technological | Applicable | AX-SDLC-011 Outsourced and AI-assisted development | Not tested |
| A.8.31 | Technological | Applicable | AX-CLD-007 Test environment security; AX-SDLC-010 Separation of environments | Not tested |
| A.8.32 | Technological | Applicable | AX-CHG-001 Change management process; AX-CHG-003 Controlled BYOC/dedicated upgrades; AX-SDLC-002 Protected branches and mandatory review; AX-SDLC-004 Signed artefacts and build provenance | Not tested |
| A.8.33 | Technological | Applicable | AX-CLD-007 Test environment security; AX-SDLC-009 Test data protection | Not tested |
| A.8.34 | Technological | Applicable | AX-VUL-009 Protection during audit and security testing | Not tested |

## 5. Gaps

- Annex A controls with no AX control: none (93/93 referenced).
- Mandatory documented information not yet produced: approved scope, information security policy (DRAFT in `policies/`), risk assessment and treatment process + results, SoA, objectives, competence records, internal audit programme and results, management review results, nonconformity records.
- No internal audit has been performed; no management review has been held; no risk register entries are approved.
- Named role holders (CISO, DPO, AI Governance Lead) not appointed (AX-GOV-002 gap).

## 6. Path

1. Scope + policy approval → 2. Risk assessment (`risk_register`) and SoA → 3. Operate controls ≥ 3 months with evidence → 4. Internal audit (independent of the work audited) → 5. Management review → 6. Stage 1 → 7. Stage 2.
ISO/IEC 27701 (PIMS) can be added as an extension to the same audit later; ISO/IEC 42001 can be integrated using the shared clause 4–10 structure (see `ISO42001_READINESS.md`).
