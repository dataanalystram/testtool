# ISO/IEC 42001:2023 Readiness — Axiom AI Management System (AIMS)

> **Status: READINESS WORKING DRAFT — reviewed 2026-12-30.** Every control referenced here is **Not tested**. Nothing in this document states or implies that the provider or Axiom is compliant, certified or attested. Readiness (controls designed and documented) ≠ internal control testing (the provider tests its own controls and keeps evidence) ≠ independent assessment (performed only by an external, qualified auditor or certification body). Standard requirements are paraphrased; consult the purchased standard for authoritative text.

## 1. Facts

- ISO/IEC 42001:2023 specifies requirements for an AI management system; same harmonised clause 4–10 structure as ISO/IEC 27001, so the provider should run one integrated management system (shared scope statement, risk method, internal audit, management review).
- Annex A lists reference controls (38 in nine areas); Annex B gives implementation guidance. Topic labels below are the provider's paraphrases.
- Certification is by an accredited certification body; ISO/IEC 42006 sets requirements for bodies auditing AIMS. Readiness ≠ certification.
- The provider's role: AI *provider* (Axiom agents, Rosetta interpretation, discovery, summaries) and AI *user* of third-party GPAI models (Claude Sonnet/Haiku via Google Cloud — internal source). AIMS scope must cover both roles.

## 2. AI system inventory seed (for `ai_inventory`)

| AI system | Purpose | Model source | Customer data in prompts | AI Act view (draft) |
|---|---|---|---|---|
| Account explanation writer (April 2027) | Writes one explanation from a prepared brief; code fills numbers/names | Third-party GPAI (Claude Sonnet/Haiku, EU processing) | Brief with listed fields only; owner name replaced by placeholder | Limited risk; Art.50(2) marking likely (AX-AIG-013) |
| Ontology/schema discovery | Proposes mappings from connector schemas | Third-party GPAI or small classifier | Schema metadata, sample values (synthetic in tests) | Minimal risk (internal analytical) — confirm |
| Agent Studio agents (post-launch) | Read-only tool calls; later gated actions | Configurable via model gateway | Tenant data via authorised tools | Depends on use case — intake screening AX-AIG-007/008/014 |
| Small sort/classify models | Classify, never write | Open-weight (e.g., Apache-2.0 licensed) | Tenant data, in tenant boundary | Minimal risk |

## 3. Clauses 4–10

| Clause | AX controls | Result |
|---|---|---|
| 4 | AX-AIG-008, AX-GOV-001, AX-GOV-010 | Not tested |
| 5 | AX-AIG-001, AX-GOV-002, AX-GOV-003 | Not tested |
| 6 | AX-AIG-001, AX-RISK-001, AX-RISK-002, AX-RISK-005, AX-RISK-006 | Not tested |
| 7 | AX-HR-003 | Not tested |
| 8 | AX-RISK-002, AX-RISK-004, AX-RISK-005 | Not tested |
| 9 | AX-AIG-011, AX-GOV-006, AX-GOV-007 | Not tested |
| 10 | AX-GOV-008, AX-GOV-009 | Not tested |

## 4. Annex A reference controls → AX controls

| Annex A | Area | Topic (paraphrased) | AX controls | Result |
|---|---|---|---|---|
| A.2.2 | Policies related to AI | AI policy | AX-AIG-001, AX-GOV-003 | Not tested |
| A.2.3 | Policies related to AI | Alignment with other organisational policies | **GAP — no AX control mapped** | Not tested |
| A.2.4 | Policies related to AI | Review of the AI policy | AX-AIG-001, AX-GOV-003 | Not tested |
| A.3.2 | Internal organisation | AI roles and responsibilities | AX-AIG-003, AX-GOV-002 | Not tested |
| A.3.3 | Internal organisation | Reporting of concerns | AX-HR-007 | Not tested |
| A.4.2 | Resources for AI systems | Resource documentation | AX-AIG-002, AX-AST-001 | Not tested |
| A.4.3 | Resources for AI systems | Data resources | **GAP — no AX control mapped** | Not tested |
| A.4.4 | Resources for AI systems | Tooling resources | **GAP — no AX control mapped** | Not tested |
| A.4.5 | Resources for AI systems | System and computing resources | AX-AIG-002, AX-AST-001 | Not tested |
| A.4.6 | Resources for AI systems | Human resources/competence | AX-HR-003 | Not tested |
| A.5.2 | Assessing impacts | Impact assessment process | AX-AIG-007, AX-PRIV-005, AX-RISK-005, AX-RISK-006 | Not tested |
| A.5.3 | Assessing impacts | Documentation of impact assessments | **GAP — no AX control mapped** | Not tested |
| A.5.4 | Assessing impacts | Impact on individuals/groups | **GAP — no AX control mapped** | Not tested |
| A.5.5 | Assessing impacts | Societal impacts | AX-RISK-006 | Not tested |
| A.6.1.2 | AI system life cycle | Objectives for responsible development | AX-AIG-004 | Not tested |
| A.6.1.3 | AI system life cycle | Processes for responsible design and development | AX-AIG-004 | Not tested |
| A.6.2.2 | AI system life cycle | Requirements and specification | AX-AIG-004, AX-SDLC-001 | Not tested |
| A.6.2.3 | AI system life cycle | Design and development documentation | AX-SDLC-001 | Not tested |
| A.6.2.4 | AI system life cycle | Verification and validation | AX-AGT-001, AX-CHG-004, AX-EVAL-001, AX-EVAL-004 | Not tested |
| A.6.2.5 | AI system life cycle | Deployment | AX-EVAL-002 | Not tested |
| A.6.2.6 | AI system life cycle | Operation and monitoring | AX-AIG-011, AX-CHG-004 | Not tested |
| A.6.2.7 | AI system life cycle | Technical documentation | AX-AIG-002 | Not tested |
| A.6.2.8 | AI system life cycle | Event logs | AX-AIG-004, AX-LOG-001 | Not tested |
| A.7.2 | Data for AI systems | Data for development and enhancement | AX-AIG-010, AX-SDLC-009 | Not tested |
| A.7.3 | Data for AI systems | Acquisition of data | AX-DATA-003 | Not tested |
| A.7.4 | Data for AI systems | Data quality | AX-AST-004, AX-DATA-003 | Not tested |
| A.7.5 | Data for AI systems | Data provenance | AX-DATA-002 | Not tested |
| A.7.6 | Data for AI systems | Data preparation | AX-DATA-003 | Not tested |
| A.8.2 | Information for interested parties | System documentation and information for users | AX-AIG-005, AX-AIG-013, AX-EVAL-005 | Not tested |
| A.8.3 | Information for interested parties | External reporting | **GAP — no AX control mapped** | Not tested |
| A.8.4 | Information for interested parties | Communication of incidents | AX-INC-001 | Not tested |
| A.8.5 | Information for interested parties | Information for interested parties | AX-AIG-005, AX-EVAL-005 | Not tested |
| A.9.2 | Use of AI systems | Processes for responsible use | AX-AGT-004, AX-AIG-006, AX-AST-002 | Not tested |
| A.9.3 | Use of AI systems | Objectives for responsible use | AX-INC-006 | Not tested |
| A.9.4 | Use of AI systems | Intended use | AX-AIG-006, AX-AIG-008, AX-AIG-014 | Not tested |
| A.10.2 | Third-party and customer relationships | Allocating responsibilities | AX-AIG-003, AX-SUP-002 | Not tested |
| A.10.3 | Third-party and customer relationships | Suppliers | AX-AIG-009, AX-AIG-012, AX-SUP-002 | Not tested |
| A.10.4 | Third-party and customer relationships | Customers | AX-AIG-005, AX-AIG-008 | Not tested |

## 5. Gaps

- Annex A controls with no AX control mapped: A.2.3, A.4.3, A.4.4, A.5.3, A.5.4, A.8.3. Proposed fixes: A.2.3 → AX-GOV-003 (policy alignment review); A.4.3/A.4.4 → AX-DATA-002 catalog + AX-AIG-004 lifecycle docs (data and tooling resource records); A.5.3/A.5.4 → AX-RISK-006 (store each AI impact assessment in `ai_evaluations`/`risk_register` with individual-impact section); A.8.3 → AX-EVAL-005 + trust portal external reporting.
- No AI policy approved (POL-AIG is DRAFT), no AI impact assessment performed, AI inventory not populated, no AI objectives set.
- Model-provider retention claims (e.g., default prompt retention on some models) are taken from an internal document and are not independently verified (AX-CLD-010 gap).
- Statement of Applicability for Annex A controls not drafted; exclusions must be justified.
