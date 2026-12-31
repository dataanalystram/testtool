# POL-AIG — AI Governance Policy

| Field | Value |
|---|---|
| Status | **DRAFT — not approved, not in effect** |
| Version | 0.1 |
| Policy owner (role) | AI Governance Lead |
| Approver (role) | CEO |
| Effective date | _Not set. Set on approval and recorded in `policy_versions.effective_from`_ |
| Next review | 12 months after effective date, or on material change |
| Last edited | 2026-12-30 |
| Related controls | AX-GOV-001, AX-GOV-002, AX-GOV-003, AX-GOV-004, AX-GOV-005, AX-GOV-006, AX-GOV-007, AX-GOV-008, AX-GOV-009, AX-GOV-010, AX-GOV-011, AX-RISK-001, AX-RISK-002, AX-RISK-003, AX-RISK-004, AX-RISK-005, AX-RISK-006, AX-AIG-001, AX-AIG-002, AX-AIG-003, AX-AIG-004, AX-AIG-005, AX-AIG-006, AX-AIG-007, AX-AIG-008, AX-AIG-009, AX-AIG-010, AX-AIG-011, AX-AIG-012, AX-AGT-001, AX-AGT-002, AX-AGT-003, AX-AGT-004, AX-AGT-005, AX-AGT-006, AX-AGT-007, AX-AGT-008, AX-AGT-009, AX-AGT-010, AX-AGT-011, AX-AGT-012, AX-AGT-013, AX-AGT-014, AX-AGT-015, AX-AGT-016, AX-AGT-017, AX-EVAL-001, AX-EVAL-002, AX-EVAL-003, AX-EVAL-004, AX-EVAL-005, AX-AIG-013, AX-AIG-014 |

> This is a template prepared for the provider's management. Values marked *(proposed)* are starting points, not decisions. Approval, acknowledgements and effective dates are recorded in PostgreSQL (`policy_approvals`, `policy_acknowledgements`, `policy_versions`; see `compliance/EVIDENCE_MODEL.md`). A draft policy is not evidence that a control operates.

## 1. Purpose and scope

Govern how the provider designs, buys, deploys, evaluates and monitors AI in Axiom (ISO/IEC 42001 AIMS, EU AI Act, AIUC-1).

## 2. Policy statements

1. Every AI system is recorded in the AI inventory with purpose, the provider's role (provider, downstream provider or deployer), model, processing region, provider prompt-retention terms, AI Act class and owner.
2. Use-case intake screens each case against AI Act Article 5 prohibitions and Annex III high-risk areas. Employment uses (Annex III point 4, obligations from 2 Dec 2027) are not offered.
3. An AI risk assessment and an AI impact assessment (effects on individuals, groups and society) are done before deployment and on material change.
4. The AI never types a number: code fills stored values, and any sentence whose source does not exist is rejected. Explanations carry a visible 'Written by AI' label and a machine-readable mark (Art.50).
5. Customer text goes only to approved models that process in the EU and do not retain prompts by default. Models with default prompt retention are not used for customer text.
6. No training on customer data unless that customer asks in writing. The resulting model is kept for that customer only.
7. Agent security: retrieved content is untrusted; permissions are enforced outside the model; high-impact actions need human approval; execution limits apply; a kill switch exists; memory is isolated per tenant.
8. Evaluations run on every change to models, prompts, workflows, tools, permissions, retrieval, memory, connectors or execution infrastructure, and at least quarterly. Results are stored in ai_evaluations.
9. Third-party AIUC-1 testing happens on the cadence the standard requires once the provider seeks certification. Results are shared with customers through the gated trust portal.
10. People sample AI answers every week. Concerns about AI can be reported through a named channel and are tracked to resolution.
11. All staff complete AI literacy training (AI Act Art.4).

## 3. Roles and responsibilities

- **Owner (AI Governance Lead):** maintains this policy, checks that it operates, and reports exceptions.
- **Approver (CEO):** approves versions and accepts residual risk.
- **All in-scope staff and contractors:** read and acknowledge each approved version, and follow it.

## 4. Exceptions

Exceptions are requested in writing, risk-assessed, time-limited (maximum 12 months), approved by the approver, and recorded in the risk register with compensating controls.

## 5. Compliance and evidence

Operation of this policy is shown by evidence linked to the related controls above. Non-compliance is handled under the disciplinary process or the contract.

## 6. Version history

| Version | Date | Author (role) | Change | Approved by |
|---|---|---|---|---|
| 0.1 | 2026-12-30 | Compliance research (draft) | Initial template | — |
