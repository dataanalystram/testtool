# POL-CHG — Change Management Policy

| Field | Value |
|---|---|
| Status | **DRAFT — not approved, not in effect** |
| Version | 0.1 |
| Policy owner (role) | Head of Platform Engineering |
| Approver (role) | CISO |
| Effective date | _Not set. Set on approval and recorded in `policy_versions.effective_from`_ |
| Next review | 12 months after effective date, or on material change |
| Last edited | 2026-12-30 |
| Related controls | AX-CHG-001, AX-CHG-002, AX-CHG-003, AX-CHG-004, AX-CHG-005 |

> This is a template prepared for the provider's management. Values marked *(proposed)* are starting points, not decisions. Approval, acknowledgements and effective dates are recorded in PostgreSQL (`policy_approvals`, `policy_acknowledgements`, `policy_versions`; see `compliance/EVIDENCE_MODEL.md`). A draft policy is not evidence that a control operates.

## 1. Purpose and scope

Control changes to code, infrastructure, configuration, AI systems and customer deployments.

## 2. Policy statements

1. All production changes go through version control and CI/CD. Manual changes are allowed only as logged break-glass actions, reconciled afterwards.
2. Infrastructure is code (OpenTofu): plan is reviewed, and apply against real cloud needs approval. Drift is detected and corrected.
3. Standard, normal and emergency changes are defined. Emergency changes are reviewed after the fact within 2 business days (proposed).
4. AI changes (model, prompt, tool, permission, retrieval, memory) trigger evaluations, and an approval is recorded before rollout.
5. BYOC and dedicated upgrades are signed, announced, staged and reversible, within customer-approved windows.
6. Operating procedures (runbooks) are version-controlled and reviewed yearly.

## 3. Roles and responsibilities

- **Owner (Head of Platform Engineering):** maintains this policy, checks that it operates, and reports exceptions.
- **Approver (CISO):** approves versions and accepts residual risk.
- **All in-scope staff and contractors:** read and acknowledge each approved version, and follow it.

## 4. Exceptions

Exceptions are requested in writing, risk-assessed, time-limited (maximum 12 months), approved by the approver, and recorded in the risk register with compensating controls.

## 5. Compliance and evidence

Operation of this policy is shown by evidence linked to the related controls above. Non-compliance is handled under the disciplinary process or the contract.

## 6. Version history

| Version | Date | Author (role) | Change | Approved by |
|---|---|---|---|---|
| 0.1 | 2026-12-30 | Compliance research (draft) | Initial template | — |
