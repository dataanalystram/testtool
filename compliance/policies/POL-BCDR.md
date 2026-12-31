# POL-BCDR — Business Continuity & Disaster Recovery Policy

| Field | Value |
|---|---|
| Status | **DRAFT — not approved, not in effect** |
| Version | 0.1 |
| Policy owner (role) | SRE Lead |
| Approver (role) | CTO |
| Effective date | _Not set. Set on approval and recorded in `policy_versions.effective_from`_ |
| Next review | 12 months after effective date, or on material change |
| Last edited | 2026-12-30 |
| Related controls | AX-BCDR-001, AX-BCDR-002, AX-BCDR-003, AX-BCDR-004, AX-BCDR-005, AX-BCDR-006, AX-BCDR-007, AX-CLD-001, AX-CLD-002, AX-CLD-003, AX-CLD-004, AX-CLD-005, AX-CLD-006, AX-CLD-007, AX-CLD-008, AX-CLD-009, AX-DORA-001, AX-DORA-002, AX-DORA-003, AX-DORA-004, AX-DORA-005, AX-DORA-006, AX-DORA-007, AX-CLD-010, AX-CLD-011 |

> This is a template prepared for the provider's management. Values marked *(proposed)* are starting points, not decisions. Approval, acknowledgements and effective dates are recorded in PostgreSQL (`policy_approvals`, `policy_acknowledgements`, `policy_versions`; see `compliance/EVIDENCE_MODEL.md`). A draft policy is not evidence that a control operates.

## 1. Purpose and scope

Keep Axiom available and recoverable, and keep each customer recoverable on its own.

## 2. Policy statements

1. Business impact analysis sets RTO/RPO per service (proposed starting targets: RPO 15 minutes via point-in-time recovery, RTO 8 hours for a single customer data plane).
2. Cloud SQL edition, point-in-time recovery and deletion protection are set explicitly in IaC, because provider defaults differ.
3. One database server per customer allows a single customer to be restored without touching others. Restores are tested quarterly per environment, and at least one real restore happens before real data goes in.
4. Backups stay in approved EU locations. A second backup region (EU) is to be chosen when a large customer requires it.
5. Disaster recovery exercise yearly. Results, RTO/RPO achieved and corrective actions are recorded as evidence.
6. Control-plane loss must not stop data planes serving reads (BYOC and dedicated).
7. Security is maintained during disruption: no bypass of access controls during recovery.

## 3. Roles and responsibilities

- **Owner (SRE Lead):** maintains this policy, checks that it operates, and reports exceptions.
- **Approver (CTO):** approves versions and accepts residual risk.
- **All in-scope staff and contractors:** read and acknowledge each approved version, and follow it.

## 4. Exceptions

Exceptions are requested in writing, risk-assessed, time-limited (maximum 12 months), approved by the approver, and recorded in the risk register with compensating controls.

## 5. Compliance and evidence

Operation of this policy is shown by evidence linked to the related controls above. Non-compliance is handled under the disciplinary process or the contract.

## 6. Version history

| Version | Date | Author (role) | Change | Approved by |
|---|---|---|---|---|
| 0.1 | 2026-12-30 | Compliance research (draft) | Initial template | — |
