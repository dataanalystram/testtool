# POL-SUP — Supplier Management Policy

| Field | Value |
|---|---|
| Status | **DRAFT — not approved, not in effect** |
| Version | 0.1 |
| Policy owner (role) | Compliance Lead |
| Approver (role) | CISO |
| Effective date | _Not set. Set on approval and recorded in `policy_versions.effective_from`_ |
| Next review | 12 months after effective date, or on material change |
| Last edited | 2026-12-30 |
| Related controls | AX-SUP-001, AX-SUP-002, AX-SUP-003, AX-SUP-004, AX-SUP-005, AX-SUP-006, AX-SUP-007, AX-CLD-001, AX-CLD-002, AX-CLD-003, AX-CLD-004, AX-CLD-005, AX-CLD-006, AX-CLD-007, AX-CLD-008, AX-CLD-009, AX-DORA-001, AX-DORA-002, AX-DORA-003, AX-DORA-004, AX-DORA-005, AX-DORA-006, AX-DORA-007, AX-CLD-010, AX-CLD-011 |

> This is a template prepared for the provider's management. Values marked *(proposed)* are starting points, not decisions. Approval, acknowledgements and effective dates are recorded in PostgreSQL (`policy_approvals`, `policy_acknowledgements`, `policy_versions`; see `compliance/EVIDENCE_MODEL.md`). A draft policy is not evidence that a control operates.

## 1. Purpose and scope

Manage risk from suppliers, subprocessors, cloud providers and AI model providers, and support customers in regulated sectors.

## 2. Policy statements

1. Every supplier is listed in the supplier/subprocessor register with risk tier, data categories, processing locations and transfer mechanism.
2. Due diligence before onboarding and yearly for high-tier suppliers: security reports (SOC 2/ISO), DPA terms, location, AI-specific terms (prompt retention, training use, model change notice).
3. Customers get advance notice of subprocessor changes and a right to object, per the DPA.
4. Cloud: Google Cloud EMEA Limited (a DORA-designated CTPP on the ESAs' 2025 and 2026 lists) is the primary infrastructure provider. Residency and deletion behaviour are documented, including provider deletion tails.
5. Financial-sector customers: a DORA Article 30 addendum, subcontracting transparency, register-of-information data, exit support and participation in resilience testing.
6. Supplier performance and security incidents are reviewed. Contracts include breach notification, audit or report rights, and exit.

## 3. Roles and responsibilities

- **Owner (Compliance Lead):** maintains this policy, checks that it operates, and reports exceptions.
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
