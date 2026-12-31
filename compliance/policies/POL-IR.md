# POL-IR — Incident Response Policy

| Field | Value |
|---|---|
| Status | **DRAFT — not approved, not in effect** |
| Version | 0.1 |
| Policy owner (role) | CISO |
| Approver (role) | CEO |
| Effective date | _Not set. Set on approval and recorded in `policy_versions.effective_from`_ |
| Next review | 12 months after effective date, or on material change |
| Last edited | 2026-12-30 |
| Related controls | AX-LOG-001, AX-LOG-002, AX-LOG-003, AX-LOG-004, AX-LOG-005, AX-LOG-006, AX-LOG-007, AX-INC-001, AX-INC-002, AX-INC-003, AX-INC-004, AX-INC-005, AX-INC-006, AX-INC-007 |

> This is a template prepared for the provider's management. Values marked *(proposed)* are starting points, not decisions. Approval, acknowledgements and effective dates are recorded in PostgreSQL (`policy_approvals`, `policy_acknowledgements`, `policy_versions`; see `compliance/EVIDENCE_MODEL.md`). A draft policy is not evidence that a control operates.

## 1. Purpose and scope

Detect, respond to, notify about and learn from security, privacy and AI incidents.

## 2. Policy statements

1. Severity levels sev1–sev4, each with a defined response. The incident commander comes from the CISO rota.
2. Every incident is recorded with timestamps for aware, confirmed, contained, resolved and notified. Exercises are recorded too and flagged.
3. Customer notice: the provider commits by contract to notify affected customers of a confirmed breach within 24 hours of confirmation. Initial notice wording should run from awareness of a likely breach (pending counsel).
4. GDPR: as processor, the provider notifies controllers without undue delay. As controller, it notifies the DPC within 72 hours of awareness where required, and informs individuals when the risk is high. Breaches are recorded even when no notification is required.
5. DORA customers: financial entities get early information under their addendum so they can meet their own 4-hour/24-hour initial reporting.
6. The provider does not promise 24×7 monitoring. Detection hours and automated high-severity alerts are documented.
7. AI incidents (harmful output, hallucination with customer impact, prompt-injection exploitation) follow the same process. The agent kill switch may be used at once.
8. Evidence is preserved: logs, snapshots and chain of custody.
9. A post-incident review happens within 10 business days for sev1/sev2 (proposed). Corrective actions are tracked.
10. Tabletop exercises at least twice a year, including one AI scenario and one customer-exit/data-loss scenario.

## 3. Roles and responsibilities

- **Owner (CISO):** maintains this policy, checks that it operates, and reports exceptions.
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
