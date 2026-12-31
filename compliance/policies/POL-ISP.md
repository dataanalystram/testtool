# POL-ISP — Information Security Policy

| Field | Value |
|---|---|
| Status | **DRAFT — not approved, not in effect** |
| Version | 0.1 |
| Policy owner (role) | CISO |
| Approver (role) | CEO |
| Effective date | _Not set. Set on approval and recorded in `policy_versions.effective_from`_ |
| Next review | 12 months after effective date, or on material change |
| Last edited | 2026-12-30 |
| Related controls | AX-GOV-001, AX-GOV-002, AX-GOV-003, AX-GOV-004, AX-GOV-005, AX-GOV-006, AX-GOV-007, AX-GOV-008, AX-GOV-009, AX-GOV-010, AX-GOV-011, AX-RISK-001, AX-RISK-002, AX-RISK-003, AX-RISK-004, AX-RISK-005, AX-RISK-006, AX-HR-001, AX-HR-002, AX-HR-003, AX-HR-004, AX-HR-005, AX-HR-006, AX-HR-007, AX-LOG-001, AX-LOG-002, AX-LOG-003, AX-LOG-004, AX-LOG-005, AX-LOG-006, AX-LOG-007, AX-NET-001, AX-NET-002, AX-NET-003, AX-NET-004, AX-NET-005, AX-CLD-001, AX-CLD-002, AX-CLD-003, AX-CLD-004, AX-CLD-005, AX-CLD-006, AX-CLD-007, AX-CLD-008, AX-CLD-009, AX-PHY-001, AX-PHY-002, AX-CLD-010, AX-CLD-011 |

> This is a template prepared for the provider's management. Values marked *(proposed)* are starting points, not decisions. Approval, acknowledgements and effective dates are recorded in PostgreSQL (`policy_approvals`, `policy_acknowledgements`, `policy_versions`; see `compliance/EVIDENCE_MODEL.md`). A draft policy is not evidence that a control operates.

## 1. Purpose and scope

Set the provider's information security objectives and the rules every other policy follows. Applies to the Axiom platform, provider-managed SaaS data planes, provider-supplied BYOC artefacts, and the people and suppliers that support them.

## 2. Policy statements

1. The provider runs one information security management system (ISMS) that is integrated with the AI management system and the privacy programme, with a single scope statement, risk method, internal audit and management review.
2. Security is designed in before features are built (directive Phase 0). No real customer data is used before the gate in MOTHER_E2E is met: contract and DPA signed, database patched, break-in tests pass on Google Cloud, an outside pen test is done with serious findings fixed, switch-off/delete/restore tried for real, and sign-in limited to people who may already see every pilot account.
3. Each customer gets a separate data plane: its own service instance, database server, key and identity. Mother may read a customer's tools but never change them unless a written, approved write-back scope exists.
4. Security controls that matter run outside the AI model, as deterministic code.
5. Information security objectives are measurable, set yearly and reviewed at management review.
6. Roles: CEO (accountable executive), CISO (owner), DPO, AI Governance Lead, Security Engineering Lead and SRE Lead, each with named holders recorded in the RACI.
7. Topic policies POL-ACC, POL-AUP, POL-AIG, POL-DCR, POL-IR, POL-VM, POL-SDLC, POL-SUP, POL-BCDR, POL-CHG and POL-CKM are binding parts of this policy.
8. Logging: important operations create audit events (tenant, actor, actor type, resource, action, decision, time, correlation ID, approval and evidence reference, outcome) in an append-only store, with no unnecessary sensitive data.
9. Network: no public address on databases; outbound traffic blocked except to an allowlist; private endpoints where available.
10. Cloud: Google Cloud europe-west1 (Belgium) is the primary region for provider-managed SaaS. Resource location is enforced by organisation policy.
11. Physical security of data centres is inherited from the cloud provider and verified through its reports. Endpoints are encrypted, managed and screen-locked.
12. Compliance status is described honestly: readiness, internal testing and independent certification are never confused, and no certification is claimed before it is issued.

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
