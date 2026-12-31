# POL-DCR — Data Classification & Retention Policy

| Field | Value |
|---|---|
| Status | **DRAFT — not approved, not in effect** |
| Version | 0.1 |
| Policy owner (role) | Data Governance Lead |
| Approver (role) | DPO |
| Effective date | _Not set. Set on approval and recorded in `policy_versions.effective_from`_ |
| Next review | 12 months after effective date, or on material change |
| Last edited | 2026-12-30 |
| Related controls | AX-AST-001, AX-AST-002, AX-AST-003, AX-AST-004, AX-AST-005, AX-AST-006, AX-AST-007, AX-PRIV-001, AX-PRIV-002, AX-PRIV-003, AX-PRIV-004, AX-PRIV-005, AX-PRIV-006, AX-PRIV-007, AX-PRIV-008, AX-PRIV-009, AX-PRIV-010, AX-PRIV-011, AX-DATA-001, AX-DATA-002, AX-DATA-003, AX-DATA-004, AX-DATA-005, AX-DATA-006, AX-DATA-007 |

> This is a template prepared for the provider's management. Values marked *(proposed)* are starting points, not decisions. Approval, acknowledgements and effective dates are recorded in PostgreSQL (`policy_approvals`, `policy_acknowledgements`, `policy_versions`; see `compliance/EVIDENCE_MODEL.md`). A draft policy is not evidence that a control operates.

## 1. Purpose and scope

Classify information, set handling rules, and define how long each data class is kept and how it is destroyed.

## 2. Policy statements

1. Classes: Public; Internal; Confidential (customer business data, contracts); Restricted (connector secrets, personal data, exact AI prompts and answers, security evidence).
2. Handling: Restricted data is encrypted with per-customer keys, access is logged, it never appears in general logs, and it is never placed in tickets or chat.
3. Collection is minimal. Connectors request only fields on a written allowlist. Notes, messages and ticket text are excluded until a DPIA approves free-text processing. Files with extra columns are refused.
4. Proposed retention (needs DPO approval): connector keys until disconnect; original records 13 months (longer only while a kept fact relies on them); facts, history and decisions for the contract term plus at least 30 days to collect; exact AI questions and answers 90 days; text sent to the AI not kept by default; backups deleted 30 days after server deletion.
5. An individual's erasure request overrides history retention. Erasure removes personal data from bitemporal history; it does not only supersede it.
6. Customer exit follows the EU Data Act sequence: notice period (max 2 months), transitional period (max 30 days, service continues), retrieval period (at least 30 days), then erasure and a deletion certificate.
7. Every data class has an owner, a location (europe-west1 unless stated otherwise) and a catalog entry with lineage.
8. Test and development use synthetic data unless written authorisation exists.

## 3. Roles and responsibilities

- **Owner (Data Governance Lead):** maintains this policy, checks that it operates, and reports exceptions.
- **Approver (DPO):** approves versions and accepts residual risk.
- **All in-scope staff and contractors:** read and acknowledge each approved version, and follow it.

## 4. Exceptions

Exceptions are requested in writing, risk-assessed, time-limited (maximum 12 months), approved by the approver, and recorded in the risk register with compensating controls.

## 5. Compliance and evidence

Operation of this policy is shown by evidence linked to the related controls above. Non-compliance is handled under the disciplinary process or the contract.

## 6. Version history

| Version | Date | Author (role) | Change | Approved by |
|---|---|---|---|---|
| 0.1 | 2026-12-30 | Compliance research (draft) | Initial template | — |
