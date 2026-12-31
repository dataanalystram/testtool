# POL-CKM — Cryptography & Key Management Policy

| Field | Value |
|---|---|
| Status | **DRAFT — not approved, not in effect** |
| Version | 0.1 |
| Policy owner (role) | Security Engineering Lead |
| Approver (role) | CISO |
| Effective date | _Not set. Set on approval and recorded in `policy_versions.effective_from`_ |
| Next review | 12 months after effective date, or on material change |
| Last edited | 2026-12-30 |
| Related controls | AX-CRY-001, AX-CRY-002, AX-CRY-003, AX-CRY-004, AX-CRY-005, AX-CRY-006, AX-SEC-001, AX-SEC-002, AX-SEC-003, AX-SEC-004, AX-SEC-005 |

> This is a template prepared for the provider's management. Values marked *(proposed)* are starting points, not decisions. Approval, acknowledgements and effective dates are recorded in PostgreSQL (`policy_approvals`, `policy_acknowledgements`, `policy_versions`; see `compliance/EVIDENCE_MODEL.md`). A draft policy is not evidence that a control operates.

## 1. Purpose and scope

Set approved cryptography and how keys and secrets are created, stored, rotated and destroyed.

## 2. Policy statements

1. TLS 1.2+ (TLS 1.3 preferred) for all network traffic. Encryption at rest everywhere, with envelope encryption for application-level secrets.
2. Only reviewed libraries and cloud KMS services are used. No custom cryptographic algorithms.
3. Per-customer keys. Customer-managed keys are offered where supported (internal plan: second half of 2027, since changing a Cloud SQL key needs a new server).
4. Keys are rotated on a defined schedule (proposed: KMS keys yearly or automatically; secrets at least every 90 days or on suspicion). Old versions are disabled, then destroyed after retention.
5. Secrets live only in the secret manager. Each read of a customer connector secret raises an alert. Secrets never appear in logs, tickets or Git.
6. Crypto agility: algorithms are configurable, and a post-quantum migration readiness assessment is kept current.
7. Key access follows least privilege and separation of duties. Key administrators cannot read the data the keys protect.

## 3. Roles and responsibilities

- **Owner (Security Engineering Lead):** maintains this policy, checks that it operates, and reports exceptions.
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
