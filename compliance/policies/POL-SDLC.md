# POL-SDLC — Secure Software Development Lifecycle Policy

| Field | Value |
|---|---|
| Status | **DRAFT — not approved, not in effect** |
| Version | 0.1 |
| Policy owner (role) | Head of Platform Engineering |
| Approver (role) | CISO |
| Effective date | _Not set. Set on approval and recorded in `policy_versions.effective_from`_ |
| Next review | 12 months after effective date, or on material change |
| Last edited | 2026-12-30 |
| Related controls | AX-TEN-001, AX-TEN-002, AX-TEN-003, AX-TEN-004, AX-TEN-005, AX-TEN-006, AX-TEN-007, AX-SEC-001, AX-SEC-002, AX-SEC-003, AX-SEC-004, AX-SEC-005, AX-SDLC-001, AX-SDLC-002, AX-SDLC-003, AX-SDLC-004, AX-SDLC-005, AX-SDLC-006, AX-SDLC-007, AX-SDLC-008, AX-SDLC-009, AX-SDLC-010, AX-SDLC-011, AX-AGT-001, AX-AGT-002, AX-AGT-003, AX-AGT-004, AX-AGT-005, AX-AGT-006, AX-AGT-007, AX-AGT-008, AX-AGT-009, AX-AGT-010, AX-AGT-011, AX-AGT-012, AX-AGT-013, AX-AGT-014, AX-AGT-015, AX-AGT-016, AX-AGT-017 |

> This is a template prepared for the provider's management. Values marked *(proposed)* are starting points, not decisions. Approval, acknowledgements and effective dates are recorded in PostgreSQL (`policy_approvals`, `policy_acknowledgements`, `policy_versions`; see `compliance/EVIDENCE_MODEL.md`). A draft policy is not evidence that a control operates.

## 1. Purpose and scope

Build Axiom securely from design to release.

## 2. Policy statements

1. Threat modelling (STRIDE plus OWASP guidance) for every milestone and every new trust boundary, with data-flow diagrams.
2. Protected branches. Every change needs at least one reviewer who is not the author, and a second person approves every release.
3. Required CI gates: tests (unit, integration, contract, property-based, security, tenant isolation with at least two tenants), dependency and licence checks, secret detection, SAST, IaC and image scanning, SBOM (Syft), signed artefacts and provenance (Cosign).
4. A security test passes only when the correct enforcement mechanism blocks unauthorised access. Results are never fabricated, and external CI must actually run before it is reported as passed.
5. Issues are classified BLOCKER, MAJOR, MINOR or INFORMATIONAL. No release ships with an unresolved security blocker.
6. Emulator tests (Floci) prove functional behaviour only. Authn, authz and isolation tests run against real cloud.
7. AI-assisted code is reviewed like any other code and scanned for insecure patterns.
8. Secrets never go in Git. Production mode refuses to start with emulator endpoints or dummy credentials.
9. Environments are separate (local, staging, production, BYOC), and production data never flows into lower environments.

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
