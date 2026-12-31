# POL-ACC — Access Control Policy

| Field | Value |
|---|---|
| Status | **DRAFT — not approved, not in effect** |
| Version | 0.1 |
| Policy owner (role) | Security Engineering Lead |
| Approver (role) | CISO |
| Effective date | _Not set. Set on approval and recorded in `policy_versions.effective_from`_ |
| Next review | 12 months after effective date, or on material change |
| Last edited | 2026-12-30 |
| Related controls | AX-IAM-001, AX-IAM-002, AX-IAM-003, AX-IAM-004, AX-IAM-005, AX-IAM-006, AX-IAM-007, AX-IAM-008, AX-IAM-009, AX-IAM-010, AX-IAM-011, AX-IAM-012, AX-AUTHZ-001, AX-AUTHZ-002, AX-AUTHZ-003, AX-AUTHZ-004, AX-AUTHZ-005, AX-AUTHZ-006, AX-AUTHZ-007, AX-AUTHZ-008, AX-TEN-001, AX-TEN-002, AX-TEN-003, AX-TEN-004, AX-TEN-005, AX-TEN-006, AX-TEN-007 |

> This is a template prepared for the provider's management. Values marked *(proposed)* are starting points, not decisions. Approval, acknowledgements and effective dates are recorded in PostgreSQL (`policy_approvals`, `policy_acknowledgements`, `policy_versions`; see `compliance/EVIDENCE_MODEL.md`). A draft policy is not evidence that a control operates.

## 1. Purpose and scope

Govern who and what can access Axiom and the provider's systems: people, services, agents and support staff.

## 2. Policy statements

1. Keycloak is the identity provider (OIDC/OAuth 2.0). Enterprise SSO federation is offered to customers, and MFA is required for all the provider's staff and all privileged access.
2. Tokens are validated on the server for signature, issuer, audience, expiry and required claims. The tenant is taken from the validated token and never from a value the client sends.
3. Authorization is central and denies by default. It combines RBAC, ABAC and relationship-based rules at resource, record, field and action level, and applies the same way to REST, MCP, graph, search, vector retrieval, files, jobs, exports and caches.
4. Access to an entity never grants access to the entities linked to it.
5. Least privilege: privileged roles are time-bound and approved, and break-glass access is logged and reviewed within 1 business day (proposed).
6. Service accounts and workloads use workload identity and short-lived credentials. Static keys are allowed only where a provider offers nothing else, with rotation and alerting.
7. Agents have their own identities and scoped, task-bound permissions. Instructions found in content never grant permissions.
8. PostgreSQL: application roles have no SUPERUSER or BYPASSRLS. Migration roles are separate. FORCE ROW LEVEL SECURITY is on for every tenant-owned table.
9. Support access to customer data is limited to a few named people, needs a reason, and is time-boxed and recorded. In BYOC, the provider has no standing access.
10. Joiners get access only after approval. Leavers lose access by the end of their last working day (proposed SLA), and offboarding is recorded.
11. Access reviews: quarterly for production, cloud and IdP admin, GitHub and the compliance workspace. Each revoke decision is actioned and recorded.
12. Cross-tenant access happens only through an explicit, approved, logged grant.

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
