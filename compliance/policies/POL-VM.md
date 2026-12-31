# POL-VM — Vulnerability Management Policy

| Field | Value |
|---|---|
| Status | **DRAFT — not approved, not in effect** |
| Version | 0.1 |
| Policy owner (role) | Security Engineering Lead |
| Approver (role) | CISO |
| Effective date | _Not set. Set on approval and recorded in `policy_versions.effective_from`_ |
| Next review | 12 months after effective date, or on material change |
| Last edited | 2026-12-30 |
| Related controls | AX-VUL-001, AX-VUL-002, AX-VUL-003, AX-VUL-004, AX-VUL-005, AX-VUL-006, AX-VUL-007, AX-VUL-008, AX-VUL-009 |

> This is a template prepared for the provider's management. Values marked *(proposed)* are starting points, not decisions. Approval, acknowledgements and effective dates are recorded in PostgreSQL (`policy_approvals`, `policy_acknowledgements`, `policy_versions`; see `compliance/EVIDENCE_MODEL.md`). A draft policy is not evidence that a control operates.

## 1. Purpose and scope

Find, prioritise and fix vulnerabilities in code, dependencies, images, infrastructure and AI components.

## 2. Policy statements

1. CI scanning on every change: cargo-audit and cargo-deny (Rust), Gitleaks (secrets), Semgrep (SAST), Trivy (images and IaC), Checkov (IaC). New npm packages wait several days and install scripts are blocked.
2. Remediation targets (proposed, from disclosure or detection): critical 7 days, high 30 days, medium 90 days, low best effort. Exceptions need risk acceptance in the risk register.
3. Managed databases and base images are patched within the targets. Database security fixes must be applied before real data goes in.
4. Outside penetration test before real customer data and at least yearly, plus after major architecture changes.
5. AI-specific vulnerabilities (prompt injection, tool misuse, memory poisoning, data leakage) are tracked like other vulnerabilities and fed into the adversarial evaluation suite.
6. Threat intelligence sources are monitored (vendor advisories, OWASP LLM/Agentic Top 10 updates, MCP specification security notes).
7. Vulnerability details are never published in the public trust portal.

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
