# M0.1 / M1 implemented controls → inspectable evidence

Draft mapping prepared by engineering. Evidence = automated test records (JSONL, uploaded as the
`evidence-stage-a` CI artifact) plus code. This is **not** an audit opinion; no SOC 2, ISO 27001,
ISO 42001 or AIUC-1 certification is claimed, and draft policies remain drafts.

| Area | Control intent (matrix domain) | Evidence (test ids) | Code |
|---|---|---|---|
| Tenant isolation, replay protection | Logical access / segregation of customer data (SOC2 CC6.1; ISO 27001 A.8.3) | R1-001..008, CS-001..015, TI-*, PI-001..005 (PgBouncer), SM-001..006, SC-001..003 | migrations 000001, 000005; `crates/tenancy` |
| Authorization | Least privilege, default deny, SoD for approvals (CC6.3, CC5.3; A.5.15, A.8.2) | PB-P1..P3 (proptest), PB-001..006, authorization properties | `crates/authorization/src/enforcer.rs` |
| API security path | Authentication, authorization enforcement, rate limiting, logging (CC6.1, CC6.6, CC7.2; A.8.5, A.8.15) | E2E-001..009 | `crates/api` |
| Identity lifecycle | User access provisioning/de-provisioning, MFA, federation, key rotation (CC6.2; A.5.16-5.18, A.8.5) | KCM-001..009, KC-001..003 | `crates/identity`, `deployment/keycloak*`, `tools/ci/check_realms.py` |
| Audit integrity | Tamper-evident logging, independent verification (CC7.2, CC4.1; A.8.15) | AU-001..008, AU-101..107 | `crates/audit`, `docs/AUDIT_EVIDENCE_SINK.md` (design) |
| Policy approvals | Approved policies bound to authenticated approvers (CC1.4, CC5.3; A.5.1) | PA-001..005 | migration 000006 |
| Supply chain / change | Vulnerability management, dependency pinning, secret scanning (CC7.1, CC8.1; A.8.8, A.8.28) | CI `supply-chain` job (cargo audit/deny, gitleaks, trivy, checkov, tofu, SBOM), `check_exceptions.sh`, `evidence_summary.py`, web `npm audit` | `.github/workflows/ci.yml` |
| Ontology change management | Versioned, immutable published definitions; impact analysis (CC8.1; A.8.32; ISO 42001 A.7.5 data provenance) | ON-001..004, ON-010..016 | `crates/ontology` |

Open governance items (owner decisions): repository visibility (currently **public**) and branch
protection on `main` (currently **none**) — see docs/M0_1_ACCEPTANCE.md.
