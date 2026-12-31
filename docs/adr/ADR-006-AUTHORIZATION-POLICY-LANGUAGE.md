# ADR-006: Authorization — in-house default-deny engine now, Cedar as the candidate policy language

- Status: Accepted (owner 2026-12-30): Cedar is the preferred policy-engine candidate, adoption subject to equivalence and performance tests · Date: 2026-12-30

## Context
Directive §6.3 asks for RBAC + ABAC + agent permissions with default deny, and §5 allows OpenFGA
"or another suitable policy engine" when application-level authorization becomes insufficient.
Landscape research (branch `research/landscape` 6f782a2) notes that AWS Bedrock AgentCore enforces
**Cedar** policies at a gateway *outside* the agent, and that Cedar is a Rust library
(`cedar-policy`, Apache-2.0) with a formally analysed semantics.

## Decision (M0)
- Keep the existing `crates/authorization` engine: default deny, explicit allow rules over
  principal roles/kind/MFA, resource classification and tenant, agent delegation that can never
  exceed the delegating human, and proptest properties (no rule ⇒ deny; cross-tenant ⇒ deny).
- Treat **Cedar as the preferred candidate** to replace the rule format, because it is Rust-native
  (no extra service), default-deny by design, supports RBAC + ABAC in one language, and has a
  policy validator/analyser. OpenFGA (relationship-based, separate service) remains the alternative
  if relationship graphs dominate.
- The enforcement point stays **outside the agent**: tools and the MCP gateway call the
  authorization crate; the model never decides permissions.
- Every fact and context item inherits the permissions of its source records (classification and
  source ACLs travel with derived data); this is an M1 data-model requirement noted here so the
  policy language can express it.

## To decide
A spike (M1) that re-expresses the current rule set in Cedar, runs the same proptest properties
against both, and measures decision latency. Adopt Cedar only if it passes the same tests.

## Owner decision 2026-12-30 (owner, directive M0_1_M1 §1)
**Cedar is the preferred policy engine candidate**, subject to successful equivalence tests
(Cedar decisions == in-house engine decisions on the property-test corpus) and performance tests
(p99 decision latency budget) before adoption. Until then the in-house default-deny engine stays.

### M0.1 amendment: bound permits
`Permit` is now bound to principal, tenant, resource, action, policy version, constraint digest
and approval reference, carries an HMAC so it cannot be forged or re-targeted, is redeemed once
(`PermitLedger`), and must be revalidated against the current policy version before sensitive or
delayed execution. Field-level restrictions and dry-run obligations are enforced by the enforcer,
not left to callers. Policy installation/modification is restricted to the policy-admin principal
kind and is itself authorised and audited. See `crates/authorization` and its property tests.
