# ADR-011: Deployment models — pooled, silo and BYOC; GCP first

- Status: Accepted (owner decision 2026-12-30) · Date: 2026-12-30

## Decision
- **Pooled**: one database for many tenants; isolation by RLS + transaction-bound tenant binding (ADR-005/007).
- **Silo**: one database, login and binding key per tenant (ideally a dedicated instance); same API,
  RLS kept as defence in depth. `axiom.deployment_identity.isolation = 'silo'`; tokens are scoped to it.
- **BYOC**: the silo model deployed into the customer's own cloud account (GCP first; AWS and Azure
  later), with OIDC-federated, short-lived deployment credentials and no standing provider access.
- **GCP is the first production cloud.** Real-cloud execution needs explicit owner authorisation
  (docs/CLOUD_VALIDATION_RUNBOOK.md, Stage C); Floci results never stand in for it.
