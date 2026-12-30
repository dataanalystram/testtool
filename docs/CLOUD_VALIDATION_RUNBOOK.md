# Cloud validation runbook (stages B–D)

Strategy and evidence rules: [adr/MULTICLOUD_TESTING.md](adr/MULTICLOUD_TESTING.md).

## Stage B — emulators (automated, no approval needed)

- Runs in `.github/workflows/cloud-emulators.yml` on pushes to `main` / `build/**` and on PRs.
- Locally: `make test-cloud` (starts PG18, Keycloak and Floci AWS via compose, then runs the
  contract suite with `AXIOM_REQUIRE_EMULATORS=1`).
- Evidence: artifact `evidence-stage-b-aws` (JSONL evidence + JUnit). Records are tagged
  `target=emulator` with the limitation "SigV4 and IAM not enforced; functional evidence only".

## Stage C — real sandbox accounts (manual; needs owner approval and a budget)

Preconditions (none are in place yet):
1. A dedicated sandbox account / project / subscription per cloud, with no production data.
2. CI authenticates by OIDC federation (GitHub → AWS IAM role, GCP Workload Identity Federation,
   Azure federated credential). No long-lived keys.
3. Budget alarm and automatic teardown (`tofu destroy`) after each run.

Steps:
1. `tofu apply` the sandbox modules (bucket with tenant prefixes, KMS key with least-privilege
   policy, secret, queue) in the approved account.
2. Run the same contract suite with `target=real`.
3. Run the negative authorisation pack: a role scoped to tenant A must fail on tenant B's prefix,
   key and secret; a principal outside the key policy must fail to decrypt.
4. Verify IMDS hardening (IMDSv2, hop limit 1) and that no static credentials exist.
5. Export evidence, then `tofu destroy` and confirm zero remaining resources.

## Stage D — customer BYOC

1. The customer runs the published OpenTofu modules in their account; we never hold their admin credentials.
2. Run the Stage C steps 2–4 against their estate with a read / validate role.
3. Hand the evidence bundle to the customer; record residency region and key ownership.

## Failure handling

A failed check blocks promotion. Re-run once to rule out emulator or cloud flakiness; a second
failure is filed as an issue with the evidence record attached. A stage is never marked passed
on a partial run.
