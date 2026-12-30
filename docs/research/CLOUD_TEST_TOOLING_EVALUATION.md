# Cloud Test Tooling Evaluation (adopt / reject)

**Date reviewed:** 2026-12-30. Versions and checksums are in [`infrastructure/emulators/versions.lock.yaml`](../../infrastructure/emulators/versions.lock.yaml). Each tool was adopted only where it fills a gap that Floci or the Rust test suite leaves. No tool was run against a live Docker daemon except Toxiproxy, whose binary was run directly (see the video notes).

| Tool | Version | Decision | Rationale | Where it plugs in (spec) |
|---|---|---|---|---|
| **Floci** (AWS/GCP/Azure) | 2.7.0 / 0.16.0 / 0.20.0 | **Adopt** | One emulator family across all three clouds, MIT. See [FLOCI_EVALUATION.md](FLOCI_EVALUATION.md). | `local-{aws,gcp,azure}` profiles, `make dev-*`, `test-cloud`, `test-portability` |
| **testcontainers-rs** (+ modules) | 0.29.2 / 0.16.0 | **Adopt** | Starts emulators per test from Rust with pinned digests and cleans them up. There is no Floci module, so use `GenericImage::new("floci/floci","2.7.0@sha256:…")`. | `tests/cloud-contracts` for the Rust provider traits (ObjectStorageProvider, SecretProvider, …) |
| **Toxiproxy** | 2.13.0 | **Adopt** | TCP-level latency, timeout and down faults between the app and Postgres, emulators or brokers. Re-run here: latency, timeout and disable all behaved as documented. | `tests/recovery`, `make test-recovery`, failure-injection suite |
| **OpenTofu** | 1.13.14 | **Adopt** | Open-source IaC (MPL-2.0), with state encryption. All Floci repos ship compat-opentofu suites. | `infrastructure/modules/*`, `validate`/`fmt` in CI Stage A, emulator vs real configs |
| **Checkov** | 3.4.20 | **Adopt** | Policy-as-code scan of OpenTofu across AWS, GCP and Azure. | CI Stage A, `make test-security` |
| **Trivy** | 0.77.0 | **Adopt** | Image, filesystem and IaC misconfiguration and CVE scans, including the pinned emulator images. | CI Stage A/B, `make test-security` |
| **k6** | 2.4.0 | **Adopt** | Load and performance benchmarks. Emulator results are kept separate from real-cloud results (spec). | `benchmarks/cloud` |
| **Playwright** | @playwright/test 1.66.1 | **Adopt** | E2E for the web control plane and BYOC console flows. | `tests/byoc`, `tests/agent-security` UI paths |
| **k3d** | 5.9.0 (k3s v1.37.4-k3s1) | **Adopt** | Uses the same k3s distribution Floci uses for EKS, GKE and AKS, so cluster behaviour stays consistent. Fast and lightweight. | `ComputeProvider` / `DeploymentProvider` tests, Helm/agent deploy tests |
| **kind** | 0.33.0 | **Reject (for now)** | Overlaps k3d. Upstream kubeadm is not needed here, and two cluster tools double the maintenance. Revisit if an upstream-conformance test is needed. | — |
| **Azurite** | 3.38.0 | **Adopt (narrow)** | Only for Blob versioning tests, because floci-az returns NotImplemented for `versionid` (#991). | Azure object-storage contract tests |
| **Terratest** | — | **Reject** | Go-only, while the platform's test stack is Rust plus OpenTofu. `tofu test`, testcontainers-rs and Checkov cover the same ground. | — |
| **Keycloak** | 26.8.4 | **Adopt (supporting)** | Local OIDC issuer for workload-identity and federation tests where Floci's own token issuers aren't enough. | `WorkloadIdentityProvider` contract tests |
| **gitleaks** | 8.30.1 | **Adopt** | Secret scanning on every branch. This research branch was scanned with it. | CI Stage A |
| **AWS Emulator** (official) | launched 2026-11-11 | **Adopt as secondary check** | Run the AWS contract suite against both emulators to catch fidelity gaps. Disable its default-on telemetry. | Optional `test-cloud` matrix leg |
| **fakecloud** | — | **Reject** | AGPL licence risk. | — |

## Notes
- Everything is pinned (image `@sha256`, binary sha256, crate/npm exact versions). `:latest` is banned.
- Emulator results never count as security evidence. Authn, authz and tenant isolation tests need the `staging-*` or `byoc-*` real-cloud profiles, and real `apply` needs approval.
