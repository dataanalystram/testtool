# Tech stack (as pinned on 30 Dec 2026)

Exact Rust crate versions are locked in `Cargo.lock`; container images are pinned by digest in
`.github/workflows/*`, `deployment/compose/compose.yaml` and
`infrastructure/emulators/versions.lock.yaml`. Decisions and alternatives: [ADR-001](adr/ADR-001-CORE-STACK.md).

## Language and runtime

| Component | Version | Notes |
|-----------|---------|-------|
| Rust | 1.101.0 (`rust-toolchain.toml`), edition 2024, MSRV 1.95 | `unsafe_code = "forbid"` workspace-wide |
| tokio | 1.55.1 | |
| axum | 0.8.9 | API service is planned (M1); dependency declared, not yet used |
| sqlx | 0.9.1 | rustls + aws-lc-rs TLS, Postgres only |
| jsonwebtoken | 12.0.0 | aws_lc_rs backend; asymmetric algorithms only (default allow-list RS256, PS256, ES256); alg-none and HS256 key confusion rejected (tests ID-006, ID-007) |
| reqwest | 0.13 | rustls |
| aws-sdk-s3 / -sqs / -secretsmanager / -kms | 1.168.0 / 1.128.0 / 1.135.0 / 1.140.0 | `crates/cloud-aws`; emulator paths never load the ambient credential chain |
| google-cloud-storage | 1.23.0 (planned) | GCP adapter not written yet |
| azure_storage_blob | 1.1.0 (planned) | Azure adapter not written yet |

## Data and identity

| Component | Version | Notes |
|-----------|---------|-------|
| PostgreSQL | 18 (image `pgvector/pgvector:0.8.7-pg18`, digest pinned) | `uuidv7()`; GA on Cloud SQL, RDS and Azure Flexible Server. PG17 fallback in [ADR-005](adr/ADR-005-TENANCY-POOLED-AND-SILO.md) |
| pgvector | 0.8.7 | installed, not yet used by application code |
| Keycloak | 26.8.4 (digest pinned) | **26.8.3 or later is required**: CVE-2026-127227 (identity-broker account takeover) is fixed in 26.8.3 |

## Testing and CI

| Tool | Version | Where |
|------|---------|-------|
| cargo-nextest | 0.9.155 | Stage A / Stage B |
| Floci AWS / GCP / Azure | 2.7.0 / 0.16.0 / 0.20.0 | Stage B, `make dev-*` |
| Azurite | 3.38.0 | Stage B (blob versioning that floci-az lacks) |
| cargo-audit, cargo-deny | via taiki-e/install-action v2.91.13 | Stage A supply-chain |
| gitleaks | 8.30.1 (sha256 verified) | Stage A |
| trivy | 0.77.0 (sha256 verified) | Stage A |
| checkov | 3.4.20 | Stage A |
| OpenTofu | 1.13.14 | Stage A (fmt + validate only) |
| syft (anchore/sbom-action) | v0.24.4 | Stage A, SPDX JSON artifact |

## Known dependency exceptions

- **OI-3:** `RUSTSEC-2026-0543` (chrono, unmaintained, not a vulnerability) is ignored in
  `deny.toml` until **2027-02-28**, by which date chrono is replaced or the advisory re-reviewed.
