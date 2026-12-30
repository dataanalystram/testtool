# Cloud threat model (BYOC, AWS / GCP / Azure)

Scope: trust boundary TB5 in [THREAT_MODEL.md](THREAT_MODEL.md) and the BYOC deployment in
[docs/BYOC_ARCHITECTURE.md](../docs/BYOC_ARCHITECTURE.md). Emulator evidence covers functional
behaviour only ([MULTICLOUD_TESTING.md](../docs/adr/MULTICLOUD_TESTING.md)).

| # | Threat | STRIDE | Control | Evidence today |
|---|--------|--------|---------|----------------|
| C1 | Static cloud keys leaked from config or CI | I, S | workload identity only (IRSA / EKS Pod Identity, GKE Workload Identity, Azure Managed Identity); no cloud credentials in CI | CI holds none; `crates/config` production guard rejects dummy creds and emulator endpoints |
| C2 | Instance-metadata credential theft (SSRF to 169.254.169.254) | I | IMDSv2 with hop limit 1, egress filtering; SDKs never fall back to IMDS in test paths | `EmulatorEndpoint` uses static dummy creds and no credential chain; IMDS hardening is Stage C (**open**) |
| C3 | Cross-tenant object access in shared buckets | I | tenant prefixes, name validation, per-tenant KMS context; silo tenants get their own bucket and key | OS-03 prefix isolation and OS-06 traversal rejection (local + Floci AWS) |
| C4 | One tenant's ciphertext decrypted under another | I | KMS encryption context / AAD bound to tenant | KM-02 (local + Floci AWS; functional only) |
| C5 | Tampered ciphertext accepted | T | AEAD / KMS integrity | KM-03 (local + Floci AWS) |
| C6 | Over-broad IAM or key policies | E | least-privilege OpenTofu policies, checkov in CI, negative authz tests in real accounts | checkov passes; negative authz tests are Stage C (**open**) |
| C7 | Emulator endpoint or dummy creds reaching production | T | production guard; emulator constructor refuses non-loopback endpoints | `crates/config` tests; `emulator_endpoint_must_be_loopback` |
| C8 | Emulator as attack surface (docker.sock = host root, open UI) | E | no socket mounted, UI disabled, loopback-only ports, no-new-privileges, cap_drop ALL (+ only SYS_CHROOT/SETUID/SETGID for Floci) | Stage B checks loopback-only ports |
| C9 | Message replay / duplicate delivery | T | at-least-once queues + idempotency keys | MQ-02 redelivery; outbox / idempotency suites |
| C10 | Audit sink tampering in the customer account | T, R | hash chain exported to immutable storage (S3 Object Lock, retention-locked buckets, immutable blob) | local hash-chained file sink only; cloud immutability is Stage C (**open**) |
| C11 | Region / residency violation | I | region pinned per tenant in deployment config | designed |
| C12 | Vendor support access to customer data | I | BYOC: data stays in customer account; break-glass time-boxed and audited | designed |
