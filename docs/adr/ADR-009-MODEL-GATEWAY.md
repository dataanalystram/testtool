# ADR-009: Model access — a lightweight, provider-independent model gateway owned by the provider

- Status: Accepted (owner decision 2026-12-30); implementation not started (planned with agentic work) · Date: 2026-12-30

## Decision
All model calls go through a small provider-owned gateway (Rust) with a provider-neutral request
contract. The gateway owns: provider routing and fallback, tenant-scoped credentials (secret
manager), data-residency / provider allow-lists per tenant, prompt/response audit events with
redaction, token and cost metering, rate limits, and evaluation hooks (ISO 42001 / AIUC-1 evidence).
No product code calls a model provider SDK directly. No third-party hosted gateway sits in the data path.

## Consequences
Provider changes do not touch product code; BYOC customers can point the gateway at their own
model endpoints. Out of M0.1/M1 scope; recorded so M1 code does not take a provider dependency.
