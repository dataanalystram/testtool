# M5 — Governed agentic execution and model gateway (work in progress)

Owner: WS-G. Branch `agentic/m5`. This document is filled in as the crates land.

Scope: provider-independent model gateway (`crates/model-gateway`), governed agent runtime
(`crates/agents`, `crates/agents-store-pg`), `/api/v1/agents/...` routes, durable PG queue + outbox,
Temporal evaluation (`docs/agents/TEMPORAL_EVALUATION.md`).
