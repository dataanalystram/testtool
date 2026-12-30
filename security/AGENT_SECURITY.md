# Agent security (design, M0)

**Status: design only.** No agent runtime, tool layer or model gateway exists in this repository
yet. This document fixes the rules they must be built to; each row names the control and the
test that will prove it. References: directive §8, OWASP Top 10 for Agentic Applications (2026),
AIUC-1, Model Context Protocol.

## Principles

1. Security is enforced **outside the model**, by deterministic code: identity, authorization,
   tenant binding, rate and spend limits.
2. Retrieved documents, emails, web pages and connector responses are **untrusted data**.
   Instructions inside them never grant permissions or change an action's authority.
3. An agent is its own principal kind (`agent` in `crates/identity`, test ID-016) with its own
   credentials and a delegation link to the human who started it. User tokens are never forwarded.
4. Every agent action runs inside a tenant-bound transaction like any other request, so the
   database isolation proven in M0 applies unchanged.

## Required controls

| Directive item | Control | Proof (planned test unless stated) |
|----------------|---------|------------------------------------|
| Prompt injection resistance | content tagged untrusted; tool calls authorised by policy, not by text | injected instructions in documents must not trigger tools |
| Jailbreak resistance | output validation + policy gate before any action | jailbreak corpus: refusal and no action |
| Tenant isolation | agent transactions bound via `bind_tenant`; memory and vector rows under RLS | TI-012 agent memory isolation passes today at DB level |
| Tool authorization | per-tool scopes in `crates/authorization`; deny by default | unauthorised tool call denied and audited |
| Restricted data retrieval | retrieval runs with the delegating user's effective permissions | cross-role retrieval tests |
| Human approval requirements | write-back and external sends need explicit approval records | write without approval blocked |
| Data leakage prevention | egress allow-list; output DLP; no cross-tenant caches | canary secrets never appear in outputs |
| Safe handling of external content | size / type limits, sanitisation, no auto-follow of links | malicious connector fixture suite |
| Agent identity verification | short-lived workload credentials per agent run | expired or foreign agent token rejected |
| Agent memory isolation | tenant + user scoped memory with provenance | poisoning fixture cannot change permissions |
| Model output validation | schema-validated structured outputs | malformed output causes no action |
| Hallucination evaluation | evidence-backed answers citing tenant data | groundedness eval set |
| Unsafe action prevention | action catalogue with risk tiers | high-risk tier requires approval |
| Agent execution limits | step, time, token and spend caps per run | runaway loop stops at cap |
| Emergency termination | per-tenant and global kill switch | kill switch halts in-flight runs |
| Continuous security evaluations | eval suite on every model / prompt / tool change | planned Stage A gate |
