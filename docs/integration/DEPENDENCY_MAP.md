# Milestone dependency map (owner: INT)

Merge order (directive §16): contracts + cloud → M0.1 → M1 → M2/M3 → M4 → M5 → M6 → M7 → M8 →
frontend/M9. Independent docs/tests/frontend may merge earlier.

```mermaid
flowchart LR
  M0["M0 baseline (main a1b73b5)"]
  INT["INT contracts v0.1.0 (PR #4)"]
  B["B Cloud/BYOC §3 (PR #2 merged)"]
  A["A M0.1 security (PR #3)"]
  C["C M1 ontology engine"]
  D["D M2 connectors"]
  E["E M3 catalog/governance"]
  F["F M4 intelligence"]
  G["G M5 agentic"]
  H["H M6 outcomes"]
  I["I M7 automation"]
  M8["M8 deployment integration"]
  J["J frontend"]
  K["K M9 assurance"]

  M0 --> INT
  M0 --> B
  INT --> A
  B --> A
  A --> C
  INT --> C
  C --> D
  C --> E
  INT --> D
  D --> F
  E --> F
  F --> G
  A --> G
  G --> H
  F --> H
  H --> I
  G --> I
  I --> M8
  B --> M8
  M8 --> K
  C -.API.-> J
  A -.authn.-> J
  J --> K
```

| Consumer | Needs from | Interface | Available |
|---|---|---|---|
| all | INT | `axiom-contracts` 0.1.0 | PR #4 |
| C, D, G, I | A | bound `Permit`, `Enforcer::redeem`, approvals | PR #3 (open) |
| C | A | tenant tables RLS forced + catalog conformance test | main (M0) |
| D | C | ontology `ObjectTypeDef` / mapping target | contracts 0.1.0 |
| D | B | `SecretProvider` for connector credentials | main |
| G | A | agent profiles, `tool:<name>` checks | main (authorize), PR #3 (permits) |
| J | A, C | OIDC (Keycloak PKCE), `/api/v1` ontology endpoints | PR #3 (API crate) |
| K | all | evidence records | main (`axiom-evidence`) |
