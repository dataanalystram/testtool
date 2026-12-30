# Data flow and trust boundaries (M0)

Boundary IDs match [THREAT_MODEL.md](THREAT_MODEL.md). Components marked *planned* do not exist yet.

## Request path

```mermaid
flowchart LR
  subgraph TB1[TB1 untrusted network]
    U[User or service client]
  end
  subgraph TB2[TB2 identity]
    KC[Keycloak 26.8.4]
    CIDP[Customer IdP]
  end
  subgraph APP[Axiom runtime]
    API[Axum API - planned M1]
    IDN[crates/identity: validate access token]
    AZ[crates/authorization: default deny]
    TEN[crates/tenancy: TenantDb begin]
  end
  subgraph TB3[TB3 PostgreSQL 18]
    BIND[axiom.bind_tenant: HMAC token, single use]
    RLS[(Tenant tables, FORCE RLS)]
    AUD[(Audit chain, append-only)]
    OUT[(Outbox)]
  end
  CIDP -- broker --> KC
  U -- OIDC login --> KC
  U -- bearer token --> API
  API --> IDN --> AZ --> TEN
  TEN -- signed binding token as bind parameter --> BIND
  BIND --> RLS
  TEN -- same transaction --> AUD
  TEN -- same transaction --> OUT
```

## Asynchronous and cloud path

```mermaid
flowchart LR
  OUT[(Outbox)] --> REL[crates/events relay, role axiom_relay]
  REL -- at-least-once --> Q[MessageQueueProvider: SQS / Pub/Sub / Service Bus]
  Q --> CON[Consumers with idempotency keys]
  subgraph TB5[TB5 cloud provider APIs]
    OS[Object storage, tenant prefixes]
    KMS[KMS, AAD bound to tenant]
    SM[Secrets store]
  end
  CON --> OS
  CON --> KMS
  CON --> SM
  subgraph TB6[TB6 untrusted content]
    EXT[Connectors, web, documents]
  end
  EXT -- data only, never instructions --> ING[Ingestion - planned M2]
  ING --> OUT
  subgraph TB7[TB7 agents - planned]
    AG[Agent runtime] --> GW[Model gateway]
    AG --> TOOLS[Tools, authorised per call]
  end
```

## Data classes

| Class | Examples | Where | Protection |
|-------|----------|-------|------------|
| Tenant business data | entities, relationships, documents | PG tenant tables, object storage | RLS, tenant prefixes, KMS envelope keys with tenant AAD |
| Credentials | binding key, cloud secrets, IdP client secrets | `axiom.binding_keys` (unreadable by the app role), provider secret stores | never logged; `Debug` redacted |
| Audit | who did what, when | audit tables + external sink | hash chain, append-only trigger, no payload columns (AU-008) |
| Tokens | OIDC access tokens, binding tokens | memory only; binding token sent as a bind parameter | not visible in `pg_stat_activity` (CS-014) |
