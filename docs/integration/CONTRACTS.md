# Axiom shared contracts — `axiom-contracts` (current: v0.3.0)

Version history: 0.1.0 initial set; 0.2.0 authz additions; **0.3.0 Phase 2 set** (section
"Phase 2 additions (v0.3.0)" below). All changes since 0.1.0 are additive: every 0.1/0.2 wire value
still deserializes (test `v0_1_and_v0_2_wire_values_still_deserialize`).

Owner: workstream INT (`axiom-int`). Crate: `crates/contracts` (package `axiom-contracts`,
`CONTRACTS_VERSION = "0.1.0"`). Directive §4: shared interfaces are defined **once**, here.
Other workstreams must not redefine these types. Until this crate is on `main`, code against a
local `contract_shim` module that copies the definitions below verbatim, then replace
`contract_shim::X` with `axiom_contracts::X`.

```toml
# your crate's Cargo.toml
axiom-contracts = { workspace = true }
```

## Rules

1. **Pure types and traits.** No I/O, database, network or global state.
2. **Owners keep semantics.** Authorization decisions are made only by `axiom-authorization`
   (King): `Enforcer::check` -> `Permit`. This crate re-exports `Enforcer` and `Permit` and
   carries decisions on the wire (`AuthzDecision`), never computes them. Cloud traits are
   re-exported from `axiom-cloud` (workstream B). Audit writes go only through `axiom-audit`.
3. **Wire format** is snake_case JSON; enums are lowercase/snake_case strings; ids are UUID
   strings; timestamps RFC 3339 UTC. Optional members are omitted when absent unless noted.
4. **Versioning.** Semver. Additive change = MINOR bump; breaking change (type or member removed,
   member newly required, meaning changed) = MAJOR bump (MINOR while `0.x`). The JSON Schema of
   every wire type is exported by `axiom_contracts::export::schema_bundle()` and snapshotted in
   `crates/contracts/schema/contracts.schema.json`; `integration-guards` fails a snapshot change
   without the right bump. Record each version in `INTERFACE_VERSION_REGISTER.md`.
5. **Change process.** Open an issue/PR comment tagged `contracts:` describing the change; INT
   makes it on an `integration/*` branch. Never edit `crates/contracts` from another branch.
6. **Test/fake implementations** of any contract trait live behind
   `#[cfg(any(test, feature = "test-impls"))]`; `integration-guards` fails if `test-impls` is
   reachable from a production feature graph, and `axiom-config` must refuse them in
   staging/production.

## Type list (v0.1.0)

Re-exported at the crate root unless a module is named.

### Identity — `ids`
| Type | Shape |
|---|---|
| `TenantId` | newtype over `Uuid`, serialized as a UUID string; wire-identical to `axiom_tenancy::TenantId`. Must come from a verified credential. `from_uuid`, `as_uuid`, `Display`, `FromStr` |
| `PrincipalId` | newtype over `String` (Keycloak `sub`, service account id, agent registry id) |
| `PrincipalKind` | `human \| service \| agent \| workload \| system` (= `axiom_tenancy::ActorType`; `From<axiom_authorization::SubjectKind>`) |
| `Principal` | `{ tenant_id, id, kind, acting_for?: PrincipalId }` |
| `EntityId` | newtype over `Uuid`; new ids are UUIDv7 (`EntityId::new_v7()`, `is_v7()`); never derived from source ids |
| `SourceSystemRef` | `{ system, object_type, external_id, api_version? }` (source-system id) |
| `EntityRef` | `{ tenant_id, entity_id, object_type, source_ids: [SourceSystemRef] }` |

### Authorization — `authz` (semantics: King, `crates/authorization`)
| Type | Shape |
|---|---|
| `Enforcer`, `Permit` | re-exported from `axiom_authorization` (the only way to get a permit) |
| `Classification` | `public < internal < confidential < restricted` (default `internal`); `From` both ways with `axiom_authorization::Classification` |
| `Verb` | `read list create update delete export execute approve administer`; `is_mutating()`; `From` both ways |
| `Channel` | `rest mcp graph search export job cache`; `From` both ways |
| `AuthzReason` | the 16 `axiom_authorization::Reason` strings (`allowed`, `no_matching_grant`, `explicit_deny`, `cross_tenant_denied`, `policy_tenant_mismatch`, `clearance_exceeded`, `field_not_permitted`, `agent_unknown`, `agent_suspended`, `agent_action_not_allowed`, `agent_tool_not_allowed`, `agent_classification_exceeded`, `agent_read_only`, `approval_required`, `delegator_denied`, `delegation_depth_exceeded`) + `unknown` for reasons added later |
| `AuthzAction` | `{ verb, resource_type }` (`entity`, `object_type`, `audit`, `policy`, `tool:<name>`, ...) |
| `ResourceRef` | `{ tenant_id, resource_type, id?, classification, fields: [String] }` |
| `AuthzRequest` | `{ principal, action, resource, channel, approval_ref? }` — describes an operation for transport/audit; **not** a decision input (roles, attributes, clearance, MFA come from the IdP) |
| `Obligations` | `{ visible_fields?: [String], dry_run_only: bool }` |
| `AuthzDecision` | `{ allowed, reason, matched: [String], obligations, policy_version? }`; `From<&axiom_authorization::Decision>`; `matched` is internal only (never in an API response) |
| `PermitBinding` | mirror of M0.1 `axiom_authorization::PermitBinding` (PR #3): `{ permit_id, principal, principal_kind, principal_tenant, acting_for?, resource_tenant, resource_type, resource_id?, requested_fields, verb, action_resource_type, policy_version, constraints_digest, approval_ref?, channel, issued_at, expires_at }` |

### Ontology — `ontology` (semantics/storage: workstream C)
| Type | Shape |
|---|---|
| `OntologyVersionId` | newtype over `Uuid` |
| `OntologyVersionState` | `draft \| published` (published is immutable) |
| `OntologyVersion` | `{ id, tenant_id, number, state, created_at, published_at?, published_by?, shared_properties, interfaces, object_types, link_types, action_types, functions }` |
| `DataType` | tagged by `kind`: `string integer decimal boolean date timestamp json`, `enum{values}`, `entity_ref{object_type}`, `array{items}` |
| `SharedProperty` | `{ api_name, display_name, data_type, classification, description? }` |
| `PropertyDef` | `{ api_name, display_name, data_type, required, classification, shared_property?, description? }` |
| `InterfaceDef` | `{ api_name, display_name, properties: [shared api_name], extends: [String], description? }` |
| `ObjectTypeDef` | `{ api_name, display_name, primary_key, title_property?, properties, implements, classification, description? }` |
| `Cardinality` | `one_to_one one_to_many many_to_one many_to_many` |
| `LinkTypeDef` | `{ api_name, display_name, source_object_type, target_object_type, cardinality, inverse_api_name?, description? }` |
| `ParameterDef` | `{ name, data_type, required, description? }` |
| `ActionTypeDef` | `{ api_name, display_name, object_type, verb, parameters, requires_approval, function?, description? }` |
| `FunctionContract` | `{ api_name, version (semver), inputs, output: DataType, side_effects, deterministic, description? }` |
| `is_valid_api_name` | `^[a-z][a-z0-9_]{0,62}$` |

### Schema registry — `registry`
`SchemaId { namespace, name, version: u32 }` (text form `namespace/name@version`, `parse`),
`SchemaFormat` (`json_schema`), `SchemaCompatibility` (`backward forward full none`),
`SchemaRef { id, format, compatibility, sha256 }`.

### Events — `events`
`EventEnvelope { event_id, tenant_id, event_type, aggregate_type, aggregate_id, idempotency_key,
correlation_id (nullable), occurred_at, attempt, payload, payload_schema?: SchemaId }` — wire-identical
to `axiom_events::EventEnvelope` (outbox, at-least-once; consumers de-duplicate on `event_id`).
`payload_schema` is the only addition and is omitted when absent.

### Audit — `audit` (writes: King, `axiom-audit`)
`AuditDecision` (`allow deny not_applicable`), `AuditOutcome` (`success failure error denied`),
`AuditRecord { tenant_id, seq, event_id, occurred_at, actor_id, actor_type: PrincipalKind,
resource_type, resource_id, action, decision, decision_policy, correlation_id, prev_state_hash,
result_state_hash, approval_ref, outcome, evidence_ref, hash? }` (references and hashes only).

### Evidence — `evidence`
`EvidenceStatus` (`pass fail skipped`), `EvidenceTarget` (`local emulator real`),
`EvidenceRecord` — wire-identical to `axiom_evidence::EvidenceRecord` (`artifact`, `limitations`
are serialized as `null` when absent). A check that did not run is `skipped`, never `pass`.

### Connectors — `connectors` (workstream D)
`ConnectorManifest` mirrors `schemas/connectors/manifest.schema.json` (unknown members rejected;
`default_mode` is always `read_only`), with `Verification`, `SourceRef`, `Operation`, `RateLimit`
(+`RateLimitWindow`, `RateLimitAlgorithm`), `ConnectorApiVersion`, `AuthMethod`
(+`AuthMethodKind`), `RequiredPermission`, `SchemaDiscovery`, `ConnectorObject` (+`ObjectKind`),
`ConfigurationOperation`, `Pagination` (+`PaginationStyle`), `Webhooks`, `IncrementalSync`,
`DeletionHandling`, `RetryPolicy` (+`BackoffKind`), `Idempotency`. `validate()` enforces semver,
connector id pattern, non-empty `api_versions`/`auth`/`sources`, and that no supported write
operation sets `requires_write_grant: false`.

### Agents — `agents` (workstream G)
`ToolCapability` (`read propose write execute admin`; `is_mutating`),
`AgentTool { name, version, description, capability, verb, max_classification, requires_approval,
input_schema, output_schema }`; `authz_resource_type()` = `tool:<name>`, `authz_action()`.

### Workflow — `workflow` (workstream I)
`WorkflowExecutionId`, `WorkflowStatus` (`pending running waiting_for_approval succeeded failed
cancelled compensating compensated`; `is_terminal`), `StepStatus`, `WorkflowStep { name, status,
started_at?, finished_at?, approval_ref?, error?: ErrorResponse }`, `WorkflowExecution { id,
tenant_id, workflow, workflow_version, status, started_by: Principal, started_at, finished_at?,
correlation_id, idempotency_key?, steps }`.

### Outcomes — `outcomes` (workstream H)
`ObjectiveId`, `MetricId`, `OutcomeId`, `MetricDirection` (`increase decrease maintain`),
`Metric { id, tenant_id, name, unit, direction, definition }`, `Objective { id, tenant_id, title,
description?, owner, metrics, due? }`, `Outcome { id, tenant_id, objective_id, metric_id,
baseline, target, observed?, measured_at?, evidence_refs }` with `progress()`.

### Cloud — `cloud` (workstream B)
Re-exports from `axiom-cloud`: `ObjectStorageProvider`, `SecretProvider`,
`EncryptionKeyProvider`, `MessageQueueProvider`, `EventProvider`, `WorkloadIdentityProvider`,
`AuditSink`, `ComputeProvider`, `DeploymentProvider`, `CloudError`, `CloudResult`, `ObjectMeta`,
`PutOptions`, `SecretValue`, `DataKey`, `ReceivedMessage`, `WorkloadIdentity`, `AuditSinkRecord`,
`JobSpec`, `JobStatus`, `DeploymentDescriptor`, `validate_name`. Plus `CloudProviderKind`
(`local aws gcp azure`).

### Errors — `error`
`ErrorResponse` = RFC 9457 problem details (`application/problem+json`,
`PROBLEM_JSON_CONTENT_TYPE`): `{ type (default "about:blank"), title, status, detail?, instance?,
code, correlation_id?, errors: [FieldError] }`; `FieldError { pointer (RFC 6901), code, message }`;
stable codes in `error::codes` (`unauthenticated forbidden approval_required tenant_mismatch
not_found conflict validation_failed rate_limited unsupported_api_version idempotency_key_reused
dependency_unavailable internal`). `ErrorResponse::forbidden(&AuthzDecision)` never reveals rule ids
or the deny reason (except `approval_required`).

### API conventions — `api`
`API_VERSION_HEADER = "x-axiom-api-version"` (value `1`; absent = current; unsupported = 400
`unsupported_api_version`), `ApiVersion` (`V1` = `"1"`, `CURRENT`, `parse`), `API_BASE_PATH =
"/api/v1"`, `REQUEST_ID_HEADER = "x-request-id"` and `TENANT_HEADER = "x-axiom-tenant"` (defined
by King's API crate; a stated tenant must equal the token's), `IDEMPOTENCY_KEY_HEADER =
"idempotency-key"`, `Page<T> { items, next_cursor? }`.

### Export — `export`
`schema_bundle()`, `schema_bundle_pretty()`, `SNAPSHOT_PATH`.

## Phase 2 additions (v0.3.0)

Additive MINOR release for the Phase 2 workstreams (M10–M17). Tests: `crates/contracts/tests/phase2.rs`
(round trips, invariants, stable codes, schema presence, backward compatibility). JSON Schema of every
type is in `crates/contracts/schema/contracts.schema.json`; the web app's TypeScript types are
generated from it (`apps/web/src/api/generated/contracts.ts`).

| Module | Types | Consumers | Notes |
|---|---|---|---|
| `decimal` | `Decimal`, `DecimalError` | all | CB-1 shape: `i128` scaled 10^6 = `numeric(38,6)`; wire is a string with 6 decimals (`"960.000000"`); integers accepted, JSON floats rejected; checked add/sub. `Money` (currency + minor units) stays with the outcomes crate until its owner promotes it. |
| `data_intel` | `ConnectorRecord`, `MappingId`, `MappingApprovalState`, `FieldMapping`, `RelationshipMapping`, `OntologyMapping`, `SourceProvenance`, `SchemaDriftKind`, `DriftSeverity`, `SchemaDriftEvent`, `DqDimension`, `DqStatus`, `DqMetric`, `IdentityLinkMethod`, `IdentityLinkState`, `MatchEvidence`, `IdentityLink` | M10, M12, M13, M14 | mapping lifecycle (aligned with M10) draft→in_review→approved/rejected, approved→blocked (breaking drift)→in_review, approved→superseded; only `approved` materialises; provenance may be field-level (field, property, transform, value hash); identity evidence carries attribute scores only, never compared values; `validate()` enforces four-eyes (decider ≠ proposer). DQ `not_evaluated` never counts as a pass. Transforms are named registry entries, never code. Drift carries metadata only, never record data. |
| `models` | `ModelHosting` (local/hosted/fake), `ModelApiKind` (ollama, llama_cpp, openai_compatible, anthropic, fake), `ModelProvider`, `ModelCallStatus`, `ModelCall` | M11, M14, M15 | providers disabled by default; credentials by secret reference only; a call records provider, model, tokens in/out, exact cost + ISO 4217 currency, latency, status, refusal code; no prompt/completion text. |
| `agent_runs` | `AgentRunId`, `RefusalReasonCode`, `AgentRunStatus`, `AgentRun` | M11, M14, M16 | 26 **stable** refusal codes (never renamed/reused; new ones appended, MINOR bump); `from_runtime_code` maps model-gateway error codes and agent run-status codes onto them. `validate()`: refusal set ⇔ status refused; finished_at set ⇔ terminal. |
| `bindings` | `VerificationMethod`, `WorkflowOutcomeBinding` | M11, M12, value ledger | a workflow/agent declares the outcome metric it moves, expected direction/effect, attribution window (1–365 days) and how the effect is verified; never changes an outcome's status. |
| `migration` | `MigrationPlanId`, `MigrationPlanState`, `MigrationStepKind`, `MigrationStep`, `MigrationPlan` | M12, M17 | `execution_order()` (dependency order, cycle/unknown/duplicate detection); `validate()` rejects external-write steps unless `external_writes_enabled` (default false) and requires an approver ≠ creator for approved/executing/completed plans. |
| `commercial` (M18) | `BillingInterval`, `MeterKind`, `Entitlement`, `Plan`, `UsageMeter`, `FeeKind`, `ValueBasis`, `OutcomeContractState`, `OutcomeTerm`, `OutcomeContract`, `InvoiceState`, `InvoiceLine`, `InvoiceDraft` | M18, M17 | exact decimals throughout; `InvoiceDraft::validate` checks lines sum exactly to the total, rejects `estimated` value and outcome lines without evidence; an active contract records customer acceptance; usage meters are idempotent per key. Drafts only — simulated billing, never a real charge. |
| `feed` | `FeedItemRef`, `FeedTag`, `NoteVisibility`, `FeedNote`, `is_valid_tag`, `FEED_NOTE_MAX_CHARS` | M14 | annotations never widen access to the item; tags `^[a-z0-9][a-z0-9_-]{0,63}$`; notes ≤ 4000 chars, plain text rendered escaped, private or tenant-visible. |

Refusal codes (wire strings): `policy_denied`, `approval_required`, `approval_rejected`,
`kill_switch_engaged`, `step_budget_exceeded`, `token_budget_exceeded`, `time_budget_exceeded`,
`cost_budget_exceeded`, `rate_limited`, `tenant_disabled`, `tenant_not_configured`,
`provider_disabled`, `provider_unavailable`, `provider_error`, `no_eligible_model`,
`config_invalid`, `content_filtered`, `prompt_injection_detected`, `data_exfiltration_blocked`,
`classification_exceeded`, `tool_not_allowed`, `invalid_tool_arguments`, `model_output_invalid`,
`evidence_insufficient`, `external_writes_disabled`, `cancelled_by_user`.

Not in 0.3.0 (would be breaking): switching `Outcome.baseline/target/observed` from `f64` to
`Decimal` (backlog F11 in `PHASE2_PLAN.md`, planned for 0.4.0 with its consumers).

## Not yet in the contract (requests welcome)
Graph query / search request shapes (M4), catalog lineage (M3), deployment profiles (M8) — to be
added as MINOR versions when the owning workstream proposes them.

## Contracts backlog (proposed / planned, not yet in `axiom-contracts`)

| ID | Item | Requested by | Proposal | Status |
|---|---|---|---|---|
| CB-1 | Decimal `Money` type | WS H (outcomes, PR #17) | Promote H's exact fixed-point decimal into the contract so every workstream that touches amounts (outcomes value ledger, catalog cost fields, intelligence metrics, billing) shares one type instead of each defining its own. Shape follows `crates/outcomes/src/money.rs` on `outcomes/m6`: `Decimal` = `i128` scaled by 10^6 (PostgreSQL `numeric(38, 6)`), checked arithmetic (overflow is an error, never wrapped or saturated), multiply/divide truncate toward zero, JSON wire form is a string (`"960.000000"`), integers accepted on input, floats rejected. Add `Money { amount: Decimal, currency }` with ISO 4217 alphabetic code and per-currency minor-unit exponent check. Lands as a MINOR bump (0.3.0, additive) after PR #17 merges; H then swaps its local module for the contract type. No `f32`/`f64` for any value that can reach a ledger. | proposed (INT) |
| CB-2 | `outcomes.action_taken` event, payload schema `axiom.action_taken/v1` | WS H defines it (PR #17); producers are WS G (M5 agents) and WS I (M7 automation) | Payload `ActionTakenEvent` as defined on `outcomes/m6` (`crates/outcomes/src/actions.rs`): `schema`, `event_id`, `idempotency_key`, `action_type`, `source` (`agent automation human`), `executed_by`, `status` (`completed failed cancelled`), `occurred_at`, optional `outcome`, `recommendation_id`, `insight_id`, `targets`, `evidence`, `markings`, `approval_ref`; `deny_unknown_fields`. Carried in the contracts `EventEnvelope` with `event_type = outcomes.action_taken` and `payload_schema = axiom.action_taken/v1` through the transactional outbox, or over `POST /api/v1/outcomes/actions`. References and ids only, no payload data. Recording an action never changes an outcome's status. Moves into `axiom-contracts` (MINOR) once PR #17 merges so G and I code against the contract, not the outcomes crate. | planned (registered by INT) |

