# Interface version register (owner: INT)

| Interface | Version | Defined in | Snapshot / spec | Status | Since |
|---|---|---|---|---|---|
| Shared contracts (`axiom-contracts`) | **0.3.0** | `crates/contracts` | `crates/contracts/schema/contracts.schema.json` | 0.3.0 on PR #29 (INT2, int2/housekeeping); 0.2.0 ratified on PR #10 | 2027-01-01 |
| HTTP API | v1 (`x-axiom-api-version: 1`, `/api/v1`) | `axiom_contracts::api` | RFC 9457 errors | PR #4 (API crate on PR #3) | 2026-12-30 |
| Connector manifest | `manifest_version` x.y.z per manifest | `schemas/connectors/manifest.schema.json` | mirrored by `axiom_contracts::connectors` | main | M0 |
| Event envelope | v1 (implicit) | `axiom_events::EventEnvelope` | mirrored by `axiom_contracts::EventEnvelope` (+ optional `payload_schema`) | main | M0 |
| Evidence record | v1 (implicit) | `axiom_evidence::EvidenceRecord`, `compliance/evidence/evidence.schema.json` | mirrored | main | M0 |
| Audit canonical form | v1 (`axiom.audit_canonical`, byte-identical Rust `canonical`) | `crates/audit`, migration 20261230000004 | — | main | M0 |
| Tenant binding token | `v1.` prefix | `crates/tenancy` (`TenantBinder::mint`) | — | main; R1 transaction-bound variant on PR #3 | M0 |
| Permit binding | M0.1 | `axiom_authorization::PermitBinding` (PR #3) | mirrored by `axiom_contracts::PermitBinding` | open | — |
| Cloud provider traits | M0/§3 | `crates/cloud` | `axiom_cloud::contract` suite | main | PR #2 |
| Action-taken event (`outcomes.action_taken`) | `axiom.action_taken/v1` | `crates/outcomes/src/actions.rs` (PR #17, `outcomes/m6`) | JSON payload in `EventEnvelope`; see CONTRACTS.md CB-2 | planned — moves to `axiom-contracts` after #17 merges | — |
| Decimal `Money` | `Decimal` landed in contracts 0.3.0; `Money` still proposed | `crates/outcomes/src/money.rs` (PR #17) today | string wire form, `numeric(38, 6)`; see CONTRACTS.md CB-1 | proposed | — |

## Change log — `axiom-contracts`

| Version | Date | Change | Breaking | PR |
|---|---|---|---|---|
| 0.1.0 | 2026-12-30 | Initial contract set (see `CONTRACTS.md`) | — | #4 |
| 0.2.0 | 2026-12-31 | Additive: `Verb::ExpandAccess` (`expand_access`, humans only); deny reasons `MarkingNotHeld`, `PurposeActionNotAllowed`, `ExpandAccessRequiresHuman`. Ratified by A acting for INT; **countersigned by INT (axiom-int) 2026-12-31**, PR int/housekeeping-1 | no (MINOR, additive enum variants; exhaustive matchers in consumers must add arms) | #10 |
| 0.3.0 | 2027-01-01 | Additive Phase 2 set: `Decimal` (CB-1 shape), data intelligence (`ConnectorRecord`, `OntologyMapping` + approval state, `SourceProvenance`, `SchemaDriftEvent`, `DqMetric`, `IdentityLink`), `ModelProvider`/`ModelCall`, `AgentRun` + stable `RefusalReasonCode`, `WorkflowOutcomeBinding`, `MigrationPlan`/`MigrationStep`, `FeedTag`/`FeedNote`. See CONTRACTS.md "Phase 2 additions" | no (MINOR, new types only; no existing type changed) | #29 |

Bump rules: additive → MINOR; breaking → MAJOR (MINOR while 0.x). Doc-comment-only changes
regenerate the snapshot but need no bump (the guard ignores `description`/`title`).
