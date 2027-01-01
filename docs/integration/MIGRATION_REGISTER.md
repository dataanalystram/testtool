# Migration register (owner: INT, axiom-int)

sqlx migrations in `migrations/`, integer versions `YYYYMMDDNNNNNN`, applied to a fresh database
per test run. Every new migration is added here **in the same PR** that adds it;
`.github/workflows/integration-guards.yml` (job `migrations`) and the assurance control check
`ACC-MIGRATION-REGISTER` (`tools/assurance/control_checks.py`, same block table) fail a PR whose migration is
unregistered, duplicated, badly named or outside its workstream's block.

## Reserved blocks

| Workstream | Owner handle | Block (inclusive) | Notes |
|---|---|---|---|
| A Security (King) | axiom-m01-core | 20261230000000 – 20261231999999 | keeps its existing 2026123x numbers |
| INT Contracts | axiom-int | 20270101000000 – 20270101009999 | none planned (contracts are pure types) |
| C Ontology M1 | axiom-ws-ontology | 20270102000000 – 20270102009999 | |
| D Connectors M2 | axiom-ws-connectors | 20270103000000 – 20270103009999 | |
| E Catalog M3 | wave 2 | 20270104000000 – 20270104009999 | |
| F Intelligence M4 | wave 2 | 20270105000000 – 20270105009999 | |
| G Agentic M5 | wave 2 | 20270106000000 – 20270106009999 | |
| H Outcomes M6 | wave 2 | 20270107000000 – 20270107009999 | |
| I Automation M7 | wave 2 | 20270108000000 – 20270108009999 | |
| I-b Automation M7b (discovery, reconciliation, migration planning) | axiom-ws-automation | 20270108100000 – 20270108199999 | reserved for M7b (coordinator brief, 31 Dec 2026) |
| K Assurance M9 | wave 2 | 20270109000000 – 20270109009999 | |
| B Cloud/BYOC | axiom-ws-cloud | 20270110000000 – 20270110009999 | only if needed |
| J Frontend | axiom-ws-frontend | none | no database migrations |
| **Phase 2 / M10–M20** (reserved 2027-01-01; see `PHASE2_PLAN.md`; milestone branches `build/m1x-*` use the same blocks) | | | |
| INT2 integration | int2/* | 20270111000000 – 20270111009999 | none planned (contracts are pure types) |
| M10 Data intelligence | m10/* | 20270112000000 – 20270112009999 | mappings, provenance, drift, DQ, identity links, sync state |
| M11 Agentic infrastructure | m11/* | 20270113000000 – 20270113009999 | model providers, model calls, agent runs, agent memory |
| M12 Implementation and migration | m12/* | 20270114000000 – 20270114009999 | migration plans/steps, dry-run and reconciliation results |
| M13 Advanced ontology | m13/* | 20270115000000 – 20270115009999 | temporal graph, scenarios, impact analysis |
| M14 Frontend (API add-ons only) | m14/*, frontend/* | 20270116000000 – 20270116009999 | feed tags/notes, favourites (server tables only) |
| M16 Security and compliance | m16/* | 20270117000000 – 20270117009999 | Keycloak admin events, access reviews, incidents, key rotation |
| M15 Performance | m15/* | none | bench schemas live in the test database only |
| M17 Pilot scenarios | m17/* | 20270118000000 – 20270118009999 | fixtures only; no production schema |
| M18 Commercial and customer administration | build/m18-* , m18/* | 20270119000000 – 20270119009999 | plans, entitlements, usage meters, contracts, invoice drafts (simulated billing only) |
| M19 Cloud portability and BYOC | build/m19-*, m19/* | 20270120000000 – 20270120009999 | only if BYOC control-plane state needs tables |
| M20 Production release | build/m20-*, m20/* | 20270121000000 – 20270121009999 | release/version metadata only |

Rules: tenant tables have RLS enabled **and forced** and are covered by the catalog conformance
test; a migration never edits another block's objects without a recorded decision in
`OUTSTANDING_DECISIONS.md`; merged migrations are immutable (fix forward).

## On `main` (a1b73b5)

| Version | File | Block | Owner | Status |
|---|---|---|---|---|
| 20261230000001 | 20261230000001_tenancy_foundation.sql | A | King | merged (PR #1) |
| 20261230000002 | 20261230000002_tenant_data.sql | A | King | merged (PR #1) |
| 20261230000003 | 20261230000003_events_outbox.sql | A | King | merged (PR #1) |
| 20261230000004 | 20261230000004_audit_and_policies.sql | A | King | merged (PR #1) |

## Open branches (not on main)

| Version | File | Branch / PR | Block | Status |
|---|---|---|---|---|
| 20261231000008 | 20261231000008_durable_permits_and_approvals.sql | hardening/m0.2 / PR #10 | A | open (durable permit ledger + approval store; 000007 stays withdrawn, never reused) |
| 20261231000009 | 20261231000009_session_revocations.sql | hardening/m0.2 / PR #10 | A | open (IdP session revocations shared across API instances; owner-locked) |
| 20261231000005 | 20261231000005_r1_transaction_bound_binding.sql | hardening/m0.1 / PR #3 | A | open (in PR #3, merges with M0.1) |
| 20261231000006 | 20261231000006_principal_binding_and_policy_approvals.sql | hardening/m0.1 / PR #3 | A | open (in PR #3, merges with M0.1) |
| 20261231000007 | 20261231000007_ontology_engine.sql | ~~hardening/m0.1~~ removed from PR #3 (2d2e733); kept only on `ontology/king-handoff` | A number, ontology content | withdrawn by A; ontology tables are C's (OD-1) and use C's block |
| 20270102000001 | 20270102000001_ontology_engine.sql | ontology/m1-engine | C | open (M1 PR): ontology versions, evidence, entity sources, relationship assertion/validity columns |
| 20270102000002 | 20270102000002_ontology_history_events.sql | ontology/m1-engine | C | open (M1 PR): entity history trigger, append-only business events (FKs ON DELETE RESTRICT), one current relationship per (type, source, target), evidence reverse-lookup indexes. Drops block A's `relationships` unique constraint: decision [OD-9](OUTSTANDING_DECISIONS.md) |
| 20270103000001 | 20270103000001_connector_sync_state.sql | connectors/sdk-v1 / PR #9 | D | merged (PR #9, 68335d2) |
| 20270103000002 | 20270103000002_connector_webhook_deliveries.sql | connectors/sdk-v1 / PR #9 | D | merged (PR #9, 68335d2): durable webhook replay guard, RLS forced, no DELETE grant |
| 20270104000001 | 20270104000001_catalog.sql | catalog/m3-catalog | E | open (M3 PR #11): catalog sources, assets (+ append-only versions), owners, tag policies + tags, labels + asset labels (propagated), glossary/categories/terms/relations/term-asset links, lineage edges, quality rules + append-only results, access requests + grants (principal-bound state-machine triggers, never self-approved), append-only discovery receipts; all RLS forced via apply_tenant_rls |
| 20270105000001 | 20270105000001_intelligence_metric_definitions.sql | intelligence/m4 / PR #13 | F | open (M4 PR): per-tenant metric definitions, immutable versions, one-way certification with separation of duties (CHECK + trigger), no DELETE/TRUNCATE; RLS forced via `axiom.apply_tenant_rls` |
| 20270106000001 | 20270106000001_agents.sql | agentic/m5 / PR #15 | G | open (M5): agent definitions (append-only versions, catalog asset link), MFA-human kill switches (+ append-only events), runs, append-only run steps and model-call audit (hashes only), drafts with a principal-bound review state machine (never self-approved, approval_ref required to execute) + append-only draft events, durable agent job queue (SKIP LOCKED leases, attempts, dead letter); all RLS forced via apply_tenant_rls, no DELETE grant |
| 20261231000010 | 20261231000010_agent_policy_profiles.sql | hardening/m0.3 / PR #19 | A | open (M0.3): durable agent policy profiles + append-only history; writes only via SECURITY DEFINER put/suspend functions (bound MFA human with policy.agent_profiles; kill switch also policy.agent_suspend); RLS forced; no DELETE/TRUNCATE |
| 20261231000011 | 20261231000011_permit_ledger_retention.sql | hardening/m0.3 / PR #19 | A | open (M0.3): permit_redemptions DELETE allowed only for rows expired > 1 day (trigger floor, even for the owner); per-tenant purge via axiom.purge_permit_redemptions (capability authz.permit_purge, retention 1-400 days) |
| 20270107000001 | 20270107000001_outcomes.sql | outcomes/m6 / PR #17 | H | open (M6 PR): outcome definitions (immutable versions, FK to pinned metric versions), outcome contracts (one approval by a bound principal with MFA, never the author: CHECK + trigger), append-only KPI observations (database time), recommendations, actions taken (idempotent, no FK to references the producer may not see), value ledger (append-only, certification once with MFA and separation of duties, reversals as exact negations never by the author and with MFA for certified entries, contracted entries need an approved contract, at most one live entry per contract version / outcome version via trigger-set slot + partial unique index, per-author idempotency key), actions with server-set recorded_at and a 7-day back-dating CHECK, observations with an `exact` flag, per-user feed state (restrictive own-principal policy); author columns must equal the bound principal; no DELETE/TRUNCATE; all RLS forced via `axiom.apply_tenant_rls` |
| 20270106000002 | 20270106000002_agent_draft_guard_null_safe.sql | hardening/m0.4 / PR #25 | G (M5 review follow-up, by A) | open (M0.4): CREATE OR REPLACE axiom.agent_draft_guard with a NULL-safe final check (`IF v_ok IS NOT TRUE`); no other change |
| 20270108000001 | 20270108000001_automation.sql | automation/m7 / PR #20 | I | open (M7): workflows (immutable owner) + versions (draft/submitted/published/superseded/retired; frozen after submit; publish only by an MFA human who is not the author with `automation.certify`; one published version per workflow), MFA-human kill switches (+ append-only events; release needs `automation.administer`), runs (one per workflow + trigger key, references only), run steps, human approvals (MFA, never the owner/initiator, `automation.approve`), append-only in-app notification feed, durable job queue (SKIP LOCKED leases, attempts, dead letter), trigger cursors; review fixes: guard on agent_drafts (run starter / owner never decide a run's draft, no edits), step evidence guard, run starter binding, approval cancel/expire rights, owner attestations (24 h, MFA refresh), simulation log; all RLS forced via apply_tenant_rls, no DELETE grant |
| 20270108100001 | 20270108100001_reconcile.sql | automation/m7b / PR #24 | I-b | open (M7b): reconcile rules (append-only versions, author bound to the principal; version guard: a new version only from the latest version's author or their granted editor, reconcile_rule_editors append-only), runs (starter bound; input entity list for reader coverage), FACT findings with evidence and union markings (append-only), fix proposals referencing M5 drafts (requester bound, human), discovery sources (identity/labels/catalog link immutable, link guard: catalog source of the same connector and labels at least its classification; runner advances schedule only), metadata-only snapshots and drift (append-only), dry-run migration plans (append-only, never executed); all RLS forced via apply_tenant_rls, no DELETE grant |
| 20270108000002 | 20270108000002_automation_guards_null_safe.sql | hardening/m0.4 / PR #25 | I (hardening, by A) | open (M0.4): CREATE OR REPLACE axiom.automation_version_guard / axiom.automation_approval_guard with a NULL-safe final check (`IF v_ok IS NOT TRUE`); no other change |
| 20261231000012 | 20261231000012_principal_status.sql | hardening/m0.4 / PR #25 | A | open (M0.4): per-tenant append-only principal status (active/disabled/offboarded) written only by axiom.set_principal_status (MFA human, capability principals.administer, never self); axiom.principal_inactive (fails closed unbound); realm-level owner-locked status feed for API instances; durable non-expiring per-subject revocation marks (trigger on session_revocations) + axiom.subject_revoked_since |
| 20270112000001 | 20270112000001_data_intel.sql | m10/data-intel / PR #30 | M10 (Phase 2 block 20270112...) | open (M10): versioned discovery snapshots + drift (append-only), connector capability versions (writes_enabled must be false), connection tests (error class only), credential references (secret-store names only, MFA human, contiguous versions), mapping versions (immutable content; status workflow guard: author submits, MFA human != author decides, drift blocks), mapping decisions (append-only), resumable sync cursors, sync runs (append-only), record ledger, field-level property provenance (append-only lineage), identity links + relationship proposals (decision guard: MFA human, not the creator), DQ metrics and reconciliation reports (append-only); all RLS forced via apply_tenant_rls, no DELETE/TRUNCATE |
