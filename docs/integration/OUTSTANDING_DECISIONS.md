# Outstanding decisions (owner: INT)

| ID | Decision needed | Options | Recommendation (INT) | Who decides | Status |
|---|---|---|---|---|---|
| OD-1 | PR #3 (`hardening/m0.1`, King) also contains the M1 ontology engine (`crates/ontology`, migration `20261231000007_ontology_engine.sql`), but ontology is workstream C's path | (a) King splits ontology out of #3 and C takes it over (branch `ontology/king-handoff` exists at 03915bf); (b) C rebases on #3 and owns follow-ups | (a): keep #3 security-only so it can merge first; C re-numbers the ontology migration into its block `20270102*` unless it is already merged | coordinator + King + C | open |
| OD-2 | PR #3 also adds `apps/web` (React/Vite/Cytoscape), J's path | (a) move to `frontend/*`; (b) J builds on it | (a), same reason as OD-1 | coordinator + King + J | open |
| OD-3 | Owner of `crates/events` and `crates/evidence` (written in M0, not in the ownership table) | A (King) or INT | events → A (it binds tenant tx); evidence → INT/K (assurance) | coordinator | open |
| OD-4 | Owner of `schemas/connectors/**` (manifest JSON Schema mirrored in contracts) | D or INT | D owns manifests; the manifest **schema** is a shared interface → change via INT (contracts bump) | coordinator | open |
| OD-5 | Contract additions for M3 (lineage), M4 (graph query/search), M8 (deployment profile) | add now vs. on demand | on demand, as MINOR bumps proposed by the owning workstream | INT | open |
| OD-6 | Repository visibility (public) for proprietary code | private / keep public | make private before any customer-specific artifact lands | Ram | open (SB-2) |
| OD-7 | Branch protection on `main` (required checks: ci-stage-a lint/test/supply-chain, integration-guards; PR required; no force-push) | enable / keep agent-enforced | enable; agents never change settings themselves | Ram | open (SB-1) |
| OD-8 | Stale branches (`cloud/gcp-azure*`, `wip/m0-tenant-binding`, `build/stage-b`) | delete / keep | delete after Ram confirms (merged or superseded) | Ram | open |
