# M7b — Environment discovery, reconciliation and migration planning

Status: in progress (branch `automation/m7b`). This document is completed as the work lands.

Scope:
- Discovery: scheduled read-only inventory of connected systems through M2 connectors, catalog schema events, drift between runs.
- Reconciliation: declarative `axiom.reconcile/v1` rules comparing two sources mapped to one ontology type.
- Migration planning: dry-run only. Execution to external systems is not implemented (write gate compiled out).
