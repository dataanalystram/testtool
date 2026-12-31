# Axiom enterprise intelligence (M4) — deterministic first

Status: in progress on `intelligence/m4` (workstream F). All sample data is synthetic.

## Scope of this increment
- `crates/intelligence` (`axiom-intelligence`): storage-independent, deterministic calculation
  engine over a **secure snapshot** of the ontology (only objects and links the caller may see),
  typed explanations, result labels (FACT / DERIVED / INFERRED / PREDICTED), a pluggable
  prediction-model interface (no model is called; the default model returns nothing), metric
  definitions in a restricted YAML language, and the `axiom.insight/v1` feed-item record.
- `crates/intelligence-store-pg` (`axiom-intelligence-store-pg`): loads the secure snapshot from
  PostgreSQL inside the caller's tenant-bound transaction, stores metric definitions per tenant
  (block F migration, RLS forced), and assembles the answers.
- `crates/api/src/intelligence.rs`: HTTP routes, central authorization on every route,
  hidden == missing, audit of every computation and write.

Details of formulas, the metric language and the security model are filled in as the code lands.
