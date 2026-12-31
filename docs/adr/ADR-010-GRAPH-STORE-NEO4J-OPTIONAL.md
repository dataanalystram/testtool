# ADR-010: Graph queries on PostgreSQL; Neo4j optional and benchmark-gated

- Status: Accepted (owner decision 2026-12-30) · Date: 2026-12-30

## Decision
The M1 ontology graph (objects, links, traversal, aggregates) is stored and queried in
**PostgreSQL** (recursive CTEs over tenant-bound, RLS-protected tables, with the security filter
applied inside the traversal). **Neo4j is not introduced** unless a benchmark shows PostgreSQL
cannot meet an agreed workload. Gate to introduce it:
1. a reproducible benchmark (dataset size, query mix, p50/p99 latency, concurrency) on PostgreSQL;
2. the same benchmark on Neo4j showing a material gain on a workload customers actually need;
3. a security design proving tenant isolation and object-level authorisation are preserved
   (no unfiltered traversal), plus BYOC operability and licence review.
Visualisation never justifies Neo4j (Cytoscape.js renders API results; ADR-008).
Business ontology definitions stay independent of the storage technology.
