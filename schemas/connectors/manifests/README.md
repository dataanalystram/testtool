# Moved

The capability manifests now live in `connectors/manifests/` (one per built-in connector) and
are validated against `schemas/connectors/manifest.schema.json` by
`crates/connectors-builtin/tests/manifests.rs`. The research drafts that were here were
superseded by those manifests (every capability now cites the official page it was read on).
