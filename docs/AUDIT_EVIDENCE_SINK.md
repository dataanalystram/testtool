# External append-only audit evidence sink (design, M0.1)

Status: **design** — not deployed. Real-cloud execution needs owner authorisation (Stage C).

## Why
The PostgreSQL audit log is **tamper-evident, not tamper-proof**. Triggers and a per-tenant
SHA-256 hash chain detect edits and deletions made by the application roles, but a database
superuser (or anyone holding the instance) can disable triggers, rewrite rows and recompute the
whole chain so that it self-verifies (demonstrated in `crates/audit/tests/audit_m01.rs`, AU-102
truncation and AU-103 consistent rewrite). Evidence therefore has to leave the database's trust
domain.

## Design
1. **Checkpoint signer** (implemented: `axiom_audit::CheckpointSigner`). A separate process with
   an Ed25519 key that the database and the API cannot read (production: Cloud KMS asymmetric
   signing key `EC_SIGN_ED25519`, signer service account has only `cloudkms.signerVerifier` on that
   key). Every N minutes (and at every tenant offboarding) it verifies each tenant's chain **in Rust**
   (`verify_chain`) and signs `(tenant, seq, head_hash, created_at, key_id)`. It refuses to sign a
   broken chain (AU-105).
2. **Sink**: a Cloud Storage bucket in a **separate GCP project** owned by the security function:
   - **Bucket Lock**: retention policy (e.g. 400 days ≥ SOC 2 / ISO audit period) **locked**, so no
     identity — including project owners — can delete or overwrite objects before expiry;
   - **Object Versioning** on; uniform bucket-level access; public access prevention enforced;
   - CMEK with a key in the security project; Data Access audit logs on for the bucket;
   - writer SA: `roles/storage.objectCreator` only (create, no overwrite/delete/list);
     verifier SA: `roles/storage.objectViewer`; no human has write access;
   - object names `checkpoints/<tenant>/<yyyy>/<mm>/<dd>/<seq>-<created_at>.json` and
     `batches/<tenant>/<from_seq>-<to_seq>.jsonl` (the audit rows themselves, hashes only, no payloads).
3. **Verification** (implemented: `verify_against_checkpoints`): the verifier reads checkpoints
   from the sink (trusted) and the chain from the database (untrusted) and requires that every
   checkpointed `(seq, head_hash)` is still present. Detects truncation (missing seq), rewrites
   (hash differs), forged checkpoints (signature) and cross-tenant substitution (AU-101..106).
4. **BYOC / other clouds**: the same `AuditSink` trait maps to S3 Object Lock (compliance mode) on
   AWS and immutable blob storage with a locked time-based retention policy on Azure.
5. **Alerting**: verification failures raise a security incident (POL-IR) and are themselves
   written to the sink.

## Residual risks
- Events between the last checkpoint and a compromise can be lost or altered; shorten the interval
  and export batches continuously to reduce the window.
- The signer key is the root of trust; KMS key IAM and key-usage audit logs are monitored.
- Emulator tests (Floci GCS) prove functional behaviour only, not Bucket Lock semantics; Bucket Lock
  must be validated in a real project (Stage C, pending authorisation).
