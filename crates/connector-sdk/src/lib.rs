//! Axiom connector SDK (milestone M2, directive §8).
//!
//! Building blocks every connector uses:
//!
//! * [`auth`]: API-key header, HTTP Basic, bearer token, OAuth 2.0 client credentials and
//!   OAuth 2.0 JWT bearer (RFC 7523). Configuration holds only **secret names**; secret values
//!   come from an [`axiom_contracts::cloud::SecretProvider`] at call time and are never logged.
//! * [`egress`]: SSRF guard for every outbound request (https only outside local profiles,
//!   internal / metadata / private destinations refused at connect time via a guarded resolver).
//! * [`http`]: one HTTP client per connection with authentication, a token-bucket
//!   [`ratelimit`] limiter, `Retry-After` handling, jittered exponential [`retry`] and a
//!   read-only guard ([`write_gate`]).
//! * [`pagination`]: cursor, offset, page-number and next-URL pagination with loop protection.
//! * [`schema`]: object / property / relationship discovery types, fingerprints and
//!   schema-drift detection. Vendor and customer custom objects are preserved verbatim.
//! * [`incremental`]: watermarks / change tokens and a sync-state store.
//! * [`webhook`]: HMAC signature verification with timestamp tolerance and replay protection.
//! * [`idempotency`]: deterministic idempotency keys and content hashes for ingested records.
//! * [`reconcile`]: count and order-independent checksum reconciliation.
//! * [`manifest`]: capability manifests validated against `schemas/connectors/manifest.schema.json`.
//! * [`runner`]: drives a [`connector::Connector`] and emits every record, checkpoint and drift
//!   finding through the transactional outbox (`axiom-events`) inside a tenant-bound
//!   transaction (`axiom-tenancy`).
//!
//! Connectors are **read-only by default**. The write path does not exist unless the crate is
//! compiled with the `write-capability` feature (off everywhere, including CI) and a runtime
//! grant names the connector, object and operation.

pub mod auth;
pub mod connector;
pub mod egress;
pub mod error;
pub mod http;
pub mod idempotency;
pub mod ids;
pub mod incremental;
pub mod manifest;
pub mod pagination;
pub mod pg_replay;
pub mod pg_state;
pub mod ratelimit;
pub mod reconcile;
pub mod retry;
pub mod runner;
pub mod schema;
pub mod webhook;
pub mod write_gate;

pub use connector::{Connector, ObjectRef, ReadRequest, Record};
pub use error::ConnectorError;
pub use ids::ConnectionId;

/// Shared contracts this SDK speaks (owner: axiom-int).
pub use axiom_contracts::{ConnectorManifest, ErrorResponse, EventEnvelope, SourceSystemRef, TenantId};

/// True when the in-memory test doubles are compiled in. The config crate must refuse to start
/// a staging or production process when this is true.
pub const TEST_IMPLS_COMPILED: bool = cfg!(feature = "test-impls");
