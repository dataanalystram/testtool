//! Incremental ingestion state: watermarks (modified-since timestamps, keyset values) and
//! vendor change tokens, plus the schema fingerprint seen on the last run.
//!
//! Watermarks only move forward after the records up to them were committed to the outbox
//! (see [`crate::runner`]), so a crash re-reads at most one page and the idempotency keys
//! absorb the overlap.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::ConnectorError;
use crate::schema::ObjectSchema;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum Watermark {
    /// Records modified at or after this instant (inclusive: vendors round timestamps).
    Timestamp(DateTime<Utc>),
    /// Opaque vendor change token / delta link.
    Token(String),
    /// Monotonic integer key (keyset over a sequence or bigint primary key).
    Integer(i64),
}

impl Watermark {
    /// The later of two watermarks of the same kind; tokens are replaced, never compared.
    pub fn advance(current: Option<&Watermark>, seen: &Watermark) -> Watermark {
        match (current, seen) {
            (Some(Watermark::Timestamp(a)), Watermark::Timestamp(b)) => Watermark::Timestamp((*a).max(*b)),
            (Some(Watermark::Integer(a)), Watermark::Integer(b)) => Watermark::Integer((*a).max(*b)),
            _ => seen.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SyncState {
    pub connector: String,
    pub connection: String,
    pub object: String,
    pub watermark: Option<Watermark>,
    /// Schema accepted on the last run, for drift detection.
    pub schema: Option<ObjectSchema>,
    pub last_run_id: Option<String>,
    pub updated_at: Option<DateTime<Utc>>,
}

impl SyncState {
    pub fn initial(connector: &str, connection: &str, object: &str) -> Self {
        Self {
            connector: connector.to_owned(),
            connection: connection.to_owned(),
            object: object.to_owned(),
            watermark: None,
            schema: None,
            last_run_id: None,
            updated_at: None,
        }
    }
}

/// Persistence for [`SyncState`]. The durable PostgreSQL implementation needs a tenant table
/// (migration block 20270103…); it is deferred until the catalog-conformance test stops
/// hard-coding the table count (request to Workstream A in the PR). Every checkpoint is also
/// emitted as a `connector.sync.checkpoint` outbox event, so state can be rebuilt from events.
#[async_trait]
pub trait SyncStateStore: Send + Sync {
    async fn load(&self, connector: &str, connection: &str, object: &str) -> Result<Option<SyncState>, ConnectorError>;
    async fn save(&self, state: &SyncState) -> Result<(), ConnectorError>;
}

#[cfg(any(test, feature = "test-impls"))]
pub use memory::MemoryStateStore;

#[cfg(any(test, feature = "test-impls"))]
mod memory {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use super::*;

    /// In-memory store for tests.
    #[derive(Debug, Default)]
    pub struct MemoryStateStore {
        inner: Mutex<HashMap<(String, String, String), SyncState>>,
    }

    #[async_trait]
    impl SyncStateStore for MemoryStateStore {
        async fn load(&self, connector: &str, connection: &str, object: &str) -> Result<Option<SyncState>, ConnectorError> {
            let m = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            Ok(m.get(&(connector.to_owned(), connection.to_owned(), object.to_owned())).cloned())
        }
        async fn save(&self, state: &SyncState) -> Result<(), ConnectorError> {
            let mut m = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            m.insert((state.connector.clone(), state.connection.clone(), state.object.clone()), state.clone());
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watermark_only_moves_forward() {
        let t1 = DateTime::parse_from_rfc3339("2026-12-01T00:00:00Z").unwrap().with_timezone(&Utc);
        let t2 = DateTime::parse_from_rfc3339("2026-12-02T00:00:00Z").unwrap().with_timezone(&Utc);
        assert_eq!(Watermark::advance(Some(&Watermark::Timestamp(t2)), &Watermark::Timestamp(t1)), Watermark::Timestamp(t2));
        assert_eq!(Watermark::advance(Some(&Watermark::Timestamp(t1)), &Watermark::Timestamp(t2)), Watermark::Timestamp(t2));
        assert_eq!(Watermark::advance(None, &Watermark::Integer(5)), Watermark::Integer(5));
        assert_eq!(Watermark::advance(Some(&Watermark::Integer(9)), &Watermark::Integer(5)), Watermark::Integer(9));
    }
}
