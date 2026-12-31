//! PostgreSQL implementation of the storage-independent Axiom ontology interfaces
//! ([`axiom_ontology::api::OntologyStore`], [`axiom_ontology::api::GraphQuery`],
//! [`axiom_ontology::traverse::GraphBackend`]).
//!
//! [`PgGraph`] wraps a connection that is ALREADY inside a tenant-bound transaction
//! (`TenantTx::conn()`), so row-level security confines every statement to one tenant. Security
//! filtering of reads (visibility, redaction, temporal validity) is applied in Rust by the shared
//! `axiom_ontology` code, identically for every backend.
//!
//! * [`store`] - definition lifecycle, instance writes and the secure read helpers.
//! * [`usecase`] - the first synthetic multi-system business use case (financial exposure).

pub mod store;
pub mod usecase;

use std::collections::BTreeMap;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::PgConnection;
use uuid::Uuid;

use axiom_ontology::OntologyError;
use axiom_ontology::api::{Caller, EventRecord, GraphQuery, OntologyStore, PublishResult, SearchRequest, SearchResult, VersionInfo};
use axiom_ontology::impact::Impact;
use axiom_ontology::model::OntologyDefinition;
use axiom_ontology::security::{LinkRecord, ObjectRecord, VisibleObject};
use axiom_ontology::traverse::GraphBackend;

/// The PostgreSQL ontology store / graph over one tenant-bound connection.
#[derive(Debug)]
pub struct PgGraph<'c> {
    conn: &'c mut PgConnection,
}

impl<'c> PgGraph<'c> {
    /// `conn` must be the connection of a tenant-bound transaction.
    pub fn new(conn: &'c mut PgConnection) -> Self {
        Self { conn }
    }

    pub fn conn(&mut self) -> &mut PgConnection {
        self.conn
    }
}

#[async_trait]
impl GraphBackend for PgGraph<'_> {
    async fn objects(&mut self, ids: &[Uuid], _as_of: DateTime<Utc>) -> Result<Vec<ObjectRecord>, OntologyError> {
        // Returns rows whatever their validity; the traversal filters by `as_of`.
        store::objects_by_id(self.conn, ids).await
    }

    async fn links_around(&mut self, ids: &[Uuid], as_of: DateTime<Utc>) -> Result<Vec<LinkRecord>, OntologyError> {
        store::raw_links(self.conn, ids, as_of).await
    }
}

#[async_trait]
impl GraphQuery for PgGraph<'_> {
    async fn get(
        &mut self,
        caller: &Caller,
        def: Option<&OntologyDefinition>,
        id: Uuid,
        as_of: Option<DateTime<Utc>>,
    ) -> Result<Option<VisibleObject>, OntologyError> {
        store::secure_get_as_of(self.conn, caller, def, id, as_of.unwrap_or(caller.now)).await
    }

    async fn search(
        &mut self,
        caller: &Caller,
        def: Option<&OntologyDefinition>,
        req: &SearchRequest,
    ) -> Result<SearchResult, OntologyError> {
        let (total_visible, items) =
            store::secure_search(self.conn, caller, def, req.object_type.as_deref(), req.q.as_deref(), req.limit).await?;
        Ok(SearchResult { total_visible, items })
    }

    async fn counts(&mut self, caller: &Caller) -> Result<BTreeMap<String, usize>, OntologyError> {
        store::secure_counts(self.conn, caller).await
    }

    async fn events(
        &mut self,
        caller: &Caller,
        def: Option<&OntologyDefinition>,
        subject: Uuid,
        as_of: Option<DateTime<Utc>>,
    ) -> Result<Option<Vec<EventRecord>>, OntologyError> {
        store::secure_events(self.conn, caller, def, subject, as_of.unwrap_or(caller.now)).await
    }
}

#[async_trait]
impl OntologyStore for PgGraph<'_> {
    async fn save_draft(&mut self, def: &OntologyDefinition, actor: &str) -> Result<i32, OntologyError> {
        store::save_draft(self.conn, def, actor).await
    }

    async fn publish(&mut self, version: i32, actor: &str) -> Result<PublishResult, OntologyError> {
        store::publish(self.conn, version, actor).await
    }

    async fn published(&mut self) -> Result<Option<(i32, OntologyDefinition)>, OntologyError> {
        store::published(self.conn).await
    }

    async fn versions(&mut self) -> Result<Vec<VersionInfo>, OntologyError> {
        store::versions(self.conn).await
    }

    async fn impact_of(&mut self, version: i32) -> Result<Impact, OntologyError> {
        store::impact_of(self.conn, version).await
    }
}
