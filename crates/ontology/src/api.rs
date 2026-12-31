//! Storage-independent store interfaces. The PostgreSQL implementation lives in
//! `axiom-ontology-store-pg`; a graph-engine projection can implement [`GraphQuery`] later.
//!
//! Every read takes a [`Caller`] (the security context). Implementations must return only what
//! the caller may see, and totals / counts must be computed over visible objects only, never
//! capped or sampled in a way that changes them.

use std::collections::BTreeMap;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use uuid::Uuid;

use crate::OntologyError;
use crate::impact::Impact;
use crate::model::OntologyDefinition;
use crate::security::VisibleObject;
use crate::traverse::{GraphBackend, GraphPath, Subgraph, TraversalRequest, shortest_path, traverse};

/// The caller of a read: subject, policy, markings held, and the evaluation instant.
pub use crate::security::SecurityContext as Caller;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VersionInfo {
    pub version: i32,
    pub status: String,
    pub definition_sha256: String,
    pub created_by: String,
    pub published_by: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PublishResult {
    pub version: i32,
    pub previous: Option<i32>,
    pub impact: Impact,
}

/// Definition lifecycle: draft -> published -> superseded.
#[async_trait]
pub trait OntologyStore: Send {
    async fn save_draft(&mut self, def: &OntologyDefinition, actor: &str) -> Result<i32, OntologyError>;
    async fn publish(&mut self, version: i32, actor: &str) -> Result<PublishResult, OntologyError>;
    async fn published(&mut self) -> Result<Option<(i32, OntologyDefinition)>, OntologyError>;
    async fn versions(&mut self) -> Result<Vec<VersionInfo>, OntologyError>;
    async fn impact_of(&mut self, version: i32) -> Result<Impact, OntologyError>;
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SearchRequest {
    #[serde(default)]
    pub object_type: Option<String>,
    /// Case-insensitive substring matched against VISIBLE property values only.
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub limit: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct SearchResult {
    /// Exact number of visible matches.
    pub total_visible: usize,
    pub items: Vec<VisibleObject>,
}

/// A business event as stored (append-only).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct EventRecord {
    pub id: Uuid,
    pub event_type: String,
    pub subject: Uuid,
    pub occurred_at: DateTime<Utc>,
    pub recorded_at: DateTime<Utc>,
    pub payload: BTreeMap<String, Value>,
    pub provenance: Value,
    pub synthetic: bool,
    /// Payload fields withheld from this caller.
    #[serde(default)]
    pub redacted_fields: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct EventInput {
    pub event_type: String,
    pub subject: Uuid,
    pub occurred_at: DateTime<Utc>,
    pub payload: Map<String, Value>,
    pub source_system: String,
    pub source_id: String,
    pub evidence_id: Option<Uuid>,
    pub synthetic: bool,
}

/// Security-aware graph reads. Traversal and paths have default implementations on top of the
/// raw [`GraphBackend`], so every backend gets identical security semantics.
#[async_trait]
pub trait GraphQuery: GraphBackend {
    /// One object as of `as_of` (current when `None`); `None` when missing or not visible.
    async fn get(
        &mut self,
        caller: &Caller,
        def: Option<&OntologyDefinition>,
        id: Uuid,
        as_of: Option<DateTime<Utc>>,
    ) -> Result<Option<VisibleObject>, OntologyError>;
    async fn search(
        &mut self,
        caller: &Caller,
        def: Option<&OntologyDefinition>,
        req: &SearchRequest,
    ) -> Result<SearchResult, OntologyError>;
    /// Visible, current objects per object type.
    async fn counts(&mut self, caller: &Caller) -> Result<BTreeMap<String, usize>, OntologyError>;
    /// Business events about a visible object, oldest first, occurring at or before `as_of`.
    async fn events(
        &mut self,
        caller: &Caller,
        def: Option<&OntologyDefinition>,
        subject: Uuid,
        as_of: Option<DateTime<Utc>>,
    ) -> Result<Option<Vec<EventRecord>>, OntologyError>;

    async fn neighbors(
        &mut self,
        caller: &Caller,
        def: Option<&OntologyDefinition>,
        req: &TraversalRequest,
    ) -> Result<Option<Subgraph>, OntologyError> {
        traverse(self, caller, def, req).await
    }

    async fn path(
        &mut self,
        caller: &Caller,
        def: Option<&OntologyDefinition>,
        req: &TraversalRequest,
        to: Uuid,
    ) -> Result<Option<GraphPath>, OntologyError> {
        shortest_path(self, caller, def, req, to).await
    }
}
