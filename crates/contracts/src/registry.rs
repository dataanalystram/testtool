//! Schema registry identifiers (event payloads, connector source schemas, API bodies).

use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// `namespace/name@version`, e.g. `events/entity_upserted@1`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
pub struct SchemaId {
    pub namespace: String,
    pub name: String,
    pub version: u32,
}

impl SchemaId {
    pub fn new(namespace: impl Into<String>, name: impl Into<String>, version: u32) -> Self {
        Self { namespace: namespace.into(), name: name.into(), version }
    }

    /// Parse `namespace/name@version`.
    pub fn parse(s: &str) -> Option<Self> {
        let (path, version) = s.rsplit_once('@')?;
        let (namespace, name) = path.split_once('/')?;
        if namespace.is_empty() || name.is_empty() || name.contains('/') {
            return None;
        }
        Some(Self::new(namespace, name, version.parse().ok()?))
    }
}

impl fmt::Display for SchemaId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}@{}", self.namespace, self.name, self.version)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SchemaFormat {
    JsonSchema,
}

/// Compatibility rule enforced when a new version of a schema is registered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SchemaCompatibility {
    Backward,
    Forward,
    Full,
    None,
}

/// A registered schema version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SchemaRef {
    pub id: SchemaId,
    pub format: SchemaFormat,
    pub compatibility: SchemaCompatibility,
    /// Hex SHA-256 of the canonical schema document.
    pub sha256: String,
}
