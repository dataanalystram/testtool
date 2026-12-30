//! Read-only by default.
//!
//! A vendor write needs all three of:
//! 1. the crate compiled with the `write-capability` feature (off by default, off in CI);
//! 2. the manifest documenting the operation as `supported: true` for that object;
//! 3. an explicit runtime grant naming connector, object and operation.
//!
//! Without the feature, [`WriteGate::check`] always refuses, whatever the grants say.

use std::collections::BTreeSet;

use crate::ConnectorError;
use crate::contract_shim::ConnectorManifest;

/// What kind of HTTP call a connector is about to make. Some vendors use `POST` for reads
/// (Gainsight `/v1/data/objects/query/{object}`, HubSpot `/crm/v3/objects/{type}/search`), so the
/// connector declares intent rather than the SDK guessing from the method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Read,
    Write,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct WriteGrant {
    pub connector: String,
    pub object: String,
    pub operation: String,
}

#[derive(Debug, Clone, Default)]
pub struct WriteGate {
    grants: BTreeSet<WriteGrant>,
}

impl WriteGate {
    /// The default gate: refuses every write.
    pub fn read_only() -> Self {
        Self::default()
    }

    /// Whether the write path was compiled in at all.
    pub const fn compiled() -> bool {
        cfg!(feature = "write-capability")
    }

    pub fn with_grant(mut self, grant: WriteGrant) -> Self {
        self.grants.insert(grant);
        self
    }

    pub fn check(&self, manifest: &ConnectorManifest, object: &str, operation: &str) -> Result<(), ConnectorError> {
        if !Self::compiled() {
            return Err(ConnectorError::WriteDisabled("write-capability feature is not compiled in".into()));
        }
        if !manifest.documents_operation(object, operation) {
            return Err(ConnectorError::WriteDisabled(format!("manifest does not document {operation} on {object}")));
        }
        let wanted =
            WriteGrant { connector: manifest.connector.as_str().to_owned(), object: object.to_owned(), operation: operation.to_owned() };
        if self.grants.contains(&wanted) {
            Ok(())
        } else {
            Err(ConnectorError::WriteDisabled(format!("no runtime grant for {operation} on {object}")))
        }
    }

    /// Guard used by the HTTP client before every request.
    pub fn guard(&self, access: Access) -> Result<(), ConnectorError> {
        match access {
            Access::Read => Ok(()),
            Access::Write if Self::compiled() && !self.grants.is_empty() => Ok(()),
            Access::Write => Err(ConnectorError::WriteDisabled("connection is read-only".into())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract_shim::ConnectorId;

    fn manifest() -> ConnectorManifest {
        ConnectorManifest {
            connector: ConnectorId::new("gainsight").unwrap(),
            manifest_version: "0.1.0".into(),
            vendor: "Gainsight".into(),
            default_mode: "read_only".into(),
            document: serde_json::json!({"objects": [{"api_name": "Company", "create": {"supported": true, "verification": "verified"}}]}),
        }
    }

    #[test]
    fn writes_refused_by_default_even_with_grant_and_manifest_support() {
        let gate = WriteGate::read_only().with_grant(WriteGrant {
            connector: "gainsight".into(),
            object: "Company".into(),
            operation: "create".into(),
        });
        assert!(!WriteGate::compiled(), "CI must never compile the write path");
        assert!(matches!(gate.check(&manifest(), "Company", "create"), Err(ConnectorError::WriteDisabled(_))));
        assert!(matches!(gate.guard(Access::Write), Err(ConnectorError::WriteDisabled(_))));
        assert!(gate.guard(Access::Read).is_ok());
    }
}
