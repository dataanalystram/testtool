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
use axiom_contracts::ConnectorManifest;

/// What kind of HTTP call a connector is about to make. Some vendors use `POST` for reads
/// (Gainsight `/v1/data/objects/query/{object}`, HubSpot `/crm/v3/objects/{type}/search`), so the
/// connector declares intent rather than the SDK guessing from the method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Read,
    Write,
}

/// Whether the manifest documents `op` (`create`/`update`/`delete`) as supported for `object`
/// (vendor API name, case-sensitive).
pub fn documents_operation(manifest: &ConnectorManifest, object: &str, op: &str) -> bool {
    let Some(o) = manifest.objects.iter().find(|o| o.api_name == object) else { return false };
    let spec = match op {
        "create" => &o.create,
        "update" => &o.update,
        "delete" => &o.delete,
        _ => return false,
    };
    spec.as_ref().is_some_and(|s| s.supported)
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
        if !documents_operation(manifest, object, operation) {
            return Err(ConnectorError::WriteDisabled(format!("manifest does not document {operation} on {object}")));
        }
        let wanted =
            WriteGrant { connector: manifest.connector.clone(), object: object.to_owned(), operation: operation.to_owned() };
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

    fn manifest() -> ConnectorManifest {
        let doc = r#"
manifest_version: 0.1.0
connector: gainsight
vendor: Gainsight
reviewed: 2026-12-30
default_mode: read_only
api_versions: [{version: "v1", verification: verified}]
auth: [{method: api_key_header, verification: verified}]
objects: [{api_name: Company, display_name: Company, kind: standard, verification: verified, create: {supported: true, verification: verified}}]
pagination: []
rate_limits: []
incremental_sync: {strategy: unknown, verification: unverified}
deletion_handling: {strategy: unknown, verification: unverified}
retry_policy: {retry_on: [], max_attempts: 0, backoff: fixed}
idempotency: {native: false, strategy: none, verification: unverified}
known_limitations: []
sources: [{url: "https://support.gainsight.com/docs/company-api-documentation", reviewed: 2026-12-30}]
"#;
        crate::manifest::ManifestValidator::new().unwrap().validate_str(doc).unwrap().manifest
    }

    #[test]
    fn writes_refused_by_default_even_with_grant_and_manifest_support() {
        let m = manifest();
        assert!(documents_operation(&m, "Company", "create"));
        assert!(!documents_operation(&m, "company", "create"), "api names are case-sensitive");
        let gate = WriteGate::read_only().with_grant(WriteGrant {
            connector: "gainsight".into(),
            object: "Company".into(),
            operation: "create".into(),
        });
        assert!(!WriteGate::compiled(), "CI must never compile the write path");
        assert!(matches!(gate.check(&m, "Company", "create"), Err(ConnectorError::WriteDisabled(_))));
        assert!(matches!(gate.guard(Access::Write), Err(ConnectorError::WriteDisabled(_))));
        assert!(gate.guard(Access::Read).is_ok());
    }
}
