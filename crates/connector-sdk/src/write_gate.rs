//! Read-only by default.
//!
//! A vendor write needs all three of:
//! 1. the crate compiled with the `write-capability` feature (off by default, off in CI);
//! 2. the manifest documenting the operation as `supported: true` for that object;
//! 3. an explicit runtime grant naming connector, object and operation.
//!
//! Without the feature, [`WriteGate::check`] always refuses, whatever the grants say.

use std::collections::BTreeSet;
use std::sync::Arc;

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

/// The object and operation a write request performs; the gate matches it against a grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteTarget {
    pub object: String,
    pub operation: String,
}

#[derive(Debug, Clone, Default)]
pub struct WriteGate {
    grants: BTreeSet<WriteGrant>,
    manifest: Option<Arc<ConnectorManifest>>,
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

    /// The manifest of the connector this gate guards (needed to check that a write is documented).
    pub fn with_manifest(mut self, manifest: Arc<ConnectorManifest>) -> Self {
        self.manifest = Some(manifest);
        self
    }

    pub fn check(&self, manifest: &ConnectorManifest, object: &str, operation: &str) -> Result<(), ConnectorError> {
        self.check_with(Self::compiled(), manifest, object, operation)
    }

    fn check_with(&self, compiled: bool, manifest: &ConnectorManifest, object: &str, operation: &str) -> Result<(), ConnectorError> {
        if !compiled {
            return Err(ConnectorError::WriteDisabled("write-capability feature is not compiled in".into()));
        }
        if !documents_operation(manifest, object, operation) {
            return Err(ConnectorError::WriteDisabled(format!("manifest does not document {operation} on {object}")));
        }
        let wanted = WriteGrant { connector: manifest.connector.clone(), object: object.to_owned(), operation: operation.to_owned() };
        if self.grants.contains(&wanted) {
            Ok(())
        } else {
            Err(ConnectorError::WriteDisabled(format!("no runtime grant for {operation} on {object}")))
        }
    }

    /// Guard used by the HTTP client before every request. A write must name its object and
    /// operation, and passes only if [`WriteGate::check`] passes for exactly that pair.
    pub fn guard(&self, access: Access, target: Option<&WriteTarget>) -> Result<(), ConnectorError> {
        self.guard_with(Self::compiled(), access, target)
    }

    fn guard_with(&self, compiled: bool, access: Access, target: Option<&WriteTarget>) -> Result<(), ConnectorError> {
        match access {
            Access::Read => Ok(()),
            Access::Write => {
                if !compiled {
                    return Err(ConnectorError::WriteDisabled("connection is read-only".into()));
                }
                let t =
                    target.ok_or_else(|| ConnectorError::WriteDisabled("write request does not name its object and operation".into()))?;
                let m =
                    self.manifest.as_deref().ok_or_else(|| ConnectorError::WriteDisabled("write gate has no connector manifest".into()))?;
                self.check_with(compiled, m, &t.object, &t.operation)
            }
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
        let target = WriteTarget { object: "Company".into(), operation: "create".into() };
        assert!(matches!(gate.guard(Access::Write, Some(&target)), Err(ConnectorError::WriteDisabled(_))));
        assert!(gate.guard(Access::Read, None).is_ok());
    }

    #[test]
    fn a_grant_only_authorises_its_own_object_and_operation() {
        // Exercises the decision logic as if the feature were compiled (it never is in CI).
        let m = Arc::new(manifest());
        let grant = WriteGrant { connector: "gainsight".into(), object: "Company".into(), operation: "create".into() };
        let gate = WriteGate::read_only().with_grant(grant).with_manifest(m);
        let t = |o: &str, op: &str| WriteTarget { object: o.into(), operation: op.into() };
        assert!(gate.guard_with(true, Access::Write, Some(&t("Company", "create"))).is_ok());
        for (o, op) in [("Company", "delete"), ("Company", "update"), ("Person", "create"), ("company", "create")] {
            assert!(matches!(gate.guard_with(true, Access::Write, Some(&t(o, op))), Err(ConnectorError::WriteDisabled(_))), "{o}/{op}");
        }
        assert!(gate.guard_with(true, Access::Write, None).is_err(), "an unnamed write is refused");
        let no_manifest = WriteGate::read_only().with_grant(WriteGrant {
            connector: "gainsight".into(),
            object: "Company".into(),
            operation: "create".into(),
        });
        assert!(no_manifest.guard_with(true, Access::Write, Some(&t("Company", "create"))).is_err());
        assert!(gate.guard_with(false, Access::Write, Some(&t("Company", "create"))).is_err());
    }
}
