//! Capability manifests shipped with the built-in connectors, validated at load time against
//! `schemas/connectors/manifest.schema.json` and the shared `ConnectorManifest` contract.

use axiom_connector_sdk::manifest::ManifestValidator;
use axiom_connector_sdk::{ConnectorError, ConnectorManifest};

pub const OPENAPI: &str = include_str!("../../../connectors/manifests/openapi.yaml");
pub const SKILLJAR: &str = include_str!("../../../connectors/manifests/skilljar.yaml");
pub const HUBSPOT: &str = include_str!("../../../connectors/manifests/hubspot.yaml");
pub const SALESFORCE: &str = include_str!("../../../connectors/manifests/salesforce.yaml");
pub const GAINSIGHT: &str = include_str!("../../../connectors/manifests/gainsight.yaml");
pub const POSTGRES: &str = include_str!("../../../connectors/manifests/postgres.yaml");
pub const FILES: &str = include_str!("../../../connectors/manifests/files.yaml");

/// Every built-in manifest, by file name.
pub const ALL: &[(&str, &str)] = &[
    ("openapi.yaml", OPENAPI),
    ("skilljar.yaml", SKILLJAR),
    ("hubspot.yaml", HUBSPOT),
    ("salesforce.yaml", SALESFORCE),
    ("gainsight.yaml", GAINSIGHT),
    ("postgres.yaml", POSTGRES),
    ("files.yaml", FILES),
];

/// Validate and load one manifest.
pub fn load(text: &str) -> Result<ConnectorManifest, ConnectorError> {
    Ok(ManifestValidator::new()?.validate_str(text)?.manifest)
}
