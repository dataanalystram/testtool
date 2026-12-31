//! Skilljar as a preset of the generic OpenAPI connector.
//!
//! Skilljar publishes an OpenAPI 3 document for its REST API at
//! <https://api.skilljar.com/docs/schema.yml> (interactive docs: <https://api.skilljar.com/docs/>).
//! The document declares HTTP Basic auth with the organisation API key as user name and an
//! empty password (`OrganizationApiKey`), list envelopes `{count, next, previous, results}`
//! and `page` / `page_size` query parameters. The operator downloads the document and passes
//! it in; this crate does not bundle a copy.

use axiom_connector_sdk::ConnectorError;
use axiom_connector_sdk::auth::AuthConfig;
use axiom_connector_sdk::http::HttpClient;

use crate::openapi::OpenApiConnector;

/// API host named in the Skilljar API documentation.
pub const BASE_URL: &str = "https://api.skilljar.com";
/// Where the OpenAPI document is published.
pub const OPENAPI_URL: &str = "https://api.skilljar.com/docs/schema.yml";

/// Basic auth: API key as user name, empty password (per the document's security scheme).
pub fn auth(api_key_secret_name: &str) -> AuthConfig {
    AuthConfig::Basic { username_secret: api_key_secret_name.to_owned(), password_secret: None }
}

/// Build the connector from the Skilljar OpenAPI document. `include` limits the objects
/// (e.g. `/v1/courses`, `/v1/groups`, `/v1/paths`); `None` exposes every list operation.
pub fn connector(http: HttpClient, openapi_document: &str, include: Option<&[&str]>) -> Result<OpenApiConnector, ConnectorError> {
    OpenApiConnector::new(http, crate::manifests::load(crate::manifests::SKILLJAR)?, openapi_document, include)
}
