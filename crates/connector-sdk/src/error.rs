//! Connector error type. Messages never contain secret material or record payloads.

use std::time::Duration;

#[derive(Debug, thiserror::Error)]
pub enum ConnectorError {
    #[error("configuration error: {0}")]
    Config(String),
    #[error("secret unavailable: {0}")]
    Secret(String),
    #[error("authentication failed: {0}")]
    Auth(String),
    #[error("vendor rejected the request (status {status}): {message}")]
    Http { status: u16, message: String },
    #[error("rate limited by vendor; retry after {retry_after:?}")]
    RateLimited { retry_after: Option<Duration> },
    #[error("transport error: {0}")]
    Transport(String),
    #[error("could not decode vendor response: {0}")]
    Decode(String),
    #[error("pagination error: {0}")]
    Pagination(String),
    #[error("write operations are disabled: {0}")]
    WriteDisabled(String),
    #[error("capability not supported by this connector: {0}")]
    Unsupported(String),
    #[error("manifest invalid: {0}")]
    Manifest(String),
    #[error("webhook rejected: {0}")]
    Webhook(String),
    #[error("schema drift blocks this run: {0}")]
    Drift(String),
    #[error("event outbox error: {0}")]
    Outbox(String),
    #[error("source database error: {0}")]
    Source(String),
}

impl ConnectorError {
    /// Whether retrying the same request may succeed.
    pub fn is_retryable(&self) -> bool {
        match self {
            ConnectorError::Transport(_) | ConnectorError::RateLimited { .. } => true,
            ConnectorError::Http { status, .. } => crate::retry::status_is_retryable(*status),
            _ => false,
        }
    }
}

impl From<reqwest::Error> for ConnectorError {
    fn from(e: reqwest::Error) -> Self {
        // reqwest errors may embed the request URL; strip query strings so tokens passed in
        // query parameters by a misconfigured vendor never reach logs.
        let e = e.without_url();
        if e.is_decode() { ConnectorError::Decode(e.to_string()) } else { ConnectorError::Transport(e.to_string()) }
    }
}

impl From<serde_json::Error> for ConnectorError {
    fn from(e: serde_json::Error) -> Self {
        ConnectorError::Decode(e.to_string())
    }
}

impl From<axiom_cloud::CloudError> for ConnectorError {
    fn from(e: axiom_cloud::CloudError) -> Self {
        // CloudError messages carry the secret *name* at most, never its value.
        ConnectorError::Secret(e.to_string())
    }
}
