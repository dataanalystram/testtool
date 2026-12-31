//! Vendor HTTP client: authentication, client-side rate limiting, `Retry-After`, jittered
//! retries, one token refresh on 401, same-origin enforcement and the read-only guard.

use std::sync::Arc;
use std::time::Duration;

use reqwest::Method;
use serde_json::Value;
use url::Url;

use crate::ConnectorError;
use crate::auth::Authenticator;
use crate::ratelimit::TokenBucket;
use crate::retry::{RetryPolicy, parse_retry_after, status_is_retryable};
use crate::write_gate::{Access, WriteGate};

/// One request. `access` declares intent; the client refuses `Write` on a read-only connection.
#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: Method,
    pub url: Url,
    pub access: Access,
    pub query: Vec<(String, String)>,
    pub json: Option<Value>,
}

impl HttpRequest {
    pub fn get(url: Url) -> Self {
        Self { method: Method::GET, url, access: Access::Read, query: Vec::new(), json: None }
    }
    /// A `POST` that only reads (query/search endpoints).
    pub fn post_read(url: Url, body: Value) -> Self {
        Self { method: Method::POST, url, access: Access::Read, query: Vec::new(), json: Some(body) }
    }
    pub fn query(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
        self.query.push((k.into(), v.into()));
        self
    }
}

#[derive(Debug, Clone)]
pub struct HttpClientConfig {
    pub base_url: Url,
    pub retry: RetryPolicy,
    /// Plain `http://` is refused unless this is set (local fixture servers only).
    pub allow_insecure_http: bool,
    /// Response-body markers meaning "quota exhausted, stop the run" on non-429 statuses
    /// (Salesforce answers `403` with `REQUEST_LIMIT_EXCEEDED`).
    pub quota_markers: Vec<String>,
    pub timeout: Duration,
}

impl HttpClientConfig {
    pub fn new(base_url: Url) -> Self {
        Self {
            base_url,
            retry: RetryPolicy::default(),
            allow_insecure_http: false,
            quota_markers: Vec::new(),
            timeout: Duration::from_secs(60),
        }
    }
}

#[derive(Debug)]
pub struct HttpClient {
    cfg: HttpClientConfig,
    client: reqwest::Client,
    auth: Arc<Authenticator>,
    limiter: Arc<TokenBucket>,
    gate: WriteGate,
}

/// Build the shared reqwest client (rustls, no redirects so credentials never follow a hop).
pub fn build_reqwest(timeout: Duration) -> Result<reqwest::Client, ConnectorError> {
    reqwest::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("axiom-connector-sdk/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| ConnectorError::Config(format!("http client: {e}")))
}

impl HttpClient {
    pub fn new(
        cfg: HttpClientConfig,
        client: reqwest::Client,
        auth: Arc<Authenticator>,
        limiter: Arc<TokenBucket>,
    ) -> Result<Self, ConnectorError> {
        match cfg.base_url.scheme() {
            "https" => {}
            "http" if cfg.allow_insecure_http => {}
            other => return Err(ConnectorError::Config(format!("refusing base URL scheme {other}"))),
        }
        Ok(Self { cfg, client, auth, limiter, gate: WriteGate::read_only() })
    }

    pub fn with_write_gate(mut self, gate: WriteGate) -> Self {
        self.gate = gate;
        self
    }

    pub fn base_url(&self) -> &Url {
        &self.cfg.base_url
    }

    pub fn auth(&self) -> &Authenticator {
        &self.auth
    }

    /// `base` + `path` (path must start with `/`; base may carry a path prefix).
    pub fn url(&self, path: &str) -> Result<Url, ConnectorError> {
        join_url(&self.cfg.base_url, path)
    }

    /// Accept a vendor-supplied absolute or relative "next" link only if it stays on the base
    /// origin, so credentials are never sent to another host.
    pub fn follow(&self, link: &str) -> Result<Url, ConnectorError> {
        let next = self.cfg.base_url.join(link).map_err(|_| ConnectorError::Pagination("next link is not a URL".into()))?;
        if next.origin() != self.cfg.base_url.origin() {
            return Err(ConnectorError::Pagination(format!(
                "next link leaves the configured origin ({})",
                next.origin().ascii_serialization()
            )));
        }
        Ok(next)
    }

    /// Send and decode JSON (an empty body decodes to `null`).
    pub async fn send_json(&self, req: &HttpRequest) -> Result<Value, ConnectorError> {
        self.gate.guard(req.access)?;
        let max = self.cfg.retry.max_attempts.max(1);
        let mut refreshed = false;
        let mut attempt = 0u32;
        loop {
            attempt += 1;
            self.limiter.acquire().await;
            let mut rb = self.client.request(req.method.clone(), req.url.clone());
            if !req.query.is_empty() {
                rb = rb.query(&req.query);
            }
            if let Some(body) = &req.json {
                rb = rb.json(body);
            }
            let rb = self.auth.apply(rb).await?;
            let resp = match rb.send().await {
                Ok(r) => r,
                Err(e) => {
                    let err = ConnectorError::from(e);
                    if attempt < max {
                        tokio::time::sleep(self.cfg.retry.backoff(attempt)).await;
                        continue;
                    }
                    return Err(err);
                }
            };
            let status = resp.status().as_u16();
            if (200..300).contains(&status) {
                let bytes = resp.bytes().await.map_err(ConnectorError::from)?;
                if bytes.iter().all(u8::is_ascii_whitespace) {
                    return Ok(Value::Null);
                }
                return Ok(serde_json::from_slice(&bytes)?);
            }
            let retry_after = resp
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| parse_retry_after(v, chrono::Utc::now()));
            let body = resp.text().await.unwrap_or_default();

            if status == 401 && self.auth.refreshable() && !refreshed {
                refreshed = true;
                self.auth.invalidate().await;
                continue;
            }
            if self.cfg.quota_markers.iter().any(|m| body.contains(m.as_str())) {
                return Err(ConnectorError::RateLimited { retry_after });
            }
            if status_is_retryable(status) {
                if let Some(d) = retry_after {
                    if d > self.cfg.retry.max_retry_after {
                        return Err(ConnectorError::RateLimited { retry_after: Some(d) });
                    }
                    if status == 429 {
                        self.limiter.pause_until(tokio::time::Instant::now() + d);
                    }
                }
                if attempt < max {
                    tokio::time::sleep(self.cfg.retry.delay_for(attempt, retry_after)).await;
                    continue;
                }
                if status == 429 {
                    return Err(ConnectorError::RateLimited { retry_after });
                }
            }
            return Err(ConnectorError::Http { status, message: truncate(&body, 300) });
        }
    }
}

pub fn join_url(base: &Url, path: &str) -> Result<Url, ConnectorError> {
    if !path.starts_with('/') {
        return Err(ConnectorError::Config(format!("path must start with '/': {path}")));
    }
    let s = format!("{}{path}", base.as_str().trim_end_matches('/'));
    Url::parse(&s).map_err(|_| ConnectorError::Config(format!("invalid URL for path {path}")))
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_owned();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn join_keeps_base_prefix() {
        let b = Url::parse("https://acme.my.salesforce.com/").unwrap();
        assert_eq!(
            join_url(&b, "/services/data/v66.0/sobjects/").unwrap().as_str(),
            "https://acme.my.salesforce.com/services/data/v66.0/sobjects/"
        );
        let b = Url::parse("http://127.0.0.1:9999/prefix").unwrap();
        assert_eq!(join_url(&b, "/v1/x").unwrap().as_str(), "http://127.0.0.1:9999/prefix/v1/x");
        assert!(join_url(&b, "v1/x").is_err());
    }

    #[test]
    fn truncate_respects_char_boundaries() {
        assert_eq!(truncate("héllo", 2), "h…");
        assert_eq!(truncate("abc", 5), "abc");
    }
}
