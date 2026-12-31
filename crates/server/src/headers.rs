//! Response hardening for the API listener and status-class counters.
//!
//! The API serves JSON only, so the strictest document policy applies: `default-src 'none'`
//! and `frame-ancestors 'none'` as HTTP headers (a `<meta>` CSP cannot set frame-ancestors).
//! HSTS is sent outside local profiles (TLS terminates at the ingress in front of the API).

use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::{HeaderName, HeaderValue, header};
use axum::middleware::Next;
use axum::response::Response;

use crate::admin::Metrics;

pub const API_CSP: &str = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";
pub const HSTS: &str = "max-age=31536000; includeSubDomains";

#[derive(Debug, Clone)]
pub struct HeaderPolicy {
    pub metrics: Arc<Metrics>,
    pub hsts: bool,
}

pub fn apply(headers: &mut axum::http::HeaderMap, hsts: bool) {
    let set = |h: &mut axum::http::HeaderMap, k: HeaderName, v: &'static str| {
        h.insert(k, HeaderValue::from_static(v));
    };
    set(headers, header::CONTENT_SECURITY_POLICY, API_CSP);
    set(headers, header::X_CONTENT_TYPE_OPTIONS, "nosniff");
    set(headers, header::X_FRAME_OPTIONS, "DENY");
    set(headers, header::REFERRER_POLICY, "no-referrer");
    set(headers, HeaderName::from_static("cross-origin-resource-policy"), "same-origin");
    set(headers, HeaderName::from_static("permissions-policy"), "camera=(), microphone=(), geolocation=()");
    if !headers.contains_key(header::CACHE_CONTROL) {
        set(headers, header::CACHE_CONTROL, "no-store");
    }
    if hsts {
        set(headers, header::STRICT_TRANSPORT_SECURITY, HSTS);
    }
}

pub async fn harden(State(p): State<HeaderPolicy>, req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    apply(resp.headers_mut(), p.hsts);
    let class = match resp.status().as_u16() {
        200..=299 => "axiom_http_responses_total{class=\"2xx\"}",
        300..=399 => "axiom_http_responses_total{class=\"3xx\"}",
        400..=499 => "axiom_http_responses_total{class=\"4xx\"}",
        _ => "axiom_http_responses_total{class=\"5xx\"}",
    };
    p.metrics.inc(class, 1);
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers_are_strict() {
        let mut h = axum::http::HeaderMap::new();
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("max-age=5"));
        apply(&mut h, true);
        let csp = h.get(header::CONTENT_SECURITY_POLICY).and_then(|v| v.to_str().ok()).unwrap_or_default();
        assert!(csp.contains("frame-ancestors 'none'") && csp.contains("default-src 'none'"));
        assert_eq!(h.get(header::X_FRAME_OPTIONS).unwrap(), "DENY");
        assert_eq!(h.get(header::CACHE_CONTROL).unwrap(), "max-age=5", "an explicit cache policy is kept");
        assert!(h.get(header::STRICT_TRANSPORT_SECURITY).is_some());
        let mut local = axum::http::HeaderMap::new();
        apply(&mut local, false);
        assert!(local.get(header::STRICT_TRANSPORT_SECURITY).is_none());
        assert_eq!(local.get(header::CACHE_CONTROL).unwrap(), "no-store");
    }
}
