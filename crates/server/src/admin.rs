//! Admin listener: `/livez`, `/readyz`, `/metrics` (Prometheus text format 0.0.4).
//!
//! Bound to its own address (`AXIOM_ADMIN_ADDR`, default loopback) so it is never routed through
//! the public ingress. It exposes counters and booleans only: no configuration values, no
//! tenant identifiers, no request contents.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;

#[derive(Debug, Default)]
pub struct Metrics {
    ready: AtomicBool,
    draining: AtomicBool,
    counters: Mutex<BTreeMap<&'static str, u64>>,
    gauges: Mutex<BTreeMap<&'static str, i64>>,
}

impl Metrics {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }
    pub fn set_ready(&self, ready: bool) {
        self.ready.store(ready, Ordering::SeqCst);
    }
    /// Ready only while a dependency check passes and shutdown has not begun.
    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::SeqCst) && !self.draining.load(Ordering::SeqCst)
    }
    pub fn start_draining(&self) {
        self.draining.store(true, Ordering::SeqCst);
    }
    pub fn is_draining(&self) -> bool {
        self.draining.load(Ordering::SeqCst)
    }
    /// `name` is a full series name with fixed labels, e.g. `axiom_http_responses_total{class="2xx"}`.
    pub fn inc(&self, name: &'static str, by: u64) {
        if let Ok(mut c) = self.counters.lock() {
            *c.entry(name).or_insert(0) += by;
        }
    }
    pub fn gauge(&self, name: &'static str, v: i64) {
        if let Ok(mut g) = self.gauges.lock() {
            g.insert(name, v);
        }
    }
    pub fn counter(&self, name: &'static str) -> u64 {
        self.counters.lock().ok().and_then(|c| c.get(name).copied()).unwrap_or(0)
    }
    pub fn render(&self, component: &'static str) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "# TYPE axiom_build_info gauge\naxiom_build_info{{component=\"{component}\",version=\"{}\"}} 1\n",
            env!("CARGO_PKG_VERSION")
        ));
        out.push_str(&format!("# TYPE axiom_ready gauge\naxiom_ready {}\n", u8::from(self.is_ready())));
        out.push_str(&format!("# TYPE axiom_draining gauge\naxiom_draining {}\n", u8::from(self.is_draining())));
        if let Ok(g) = self.gauges.lock() {
            for (k, v) in g.iter() {
                out.push_str(&format!("{k} {v}\n"));
            }
        }
        if let Ok(c) = self.counters.lock() {
            for (k, v) in c.iter() {
                out.push_str(&format!("{k} {v}\n"));
            }
        }
        out
    }
}

#[derive(Clone)]
struct AdminState {
    metrics: Arc<Metrics>,
    component: &'static str,
}

pub fn router(metrics: Arc<Metrics>, component: &'static str) -> Router {
    Router::new()
        .route("/livez", get(|| async { (StatusCode::OK, "ok") }))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics_text))
        .with_state(AdminState { metrics, component })
}

async fn readyz(State(st): State<AdminState>) -> Response {
    if st.metrics.is_ready() {
        (StatusCode::OK, "ready").into_response()
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "not ready").into_response()
    }
}

async fn metrics_text(State(st): State<AdminState>) -> Response {
    let mut r = st.metrics.render(st.component).into_response();
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"));
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readiness_and_rendering() {
        let m = Metrics::new();
        assert!(!m.is_ready());
        m.set_ready(true);
        assert!(m.is_ready());
        m.inc("axiom_http_responses_total{class=\"2xx\"}", 2);
        m.gauge("axiom_worker_agents_enabled", 0);
        let text = m.render("server");
        assert!(text.contains("axiom_ready 1"));
        assert!(text.contains("axiom_http_responses_total{class=\"2xx\"} 2"));
        assert!(text.contains("axiom_worker_agents_enabled 0"));
        m.start_draining();
        assert!(!m.is_ready(), "draining is never ready");
        assert!(m.render("server").contains("axiom_draining 1"));
    }
}
