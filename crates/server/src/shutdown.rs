//! Graceful shutdown: on SIGTERM/SIGINT readiness drops first (so load balancers stop routing),
//! then after `drain` the listeners stop accepting and in-flight requests finish.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;

use crate::admin::Metrics;

/// A receiver that flips to `true` when the process should stop.
pub fn install(metrics: Arc<Metrics>, drain: Duration) -> watch::Receiver<bool> {
    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move {
        wait_for_signal().await;
        tracing::info!(drain_secs = drain.as_secs(), "shutdown requested: readiness off, draining");
        metrics.start_draining();
        tokio::time::sleep(drain).await;
        let _ = tx.send(true);
    });
    rx
}

/// Resolves once the receiver reports shutdown (or its sender is gone).
pub async fn wait(mut rx: watch::Receiver<bool>) {
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            return;
        }
    }
}

async fn wait_for_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = term.recv() => {}
                    _ = tokio::signal::ctrl_c() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
