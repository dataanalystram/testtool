//! Reliable events (directive §22).
//!
//! * [`enqueue`] writes an event in the SAME transaction as the business change
//!   (transactional outbox): both commit or neither does.
//! * [`OutboxRelay`] claims due events with a lease (`FOR UPDATE SKIP LOCKED`), publishes them,
//!   then marks them published. A crash between publish and mark means the lease expires and
//!   the event is published again: delivery is **at-least-once**, never "exactly-once".
//! * Consumers achieve exactly-once *effects* with [`mark_processed`] inside their own
//!   transaction (consumer-side de-duplication).
//! * Failed publishes retry with capped exponential backoff and are dead-lettered after
//!   `max_attempts`.
//! * [`idempotency`] implements request idempotency keys for API writes.

use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use axiom_tenancy::TenantTx;

pub mod idempotency;

#[derive(Debug, thiserror::Error)]
pub enum EventError {
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

#[derive(Debug, Clone)]
pub struct NewEvent {
    pub aggregate_type: String,
    pub aggregate_id: Uuid,
    pub event_type: String,
    pub payload: serde_json::Value,
    /// Producer-side de-duplication key, unique per tenant.
    pub idempotency_key: String,
}

/// Enqueue inside the business transaction. Re-enqueueing the same idempotency key returns the
/// existing event id instead of creating a duplicate.
pub async fn enqueue(tx: &mut TenantTx, ev: &NewEvent) -> Result<Uuid, EventError> {
    let correlation = tx.context().correlation_id().to_string();
    let inserted: Option<Uuid> = sqlx::query_scalar(
        "INSERT INTO axiom.outbox_events (aggregate_type, aggregate_id, event_type, payload, idempotency_key, correlation_id)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (tenant_id, idempotency_key) DO NOTHING
         RETURNING id",
    )
    .bind(&ev.aggregate_type)
    .bind(ev.aggregate_id)
    .bind(&ev.event_type)
    .bind(&ev.payload)
    .bind(&ev.idempotency_key)
    .bind(correlation)
    .fetch_optional(tx.conn())
    .await?;
    match inserted {
        Some(id) => Ok(id),
        None => Ok(sqlx::query_scalar("SELECT id FROM axiom.outbox_events WHERE idempotency_key = $1")
            .bind(&ev.idempotency_key)
            .fetch_one(tx.conn())
            .await?),
    }
}

/// What travels on the queue. The tenant id is set by the relay from the database row.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EventEnvelope {
    pub event_id: Uuid,
    pub tenant_id: Uuid,
    pub event_type: String,
    pub aggregate_type: String,
    pub aggregate_id: Uuid,
    pub idempotency_key: String,
    pub correlation_id: Option<String>,
    pub occurred_at: DateTime<Utc>,
    pub attempt: i32,
    pub payload: serde_json::Value,
}

#[derive(Debug, thiserror::Error)]
#[error("publish failed: {0}")]
pub struct PublishError(pub String);

#[async_trait]
pub trait EventPublisher: Send + Sync {
    async fn publish(&self, envelope: &EventEnvelope) -> Result<(), PublishError>;
}

/// Publish through any cloud message queue adapter (SQS, Pub/Sub, Service Bus, local).
#[derive(Debug)]
pub struct QueuePublisher<Q> {
    pub queue: Q,
    pub queue_name: String,
}

#[async_trait]
impl<Q: axiom_cloud::MessageQueueProvider> EventPublisher for QueuePublisher<Q> {
    async fn publish(&self, envelope: &EventEnvelope) -> Result<(), PublishError> {
        let body = serde_json::to_vec(envelope).map_err(|e| PublishError(e.to_string()))?;
        self.queue
            .send(&self.queue_name, &body, Some(&envelope.event_id.to_string()))
            .await
            .map(|_| ())
            .map_err(|e| PublishError(e.to_string()))
    }
}

#[derive(Debug, Clone)]
pub struct RelayConfig {
    pub batch_size: i64,
    pub lease: Duration,
    pub max_attempts: i32,
    pub base_backoff: Duration,
    pub max_backoff: Duration,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            batch_size: 100,
            lease: Duration::from_secs(30),
            max_attempts: 8,
            base_backoff: Duration::from_millis(500),
            max_backoff: Duration::from_secs(300),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RelayStats {
    pub claimed: usize,
    pub published: usize,
    pub retried: usize,
    pub dead_lettered: usize,
}

/// Outbox relay. Runs with the `axiom_relay` database role.
#[derive(Debug, Clone)]
pub struct OutboxRelay {
    pool: PgPool,
    cfg: RelayConfig,
}

impl OutboxRelay {
    pub fn new(pool: PgPool, cfg: RelayConfig) -> Self {
        Self { pool, cfg }
    }

    /// Claim due events: bump attempts and push `available_at` forward by the lease, atomically.
    pub async fn claim(&self) -> Result<Vec<EventEnvelope>, EventError> {
        let lease_ms = i64::try_from(self.cfg.lease.as_millis()).unwrap_or(i64::MAX);
        let rows = sqlx::query(
            "UPDATE axiom.outbox_events o
                SET attempts = o.attempts + 1,
                    available_at = now() + make_interval(secs => $2::double precision / 1000.0)
              WHERE (o.tenant_id, o.id) IN (
                    SELECT tenant_id, id FROM axiom.outbox_events
                     WHERE published_at IS NULL AND dead_lettered_at IS NULL AND available_at <= now()
                     ORDER BY seq
                     LIMIT $1
                     FOR UPDATE SKIP LOCKED)
              RETURNING o.id, o.tenant_id, o.event_type, o.aggregate_type, o.aggregate_id, o.idempotency_key,
                        o.correlation_id, o.created_at, o.attempts, o.payload, o.seq",
        )
        .bind(self.cfg.batch_size)
        .bind(lease_ms)
        .fetch_all(&self.pool)
        .await?;
        let mut out: Vec<(i64, EventEnvelope)> = rows
            .into_iter()
            .map(|r| -> Result<(i64, EventEnvelope), sqlx::Error> {
                Ok((
                    r.try_get("seq")?,
                    EventEnvelope {
                        event_id: r.try_get("id")?,
                        tenant_id: r.try_get("tenant_id")?,
                        event_type: r.try_get("event_type")?,
                        aggregate_type: r.try_get("aggregate_type")?,
                        aggregate_id: r.try_get("aggregate_id")?,
                        idempotency_key: r.try_get("idempotency_key")?,
                        correlation_id: r.try_get("correlation_id")?,
                        occurred_at: r.try_get("created_at")?,
                        attempt: r.try_get("attempts")?,
                        payload: r.try_get("payload")?,
                    },
                ))
            })
            .collect::<Result<_, _>>()?;
        out.sort_by_key(|(seq, _)| *seq);
        Ok(out.into_iter().map(|(_, e)| e).collect())
    }

    pub async fn mark_published(&self, ev: &EventEnvelope) -> Result<(), EventError> {
        sqlx::query("UPDATE axiom.outbox_events SET published_at = now(), last_error = NULL WHERE tenant_id = $1 AND id = $2")
            .bind(ev.tenant_id)
            .bind(ev.event_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Record a failed attempt: retry with backoff, or dead-letter after `max_attempts`.
    /// Returns true when the event was dead-lettered.
    pub async fn mark_failed(&self, ev: &EventEnvelope, err: &PublishError) -> Result<bool, EventError> {
        // Error text is truncated and never includes the payload.
        let msg: String = err.0.chars().take(500).collect();
        if ev.attempt >= self.cfg.max_attempts {
            sqlx::query("UPDATE axiom.outbox_events SET dead_lettered_at = now(), last_error = $3 WHERE tenant_id = $1 AND id = $2")
                .bind(ev.tenant_id)
                .bind(ev.event_id)
                .bind(msg)
                .execute(&self.pool)
                .await?;
            return Ok(true);
        }
        let delay = backoff(&self.cfg, ev.attempt);
        sqlx::query(
            "UPDATE axiom.outbox_events SET available_at = now() + make_interval(secs => $3::double precision / 1000.0), last_error = $4
              WHERE tenant_id = $1 AND id = $2",
        )
        .bind(ev.tenant_id)
        .bind(ev.event_id)
        .bind(i64::try_from(delay.as_millis()).unwrap_or(i64::MAX))
        .bind(msg)
        .execute(&self.pool)
        .await?;
        Ok(false)
    }

    /// One relay cycle: claim, publish in order, acknowledge.
    pub async fn run_once(&self, publisher: &dyn EventPublisher) -> Result<RelayStats, EventError> {
        let batch = self.claim().await?;
        let mut stats = RelayStats { claimed: batch.len(), ..Default::default() };
        for ev in &batch {
            match publisher.publish(ev).await {
                Ok(()) => {
                    self.mark_published(ev).await?;
                    stats.published += 1;
                }
                Err(e) => {
                    if self.mark_failed(ev, &e).await? {
                        stats.dead_lettered += 1;
                    } else {
                        stats.retried += 1;
                    }
                }
            }
        }
        Ok(stats)
    }
}

/// Capped exponential backoff: base * 2^(attempt-1), at most `max_backoff`.
pub fn backoff(cfg: &RelayConfig, attempt: i32) -> Duration {
    let exp = u32::try_from(attempt.saturating_sub(1).clamp(0, 30)).unwrap_or(30);
    cfg.base_backoff.saturating_mul(2u32.saturating_pow(exp)).min(cfg.max_backoff)
}

/// Consumer-side de-duplication. Call inside the consumer's tenant transaction *before* applying
/// side effects; returns false when the event was already processed (skip the effects).
pub async fn mark_processed(tx: &mut TenantTx, consumer: &str, event_id: Uuid) -> Result<bool, EventError> {
    let r = sqlx::query("INSERT INTO axiom.processed_events (consumer, event_id) VALUES ($1, $2) ON CONFLICT DO NOTHING")
        .bind(consumer)
        .bind(event_id)
        .execute(tx.conn())
        .await?;
    Ok(r.rows_affected() == 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_is_exponential_and_capped() {
        let cfg = RelayConfig { base_backoff: Duration::from_millis(100), max_backoff: Duration::from_secs(1), ..Default::default() };
        assert_eq!(backoff(&cfg, 1), Duration::from_millis(100));
        assert_eq!(backoff(&cfg, 2), Duration::from_millis(200));
        assert_eq!(backoff(&cfg, 4), Duration::from_millis(800));
        assert_eq!(backoff(&cfg, 5), Duration::from_secs(1));
        assert_eq!(backoff(&cfg, 1000), Duration::from_secs(1));
        assert_eq!(backoff(&cfg, 0), Duration::from_millis(100));
    }
}
