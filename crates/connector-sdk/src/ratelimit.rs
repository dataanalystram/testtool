//! Client-side token bucket so a connection stays under the vendor's documented limit, plus a
//! "paused until" gate driven by vendor `Retry-After` responses.
//!
//! Documented limits are recorded per connector in its capability manifest (`rate_limits`);
//! connectors build their bucket from those values. The bucket is deliberately conservative:
//! vendor fixed windows (e.g. Gainsight "100 calls per minute") are modelled as a bucket of the
//! same capacity refilled evenly over the window.

use std::sync::Mutex;
use std::time::Duration;

// tokio's Instant follows the paused test clock; std's does not.
use tokio::time::Instant;

#[derive(Debug)]
struct State {
    tokens: f64,
    last: Instant,
    paused_until: Option<Instant>,
}

#[derive(Debug)]
pub struct TokenBucket {
    capacity: f64,
    refill_per_sec: f64,
    state: Mutex<State>,
}

impl TokenBucket {
    /// `capacity` requests, refilled at `capacity / window`.
    pub fn per_window(capacity: u32, window: Duration) -> Self {
        let capacity = f64::from(capacity.max(1));
        let secs = window.as_secs_f64().max(0.001);
        Self::new(capacity, capacity / secs)
    }

    pub fn new(capacity: f64, refill_per_sec: f64) -> Self {
        let capacity = capacity.max(1.0);
        Self {
            capacity,
            refill_per_sec: refill_per_sec.max(f64::MIN_POSITIVE),
            state: Mutex::new(State { tokens: capacity, last: Instant::now(), paused_until: None }),
        }
    }

    /// An effectively unlimited bucket (local sources such as files).
    pub fn unlimited() -> Self {
        Self::new(1e12, 1e12)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Take one token at `now`, or say how long to wait.
    pub fn try_acquire_at(&self, now: Instant) -> Result<(), Duration> {
        let mut s = self.lock();
        if let Some(until) = s.paused_until {
            if now < until {
                return Err(until - now);
            }
            s.paused_until = None;
        }
        let elapsed = now.saturating_duration_since(s.last).as_secs_f64();
        s.tokens = (s.tokens + elapsed * self.refill_per_sec).min(self.capacity);
        s.last = now;
        if s.tokens >= 1.0 {
            s.tokens -= 1.0;
            Ok(())
        } else {
            let missing = 1.0 - s.tokens;
            Err(Duration::from_secs_f64(missing / self.refill_per_sec))
        }
    }

    /// Wait until a token is available.
    pub async fn acquire(&self) {
        loop {
            match self.try_acquire_at(Instant::now()) {
                Ok(()) => return,
                Err(wait) => tokio::time::sleep(wait.max(Duration::from_millis(1))).await,
            }
        }
    }

    /// Stop issuing tokens until `until` (vendor said `Retry-After`). Never shortens a pause.
    pub fn pause_until(&self, until: Instant) {
        let mut s = self.lock();
        s.paused_until = Some(match s.paused_until {
            Some(cur) if cur > until => cur,
            _ => until,
        });
        s.tokens = 0.0;
    }

    pub fn capacity(&self) -> f64 {
        self.capacity
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn burst_then_steady_refill() {
        let b = TokenBucket::per_window(100, Duration::from_secs(60));
        let t0 = Instant::now();
        for _ in 0..100 {
            assert!(b.try_acquire_at(t0).is_ok());
        }
        let wait = b.try_acquire_at(t0).unwrap_err();
        // 100 per 60 s -> one token every 0.6 s.
        assert!(wait > Duration::from_millis(550) && wait <= Duration::from_millis(600), "{wait:?}");
        assert!(b.try_acquire_at(t0 + Duration::from_millis(601)).is_ok());
        assert!(b.try_acquire_at(t0 + Duration::from_millis(601)).is_err());
    }

    #[test]
    fn never_exceeds_capacity_after_idle() {
        let b = TokenBucket::per_window(5, Duration::from_secs(1));
        let t0 = Instant::now();
        let later = t0 + Duration::from_secs(3600);
        let granted = (0..20).filter(|_| b.try_acquire_at(later).is_ok()).count();
        assert_eq!(granted, 5);
    }

    #[test]
    fn retry_after_pause_blocks_then_releases() {
        let b = TokenBucket::per_window(10, Duration::from_secs(1));
        let t0 = Instant::now();
        b.pause_until(t0 + Duration::from_secs(5));
        let wait = b.try_acquire_at(t0 + Duration::from_secs(1)).unwrap_err();
        assert_eq!(wait, Duration::from_secs(4));
        // A shorter pause never shortens the current one.
        b.pause_until(t0 + Duration::from_secs(2));
        assert!(b.try_acquire_at(t0 + Duration::from_secs(3)).is_err());
        assert!(b.try_acquire_at(t0 + Duration::from_secs(6)).is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn acquire_sleeps_on_virtual_clock() {
        let b = TokenBucket::per_window(2, Duration::from_secs(10));
        b.acquire().await;
        b.acquire().await;
        let started = tokio::time::Instant::now();
        b.acquire().await;
        assert!(tokio::time::Instant::now() - started >= Duration::from_secs(4));
    }
}
