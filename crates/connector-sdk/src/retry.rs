//! Retries with capped exponential backoff and full jitter, plus `Retry-After` parsing
//! (RFC 9110 §10.2.3: delay-seconds or an HTTP-date).

use std::time::Duration;

use chrono::{DateTime, Utc};
use rand::Rng;

/// Status codes worth retrying: 408, 425, 429 and 5xx except 501/505 (not transient).
pub fn status_is_retryable(status: u16) -> bool {
    matches!(status, 408 | 425 | 429) || ((500..600).contains(&status) && status != 501 && status != 505)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetryPolicy {
    /// Total attempts including the first one (1 = no retries).
    pub max_attempts: u32,
    pub base_delay: Duration,
    pub max_delay: Duration,
    /// Upper bound on a vendor-supplied `Retry-After`; longer waits abort the run instead of
    /// parking a worker (the next scheduled run resumes from the watermark).
    pub max_retry_after: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 5,
            base_delay: Duration::from_millis(250),
            max_delay: Duration::from_secs(30),
            max_retry_after: Duration::from_secs(120),
        }
    }
}

impl RetryPolicy {
    /// A policy that never sleeps, for fixture tests.
    pub fn immediate(max_attempts: u32) -> Self {
        Self { max_attempts, base_delay: Duration::ZERO, max_delay: Duration::ZERO, max_retry_after: Duration::from_secs(1) }
    }

    /// Exponential ceiling for `attempt` (1-based retry number), capped at `max_delay`.
    pub fn ceiling(&self, attempt: u32) -> Duration {
        let exp = attempt.saturating_sub(1).min(20);
        self.base_delay.saturating_mul(1u32 << exp).min(self.max_delay)
    }

    /// Full jitter: uniform in `[0, ceiling]` (AWS Architecture Blog, "Exponential Backoff And Jitter").
    pub fn backoff_with<R: Rng + ?Sized>(&self, attempt: u32, rng: &mut R) -> Duration {
        let ceil = self.ceiling(attempt);
        if ceil.is_zero() {
            return Duration::ZERO;
        }
        let nanos = u64::try_from(ceil.as_nanos()).unwrap_or(u64::MAX);
        Duration::from_nanos(rng.gen_range(0..=nanos))
    }

    pub fn backoff(&self, attempt: u32) -> Duration {
        self.backoff_with(attempt, &mut rand::thread_rng())
    }

    /// Delay before the next attempt: the vendor's `Retry-After` wins when present.
    pub fn delay_for(&self, attempt: u32, retry_after: Option<Duration>) -> Duration {
        match retry_after {
            Some(d) => d,
            None => self.backoff(attempt),
        }
    }
}

/// Parse a `Retry-After` header value relative to `now`.
pub fn parse_retry_after(value: &str, now: DateTime<Utc>) -> Option<Duration> {
    let v = value.trim();
    if let Ok(secs) = v.parse::<u64>() {
        return Some(Duration::from_secs(secs));
    }
    let when = DateTime::parse_from_rfc2822(v).ok()?.with_timezone(&Utc);
    Some((when - now).to_std().unwrap_or(Duration::ZERO))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    #[test]
    fn retryable_statuses() {
        for s in [408, 425, 429, 500, 502, 503, 504] {
            assert!(status_is_retryable(s), "{s}");
        }
        for s in [200, 400, 401, 403, 404, 409, 422, 501, 505] {
            assert!(!status_is_retryable(s), "{s}");
        }
    }

    #[test]
    fn jitter_stays_within_ceiling_and_ceiling_is_capped() {
        let p = RetryPolicy {
            max_attempts: 10,
            base_delay: Duration::from_millis(100),
            max_delay: Duration::from_secs(2),
            ..Default::default()
        };
        let mut rng = StdRng::seed_from_u64(7);
        for attempt in 1..12 {
            let ceil = p.ceiling(attempt);
            assert!(ceil <= Duration::from_secs(2));
            for _ in 0..200 {
                assert!(p.backoff_with(attempt, &mut rng) <= ceil);
            }
        }
        assert_eq!(p.ceiling(1), Duration::from_millis(100));
        assert_eq!(p.ceiling(3), Duration::from_millis(400));
        assert_eq!(p.ceiling(50), Duration::from_secs(2));
    }

    #[test]
    fn jitter_is_spread_not_constant() {
        let p = RetryPolicy::default();
        let mut rng = StdRng::seed_from_u64(42);
        let samples: std::collections::BTreeSet<Duration> = (0..50).map(|_| p.backoff_with(4, &mut rng)).collect();
        assert!(samples.len() > 40, "full jitter must spread retries");
    }

    #[test]
    fn retry_after_seconds_and_http_date() {
        let now = DateTime::parse_from_rfc3339("2026-12-30T10:00:00Z").unwrap().with_timezone(&Utc);
        assert_eq!(parse_retry_after("7", now), Some(Duration::from_secs(7)));
        assert_eq!(parse_retry_after(" 0 ", now), Some(Duration::ZERO));
        assert_eq!(parse_retry_after("Wed, 30 Dec 2026 10:00:30 GMT", now), Some(Duration::from_secs(30)));
        // A date in the past means "now".
        assert_eq!(parse_retry_after("Wed, 30 Dec 2026 09:00:00 GMT", now), Some(Duration::ZERO));
        assert_eq!(parse_retry_after("soon", now), None);
        assert_eq!(parse_retry_after("-5", now), None);
    }
}
