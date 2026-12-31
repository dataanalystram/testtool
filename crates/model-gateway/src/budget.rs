//! Per-tenant budgets (tokens and cost per UTC day) and request rate limits (per minute).
//! Checked BEFORE a call with a conservative estimate, settled AFTER with the provider's usage.
//! In-memory per process; the durable usage ledger (`axiom.agent_model_calls`) is written by the
//! caller from the audit records, so a restarted process can be re-seeded with
//! [`BudgetLedger::seed`].

use std::collections::HashMap;
use std::sync::Mutex;

use chrono::{DateTime, NaiveDate, Timelike, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantLimits {
    pub max_tokens_per_day: u64,
    pub max_cost_micros_per_day: u64,
    pub requests_per_minute: u32,
}

impl Default for TenantLimits {
    fn default() -> Self {
        Self { max_tokens_per_day: 2_000_000, max_cost_micros_per_day: 50_000_000, requests_per_minute: 120 }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BudgetError {
    #[error("daily token budget exhausted")]
    Tokens,
    #[error("daily cost budget exhausted")]
    Cost,
    #[error("request rate limit exceeded")]
    Rate,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct DayUsage {
    pub tokens: u64,
    pub cost_micros: u64,
    pub requests: u64,
}

#[derive(Debug, Default)]
struct TenantState {
    day: Option<NaiveDate>,
    usage: DayUsage,
    minute: Option<(NaiveDate, u32)>,
    in_minute: u32,
}

#[derive(Debug, Default)]
pub struct BudgetLedger {
    inner: Mutex<HashMap<Uuid, TenantState>>,
}

fn minute_key(now: DateTime<Utc>) -> (NaiveDate, u32) {
    (now.date_naive(), now.hour() * 60 + now.minute())
}

impl BudgetLedger {
    /// Admit one request estimated at `est_tokens` (and `est_cost`) or refuse it. Fails closed
    /// when the ledger lock is poisoned.
    pub fn admit(
        &self,
        tenant: Uuid,
        limits: &TenantLimits,
        est_tokens: u64,
        est_cost: u64,
        now: DateTime<Utc>,
    ) -> Result<(), BudgetError> {
        let mut g = self.inner.lock().map_err(|_| BudgetError::Rate)?;
        let st = g.entry(tenant).or_default();
        let today = now.date_naive();
        if st.day != Some(today) {
            st.day = Some(today);
            st.usage = DayUsage::default();
        }
        let mk = minute_key(now);
        if st.minute != Some(mk) {
            st.minute = Some(mk);
            st.in_minute = 0;
        }
        if st.in_minute >= limits.requests_per_minute {
            return Err(BudgetError::Rate);
        }
        if st.usage.tokens.saturating_add(est_tokens) > limits.max_tokens_per_day {
            return Err(BudgetError::Tokens);
        }
        if st.usage.cost_micros.saturating_add(est_cost) > limits.max_cost_micros_per_day {
            return Err(BudgetError::Cost);
        }
        st.in_minute += 1;
        st.usage.requests += 1;
        Ok(())
    }

    /// Record actual usage of an admitted request.
    pub fn settle(&self, tenant: Uuid, tokens: u64, cost_micros: u64, now: DateTime<Utc>) {
        if let Ok(mut g) = self.inner.lock() {
            let st = g.entry(tenant).or_default();
            if st.day != Some(now.date_naive()) {
                st.day = Some(now.date_naive());
                st.usage = DayUsage::default();
            }
            st.usage.tokens = st.usage.tokens.saturating_add(tokens);
            st.usage.cost_micros = st.usage.cost_micros.saturating_add(cost_micros);
        }
    }

    /// Re-seed today's usage from the durable ledger (after a restart).
    pub fn seed(&self, tenant: Uuid, usage: DayUsage, now: DateTime<Utc>) {
        if let Ok(mut g) = self.inner.lock() {
            let st = g.entry(tenant).or_default();
            st.day = Some(now.date_naive());
            st.usage = usage;
        }
    }

    pub fn usage(&self, tenant: Uuid, now: DateTime<Utc>) -> DayUsage {
        self.inner.lock().ok().and_then(|g| g.get(&tenant).filter(|s| s.day == Some(now.date_naive())).map(|s| s.usage)).unwrap_or_default()
    }
}
