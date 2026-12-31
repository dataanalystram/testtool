//! Axiom outcome intelligence (M6), deterministic first.
//!
//! Customers define what they want to achieve (an outcome bound to a versioned M4 metric) rather
//! than pick features; Axiom measures it, links insights to recommended actions to actions taken
//! to the measured KPI change, and records the value realised in an append-only ledger.
//!
//! * [`money`] - exact decimals and currencies (no floating point reaches a stored amount).
//! * [`spec`] - outcome definitions (`axiom.outcome/v1`) and their validation.
//! * [`contract`] - outcome contracts (`axiom.outcome_contract/v1`): outcome-based pricing terms.
//! * [`observe`] - KPI observations, the reader visibility rule, reading a KPI from a metric.
//! * [`actions`] - recommendations and the `axiom.action_taken/v1` event interface for M5 / M7.
//! * [`progress`] - outcome status: completed activities vs verified outcomes.
//! * [`attribution`] - deterministic before/after (with control) attribution, labelled claims.
//! * [`ledger`] - value realisation ledger entries, totals, the reference append-only model.
//! * [`feed`] - Home feed items with deterministic Signal / Noise rules.
//!
//! Labels are M4's (`FACT`, `DERIVED`, `INFERRED`, `PREDICTED`): a measured change is at best
//! DERIVED; an attribution (a causal claim) is at best INFERRED; a value assumption is INFERRED.
//! Nothing here knows SQL; `axiom-outcomes-store-pg` persists and composes.

pub mod actions;
pub mod attribution;
pub mod contract;
pub mod feed;
pub mod ledger;
pub mod money;
pub mod observe;
pub mod progress;
pub mod spec;

pub use money::{Decimal, Money, MoneyError};
pub use observe::{Observation, Reader};
pub use spec::{Issue, OutcomeSpec};
