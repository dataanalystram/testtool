//! Declarative data quality rules and results. Results carry numbers only (counts, ratios,
//! ages), never sample values, so a quality result cannot leak data the caller may not read.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{CatalogError, invalid, is_ident};

/// What a rule checks.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RuleKind {
    NotNull { column: String },
    Unique { column: String },
    Range { column: String, min: Option<f64>, max: Option<f64> },
    Freshness { max_age_seconds: u64 },
    RowCount { min: Option<u64>, max: Option<u64> },
    Pattern { column: String, pattern: String },
}

impl RuleKind {
    pub fn name(&self) -> &'static str {
        match self {
            RuleKind::NotNull { .. } => "not_null",
            RuleKind::Unique { .. } => "unique",
            RuleKind::Range { .. } => "range",
            RuleKind::Freshness { .. } => "freshness",
            RuleKind::RowCount { .. } => "row_count",
            RuleKind::Pattern { .. } => "pattern",
        }
    }

    pub fn validate(&self) -> Result<(), CatalogError> {
        let col = |c: &str| if is_ident(c, 63) { Ok(()) } else { Err(invalid("column must match ^[a-z][a-z0-9_]{0,62}$")) };
        match self {
            RuleKind::NotNull { column } | RuleKind::Unique { column } => col(column),
            RuleKind::Range { column, min, max } => {
                col(column)?;
                if min.is_none() && max.is_none() {
                    return Err(invalid("range needs min or max"));
                }
                if [min, max].into_iter().flatten().any(|x| !x.is_finite()) {
                    return Err(invalid("range bounds must be finite"));
                }
                if let (Some(a), Some(b)) = (min, max)
                    && a > b
                {
                    return Err(invalid("range min is above max"));
                }
                Ok(())
            }
            RuleKind::Freshness { max_age_seconds } => {
                if *max_age_seconds == 0 || *max_age_seconds > 366 * 24 * 3600 {
                    return Err(invalid("freshness must be between 1 second and 366 days"));
                }
                Ok(())
            }
            RuleKind::RowCount { min, max } => {
                if min.is_none() && max.is_none() {
                    return Err(invalid("row_count needs min or max"));
                }
                if let (Some(a), Some(b)) = (min, max)
                    && a > b
                {
                    return Err(invalid("row_count min is above max"));
                }
                Ok(())
            }
            RuleKind::Pattern { column, pattern } => {
                col(column)?;
                if pattern.is_empty() || pattern.len() > 256 || pattern.chars().any(char::is_control) {
                    return Err(invalid("pattern must be 1..=256 bytes without control characters"));
                }
                Ok(())
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    #[default]
    Warning,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Warning => "warning",
            Severity::Critical => "critical",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResultStatus {
    Pass,
    Fail,
    Error,
}

impl ResultStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            ResultStatus::Pass => "pass",
            ResultStatus::Fail => "fail",
            ResultStatus::Error => "error",
        }
    }
}

/// Observed metrics of one run: a flat object of numbers (no strings, so no sample values).
pub fn validate_observed(v: &Value) -> Result<(), CatalogError> {
    let Some(m) = v.as_object() else { return Err(invalid("observed must be an object")) };
    if m.len() > 32 {
        return Err(invalid("observed has more than 32 metrics"));
    }
    for (k, x) in m {
        if !is_ident(k, 63) {
            return Err(invalid("observed metric names must match ^[a-z][a-z0-9_]{0,62}$"));
        }
        if !x.is_number() {
            return Err(invalid("observed metrics must be numbers (no sample values)"));
        }
    }
    Ok(())
}

/// Latest-result summary over an asset's rules.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct QualitySummary {
    pub rules: usize,
    pub passing: usize,
    pub failing: usize,
    pub erroring: usize,
    pub never_run: usize,
    /// Failing rules of critical severity.
    pub critical_failures: usize,
}

/// `latest` holds, per enabled rule, its severity and latest status (None = never run).
pub fn summarize(latest: &[(Severity, Option<ResultStatus>)]) -> QualitySummary {
    let mut s = QualitySummary { rules: latest.len(), ..Default::default() };
    for (sev, st) in latest {
        match st {
            None => s.never_run += 1,
            Some(ResultStatus::Pass) => s.passing += 1,
            Some(ResultStatus::Fail) => {
                s.failing += 1;
                if *sev == Severity::Critical {
                    s.critical_failures += 1;
                }
            }
            Some(ResultStatus::Error) => s.erroring += 1,
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rules_parse_and_validate() {
        let r: RuleKind = serde_json::from_value(json!({"kind": "range", "column": "amount", "min": 0.0, "max": 10.0})).unwrap();
        assert_eq!(r.name(), "range");
        r.validate().unwrap();
        let bad: RuleKind = serde_json::from_value(json!({"kind": "range", "column": "amount", "min": 5.0, "max": 1.0})).unwrap();
        assert!(bad.validate().is_err());
        assert!(serde_json::from_value::<RuleKind>(json!({"kind": "custom_sql", "sql": "select 1"})).is_err(), "no free SQL rules");
        assert!(RuleKind::Freshness { max_age_seconds: 0 }.validate().is_err());
        assert!(RuleKind::NotNull { column: "Amount".into() }.validate().is_err());
    }

    #[test]
    fn observed_is_numbers_only() {
        assert!(validate_observed(&json!({"null_ratio": 0.01, "rows": 10})).is_ok());
        assert!(validate_observed(&json!({"sample": "000-00-0000"})).is_err());
    }

    #[test]
    fn summary_counts() {
        let s = summarize(&[
            (Severity::Critical, Some(ResultStatus::Fail)),
            (Severity::Warning, Some(ResultStatus::Pass)),
            (Severity::Info, None),
            (Severity::Warning, Some(ResultStatus::Error)),
        ]);
        assert_eq!((s.rules, s.passing, s.failing, s.erroring, s.never_run, s.critical_failures), (4, 1, 1, 1, 1, 1));
    }
}
