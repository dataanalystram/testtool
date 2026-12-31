//! Small helpers shared by the built-in connectors.

use axiom_connector_sdk::ConnectorError;
use axiom_connector_sdk::schema::FieldSchema;
use chrono::{DateTime, TimeZone, Utc};
use serde_json::Value;

pub fn field(name: &str, label: Option<&str>, data_type: &str, nullable: bool, custom: bool, references: Vec<String>) -> FieldSchema {
    FieldSchema {
        name: name.to_owned(),
        label: label.map(str::to_owned),
        data_type: data_type.to_owned(),
        nullable,
        custom,
        references,
    }
}

/// A record id from a JSON string or number.
pub fn id_string(v: &Value) -> Option<String> {
    match v {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// Unix epoch milliseconds (number or numeric string) to UTC.
pub fn from_millis(v: &Value) -> Option<DateTime<Utc>> {
    let ms = match v {
        Value::Number(n) => n.as_i64()?,
        Value::String(s) => s.trim().parse().ok()?,
        _ => return None,
    };
    Utc.timestamp_millis_opt(ms).single()
}

/// RFC 3339 / ISO 8601 timestamps, including Salesforce's `+0000` offset form.
pub fn parse_timestamp(v: &Value) -> Option<DateTime<Utc>> {
    let s = v.as_str()?.trim();
    if let Ok(t) = DateTime::parse_from_rfc3339(s) {
        return Some(t.with_timezone(&Utc));
    }
    DateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S%.f%z").ok().map(|t| t.with_timezone(&Utc))
}

/// Strings, used as array elements of a JSON value.
pub fn str_list(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).map(str::to_owned).collect()).unwrap_or_default()
}

/// A vendor answered with a JSON shape the documentation does not describe.
pub fn shape(what: &str) -> ConnectorError {
    ConnectorError::Decode(format!("unexpected response shape: {what}"))
}

/// Path segment check for vendor object names placed into URL paths: no separators, no
/// traversal, no query or fragment characters.
pub fn path_segment(name: &str) -> Result<&str, ConnectorError> {
    let ok = !name.is_empty()
        && name.len() <= 255
        && name != "."
        && name != ".."
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'));
    if ok { Ok(name) } else { Err(ConnectorError::Config(format!("invalid object name {name:?}"))) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn timestamps_and_ids() {
        assert_eq!(id_string(&json!(42)), Some("42".into()));
        assert_eq!(id_string(&json!("")), None);
        assert!(parse_timestamp(&json!("2024-11-20T20:12:10.610Z")).is_some());
        assert!(parse_timestamp(&json!("2013-05-03T15:57:00.000+0000")).is_some());
        assert_eq!(from_millis(&json!(1521691459693_i64)).map(|t| t.timestamp_millis()), Some(1521691459693));
    }

    #[test]
    fn path_segments_reject_traversal() {
        for bad in ["", "..", "a/b", "a?b", "a#b", "a%2F", "a b"] {
            assert!(path_segment(bad).is_err(), "{bad}");
        }
        for good in ["Account", "Renewal__c", "2-3465404", "company_person", "customobj__gc"] {
            assert!(path_segment(good).is_ok(), "{good}");
        }
    }
}
