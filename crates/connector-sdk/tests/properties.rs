//! Property tests: pagination never loses, duplicates or loops; idempotency keys are stable
//! under JSON key order and change with content.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use axiom_connector_sdk::ConnectorError;
use axiom_connector_sdk::idempotency::{RecordKey, canonical_json, content_hash};
use axiom_connector_sdk::pagination::{Page, PageToken, collect_all, next_offset};
use proptest::prelude::*;
use serde_json::{Map, Value, json};

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread().build().unwrap()
}

/// A synthetic source of `total` records served with offset/limit.
fn offset_page(total: u64, limit: u64, tok: Option<PageToken>) -> Result<Page<u64>, ConnectorError> {
    let offset = match tok {
        None => 0,
        Some(PageToken::Offset(o)) => o,
        Some(other) => return Err(ConnectorError::Pagination(format!("unexpected {other:?}"))),
    };
    let items: Vec<u64> = (offset..total.min(offset + limit)).collect();
    let next = next_offset(offset, limit, items.len());
    Ok(Page { items, next })
}

/// Cursor source in the HubSpot style: `after` = id of the next record.
fn cursor_page(total: u64, limit: u64, tok: Option<PageToken>) -> Result<Page<u64>, ConnectorError> {
    let start = match tok {
        None => 0,
        Some(PageToken::Cursor(c)) => c.parse::<u64>().map_err(|_| ConnectorError::Pagination("bad cursor".into()))?,
        Some(other) => return Err(ConnectorError::Pagination(format!("unexpected {other:?}"))),
    };
    let end = total.min(start + limit);
    let items: Vec<u64> = (start..end).collect();
    let next = (end < total).then(|| PageToken::Cursor(end.to_string()));
    Ok(Page { items, next })
}

fn cursor_of(t: Option<PageToken>) -> u64 {
    match t {
        Some(PageToken::Cursor(c)) => c.parse::<u64>().unwrap(),
        Some(PageToken::Offset(o)) => o,
        _ => 0,
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn offset_pagination_is_complete_and_unique(total in 0u64..2_000, limit in 1u64..300) {
        let got = rt().block_on(collect_all(None, 10_000, |t| async move { offset_page(total, limit, t) })).unwrap();
        prop_assert_eq!(got, (0..total).collect::<Vec<_>>());
    }

    #[test]
    fn cursor_pagination_is_complete_and_unique(total in 0u64..2_000, limit in 1u64..300) {
        let got = rt().block_on(collect_all(None, 10_000, |t| async move { cursor_page(total, limit, t) })).unwrap();
        prop_assert_eq!(got, (0..total).collect::<Vec<_>>());
    }

    #[test]
    fn a_source_that_repeats_its_cursor_is_stopped(stuck_at in 1u64..20) {
        // Buggy vendor: after `stuck_at` pages it keeps returning the same cursor.
        let res = rt().block_on(collect_all(None, 1_000, |t| async move {
            let n = cursor_of(t);
            let next = if n >= stuck_at { n } else { n + 1 };
            Ok::<_, ConnectorError>(Page { items: vec![n], next: Some(PageToken::Cursor(next.to_string())) })
        }));
        prop_assert!(matches!(res, Err(ConnectorError::Pagination(_))));
    }

    #[test]
    fn page_cap_bounds_endless_sources(cap in 1u64..50) {
        let res = rt().block_on(collect_all(None, cap, |t| async move {
            let n = cursor_of(t);
            Ok::<_, ConnectorError>(Page { items: vec![n], next: Some(PageToken::Offset(n + 1)) })
        }));
        prop_assert!(matches!(res, Err(ConnectorError::Pagination(_))));
    }

    #[test]
    fn content_hash_ignores_key_order(pairs in proptest::collection::btree_map("[a-zA-Z_]{1,12}", any::<i64>(), 0..20)) {
        let forward: Map<String, Value> = pairs.iter().map(|(k, v)| (k.clone(), json!(v))).collect();
        let reversed: Map<String, Value> = pairs.iter().rev().map(|(k, v)| (k.clone(), json!(v))).collect();
        let a = Value::Object(forward);
        let b = Value::Object(reversed);
        prop_assert_eq!(canonical_json(&a), canonical_json(&b));
        prop_assert_eq!(content_hash(&a), content_hash(&b));
    }

    #[test]
    fn idempotency_key_is_deterministic_and_content_sensitive(id in "[0-9A-Za-z]{1,18}", v1 in any::<i64>(), v2 in any::<i64>()) {
        let h1 = content_hash(&json!({"Amount": v1, "Name": "Example Alpha"}));
        let h2 = content_hash(&json!({"Name": "Example Alpha", "Amount": v2}));
        let rk = |h: &str| RecordKey { tenant: "t-1", connector: "salesforce", connection: "org-a", object: "Opportunity", record_id: &id, content_hash: h }.idempotency_key();
        prop_assert_eq!(rk(&h1), rk(&h1));
        prop_assert_eq!(v1 == v2, rk(&h1) == rk(&h2));
        let agg = |h: &str| RecordKey { tenant: "t-1", connector: "salesforce", connection: "org-a", object: "Opportunity", record_id: &id, content_hash: h }.aggregate_id();
        prop_assert_eq!(agg(&h1), agg(&h2), "aggregate id does not depend on the version");
    }
}
