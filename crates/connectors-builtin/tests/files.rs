//! CSV / JSON / JSON Lines connector over synthetic fixture files, plus property tests for the
//! RFC 4180 parser.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axiom_connector_sdk::ConnectionId;
use axiom_connector_sdk::connector::{Connector, ReadRequest};
use axiom_connector_sdk::runner::{EVENT_RECORD_UPSERTED, SyncOptions, sync_object};
use axiom_connectors_builtin::files::{FilesConnector, parse_csv, write_csv};
use common::{Sink, Store};
use proptest::prelude::*;

fn root() -> String {
    format!("{}/../../fixtures/connectors/files", env!("CARGO_MANIFEST_DIR"))
}

#[tokio::test]
async fn discovers_describes_and_reads_every_format() {
    let fc = FilesConnector::new(root()).unwrap().with_key("accounts.csv", "account_id");
    let names: Vec<_> = fc.discover_objects().await.unwrap().into_iter().map(|o| o.name).collect();
    assert_eq!(names, vec!["accounts.csv", "events.jsonl", "plans.json"]);

    let s = fc.describe_object("accounts.csv").await.unwrap();
    assert_eq!(s.primary_key, vec!["account_id"]);
    let ty = |n: &str| s.field(n).unwrap().data_type.clone();
    assert_eq!((ty("seats"), ty("active"), ty("name")), ("number".into(), "boolean".into(), "string".into()));
    assert!(s.field("seats").unwrap().nullable);
    assert!(!s.field("name").unwrap().nullable);

    let p = fc.describe_object("plans.json").await.unwrap();
    assert!(p.field("beta").unwrap().nullable, "key missing in some rows => nullable");
    assert_eq!(p.field("price").unwrap().data_type, "number");

    let (sink, store) = (Sink::default(), Store::default());
    let mut opts = SyncOptions::new(ConnectionId::new("files-synthetic").unwrap(), "run-1");
    opts.page_size = 2;
    let r = sync_object(&fc, &sink, &store, "tenant-synthetic", &opts, "accounts.csv").await.unwrap();
    assert_eq!((r.records, r.pages), (3, 2));
    assert!(r.reconciliation.reconciled());
    let ev = sink.of_type(EVENT_RECORD_UPSERTED);
    assert_eq!(ev[1].payload["fields"]["notes"], "He said \"synthetic\"");
    assert_eq!(ev[2].payload["fields"]["notes"], "multi\nline");
    assert_eq!(ev[0].payload["fields"]["seats"], "25", "CSV values stay verbatim strings");

    let page = fc.read_page(&ReadRequest { object: "events.jsonl".into(), watermark: None, page: None, page_size: 10 }).await.unwrap();
    assert_eq!(page.items.len(), 2);
}

#[tokio::test]
async fn refuses_paths_outside_the_directory() {
    let fc = FilesConnector::new(root()).unwrap();
    for bad in ["../README.md", "/etc/passwd", "files/../accounts.csv", "missing.csv"] {
        let r = fc.read_page(&ReadRequest { object: bad.into(), watermark: None, page: None, page_size: 1 }).await;
        assert!(r.is_err(), "{bad}");
    }
    let tiny = FilesConnector::new(root()).unwrap().with_max_bytes(10);
    assert!(tiny.rows("accounts.csv").is_err(), "size cap");
}

proptest! {
    #[test]
    fn csv_round_trips(rows in prop::collection::vec(prop::collection::vec("[a-z ,\"\r\n]{0,6}", 3), 1..8)) {
        let text = write_csv(&rows);
        let parsed = parse_csv(&text).unwrap();
        prop_assert_eq!(parsed, rows);
    }

    #[test]
    fn parser_never_panics(s in "[a-z,\"\r\n]{0,40}") {
        let _ = parse_csv(&s);
    }
}
