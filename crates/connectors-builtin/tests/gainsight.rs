//! Gainsight connector against a local mock server serving synthetic fixtures in the documented
//! shapes: Accesskey header, object list, describe (custom __gc fields, lookups), Read API
//! offset paging with Gsid ordering, client-side watermark, and result=false envelopes.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axiom_connector_sdk::auth::AuthConfig;
use axiom_connector_sdk::connector::{Connector, ReadRequest};
use axiom_connector_sdk::incremental::Watermark;
use axiom_connector_sdk::pagination::PageToken;
use axiom_connector_sdk::runner::{SyncOptions, sync_object};
use axiom_connector_sdk::schema::ObjectKind;
use axiom_connector_sdk::{ConnectionId, ConnectorError};
use axiom_connectors_builtin::gainsight::GainsightConnector;
use common::{Sink, Store, fixture_json, http};
use serde_json::json;
use wiremock::matchers::{body_partial_json, header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

const KEY: &str = "synthetic-gainsight-access-key";

async fn mount(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/v1/meta/services/objects/list"))
        .and(header("Accesskey", KEY))
        .respond_with(ResponseTemplate::new(200).set_body_json(fixture_json("gainsight/objects_list.json")))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/meta/services/objects/company/describe"))
        .and(query_param("ic", "false"))
        .and(header("Accesskey", KEY))
        .respond_with(ResponseTemplate::new(200).set_body_json(fixture_json("gainsight/describe_company.json")))
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/data/objects/query/company"))
        .and(header("Accesskey", KEY))
        .and(body_partial_json(json!({"limit": 2, "offset": 0, "orderBy": {"Gsid": "asc"}})))
        .respond_with(ResponseTemplate::new(200).set_body_json(fixture_json("gainsight/query_page_1.json")))
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/data/objects/query/company"))
        .and(body_partial_json(json!({"limit": 2, "offset": 2})))
        .respond_with(ResponseTemplate::new(200).set_body_json(fixture_json("gainsight/query_page_2.json")))
        .mount(server)
        .await;
}

async fn connector(server: &MockServer) -> GainsightConnector {
    let c = http(server, AuthConfig::ApiKeyHeader { header: "Accesskey".into(), secret: "gs".into() }, &[("gs", KEY)]).await;
    GainsightConnector::new(c).unwrap()
}

#[tokio::test]
async fn discovery_describe_and_offset_paging() {
    let server = MockServer::start().await;
    mount(&server).await;
    let gs = connector(&server).await;
    let objs = gs.discover_objects().await.unwrap();
    assert_eq!(objs.len(), 2);
    assert_eq!(objs[1].name, "synthetic_health__gc");
    assert_eq!(objs[1].kind, ObjectKind::Custom);

    let s = gs.describe_object("company").await.unwrap();
    assert_eq!(s.primary_key, vec!["Gsid"]);
    assert_eq!(s.cursor_field.as_deref(), Some("ModifiedDate"));
    assert!(s.field("Synthetic_Score__gc").unwrap().custom);
    assert!(!s.field("Name").unwrap().nullable);
    assert_eq!(s.field("Csm").unwrap().references, vec!["gsuser"]);
    assert_eq!(s.relationships[0].name.as_deref(), Some("Csm__gr"));

    let (sink, store) = (Sink::default(), Store::default());
    let mut opts = SyncOptions::new(ConnectionId::new("gs-synthetic").unwrap(), "run-1");
    opts.page_size = 2;
    opts.reconcile = false;
    let r = sync_object(&gs, &sink, &store, "tenant-synthetic", &opts, "company").await.unwrap();
    assert_eq!((r.records, r.pages), (3, 2));
}

#[tokio::test]
async fn watermark_filters_client_side() {
    let server = MockServer::start().await;
    mount(&server).await;
    let gs = connector(&server).await;
    let since = chrono::DateTime::from_timestamp_millis(1_764_000_000_000).unwrap();
    let req = ReadRequest { object: "company".into(), watermark: Some(Watermark::Timestamp(since)), page: None, page_size: 2 };
    let page = gs.read_page(&req).await.unwrap();
    assert_eq!(page.items.len(), 1, "only the record modified after the watermark");
    assert_eq!(page.items[0].id, "1P0SYNTHETIC00000000000002");
    assert_eq!(page.next, Some(PageToken::Offset(2)), "paging still advances over skipped rows");
}

#[tokio::test]
async fn result_false_envelope_is_an_error() {
    let server = MockServer::start().await;
    mount(&server).await;
    Mock::given(method("POST"))
        .and(path("/v1/data/objects/query/synthetic_health__gc"))
        .respond_with(ResponseTemplate::new(200).set_body_json(fixture_json("gainsight/query_error.json")))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/meta/services/objects/synthetic_health__gc/describe"))
        .respond_with(ResponseTemplate::new(200).set_body_json(fixture_json("gainsight/describe_company.json")))
        .mount(&server)
        .await;
    let gs = connector(&server).await;
    let req = ReadRequest { object: "synthetic_health__gc".into(), watermark: None, page: None, page_size: 10 };
    let err = gs.read_page(&req).await.unwrap_err();
    assert!(matches!(&err, ConnectorError::Source(m) if m.contains("GSOBJ_SYNTHETIC")), "{err}");
}
