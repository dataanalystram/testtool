//! Generic OpenAPI connector and the Skilljar preset against a local mock server, driven by a
//! synthetic OpenAPI 3 document with Skilljar's documented conventions (Basic auth with the API
//! key as user name and empty password; `{count, next, previous, results}` envelopes).

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axiom_connector_sdk::ConnectionId;
use axiom_connector_sdk::connector::{Connector, ReadRequest};
use axiom_connector_sdk::pagination::PageToken;
use axiom_connector_sdk::runner::{SyncOptions, sync_object};
use axiom_connectors_builtin::skilljar;
use base64::Engine;
use common::{Sink, Store, fixture, http};
use serde_json::json;
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

const API_KEY: &str = "synthetic-skilljar-key";

fn basic() -> String {
    format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(format!("{API_KEY}:")))
}

#[tokio::test]
async fn skilljar_preset_discovers_resolves_and_pages_by_next_link() {
    let server = MockServer::start().await;
    let next = format!("{}/v1/courses?page=2&page_size=2", server.uri());
    Mock::given(method("GET"))
        .and(path("/v1/courses"))
        .and(query_param("page", "1"))
        .and(query_param("page_size", "2"))
        .and(header("authorization", basic().as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "count": 3, "next": next, "previous": null,
            "results": [{"id": "crs-synth-1", "title": "Synthetic course 1", "labels": ["a"]}, {"id": "crs-synth-2", "title": "Synthetic course 2", "labels": []}]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/courses"))
        .and(query_param("page", "2"))
        .and(header("authorization", basic().as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "count": 3, "next": null, "previous": format!("{}/v1/courses?page=1", server.uri()),
            "results": [{"id": "crs-synth-3", "title": "Synthetic course 3", "labels": []}]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/courses"))
        .and(query_param("page_size", "1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"count": 3, "next": null, "previous": null, "results": []})))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/users"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {"user": {"id": "usr-synth-1", "email": "learner1@example.invalid"}, "registration_count": 2, "signed_up_at": "2026-10-01T00:00:00Z", "inactive_at": null}
        ])))
        .mount(&server)
        .await;

    let c = http(&server, skilljar::auth("sj-key"), &[("sj-key", API_KEY)]).await;
    let sj = skilljar::connector(c, &fixture("skilljar/openapi-subset.yaml"), None).unwrap();
    let names: Vec<_> = sj.discover_objects().await.unwrap().into_iter().map(|o| o.name).collect();
    assert_eq!(names, vec!["/v1/courses", "/v1/users"], "templated paths and non-list operations are skipped");

    let courses = sj.describe_object("/v1/courses").await.unwrap();
    assert_eq!(courses.primary_key, vec!["id"]);
    assert!(!courses.field("title").unwrap().nullable, "required => not nullable");
    assert!(courses.field("short_description").unwrap().nullable);
    let users = sj.describe_object("/v1/users").await.unwrap();
    assert_eq!(users.field("user").unwrap().data_type, "object", "allOf is resolved");
    assert_eq!(users.field("signed_up_at").unwrap().data_type, "string:date-time");
    assert!(users.field("inactive_at").unwrap().nullable);

    let (sink, store) = (Sink::default(), Store::default());
    let mut opts = SyncOptions::new(ConnectionId::new("sj-synthetic").unwrap(), "run-1");
    opts.page_size = 2;
    let r = sync_object(&sj, &sink, &store, "tenant-synthetic", &opts, "/v1/courses").await.unwrap();
    assert_eq!((r.records, r.pages), (3, 2));
    assert_eq!(r.reconciliation.source_count, Some(3));
    assert!(r.reconciliation.reconciled());

    let users_page = sj.read_page(&ReadRequest { object: "/v1/users".into(), watermark: None, page: None, page_size: 100 }).await.unwrap();
    assert_eq!(users_page.items.len(), 1);
    assert!(users_page.next.is_none(), "bare array without page params => single response");
}

#[tokio::test]
async fn openapi_guards() {
    let server = MockServer::start().await;
    let c = http(&server, skilljar::auth("sj-key"), &[("sj-key", API_KEY)]).await;
    // Unknown include path fails loudly.
    assert!(skilljar::connector(c, &fixture("skilljar/openapi-subset.yaml"), Some(&["/v1/nope"])).is_err());
    let c = http(&server, skilljar::auth("sj-key"), &[("sj-key", API_KEY)]).await;
    assert!(skilljar::connector(c, "swagger: '2.0'\npaths: {}", None).is_err(), "Swagger 2 is refused");
    let c = http(&server, skilljar::auth("sj-key"), &[("sj-key", API_KEY)]).await;
    let sj = skilljar::connector(c, &fixture("skilljar/openapi-subset.yaml"), Some(&["/v1/courses"])).unwrap();
    // A next link to another origin is never followed (credentials stay on the configured host).
    let req = ReadRequest {
        object: "/v1/courses".into(),
        watermark: None,
        page: Some(PageToken::NextUrl("https://elsewhere.example.invalid/v1/courses?page=2".into())),
        page_size: 2,
    };
    assert!(sj.read_page(&req).await.is_err());
}
