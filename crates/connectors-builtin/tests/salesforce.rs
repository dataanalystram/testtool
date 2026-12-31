//! Salesforce connector against a local mock server serving synthetic fixtures in the documented
//! shapes: describe global, sObject describe (references, child relationships, custom __c
//! fields), SOQL query with nextRecordsUrl, COUNT() reconciliation, incremental SOQL with
//! Get Deleted tombstones, and REQUEST_LIMIT_EXCEEDED handling.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axiom_connector_sdk::auth::AuthConfig;
use axiom_connector_sdk::connector::{Connector, ReadRequest};
use axiom_connector_sdk::incremental::{SyncState, SyncStateStore, Watermark};
use axiom_connector_sdk::runner::{EVENT_RECORD_DELETED, EVENT_RECORD_UPSERTED, SyncOptions, sync_object};
use axiom_connector_sdk::schema::{Cardinality, ObjectKind};
use axiom_connector_sdk::{ConnectionId, ConnectorError};
use axiom_connectors_builtin::salesforce::{SalesforceConnector, soql_datetime};
use common::{Sink, Store, fixture_json, http};
use wiremock::matchers::{method, path, query_param, query_param_contains};
use wiremock::{Mock, MockServer, ResponseTemplate};

const V: &str = "v62.0";

async fn mount(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path(format!("/services/data/{V}/sobjects/")))
        .respond_with(ResponseTemplate::new(200).set_body_json(fixture_json("salesforce/sobjects.json")))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/services/data/{V}/sobjects/Account/describe/")))
        .respond_with(ResponseTemplate::new(200).set_body_json(fixture_json("salesforce/describe_account.json")))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/services/data/{V}/query")))
        .and(query_param("q", "SELECT COUNT() FROM Account"))
        .respond_with(ResponseTemplate::new(200).set_body_json(fixture_json("salesforce/count.json")))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/services/data/{V}/query/01gSYNTHETIC0001-2000")))
        .respond_with(ResponseTemplate::new(200).set_body_json(fixture_json("salesforce/query_2.json")))
        .mount(server)
        .await;
}

async fn connector(server: &MockServer) -> SalesforceConnector {
    let c = http(server, AuthConfig::Bearer { token_secret: "sf-token".into() }, &[("sf-token", "synthetic-access-token")]).await;
    SalesforceConnector::new(c, V).unwrap()
}

#[tokio::test]
async fn discovery_and_describe() {
    let server = MockServer::start().await;
    mount(&server).await;
    let sf = connector(&server).await;
    let objs = sf.discover_objects().await.unwrap();
    let names: Vec<_> = objs.iter().map(|o| o.name.as_str()).collect();
    assert_eq!(names, vec!["Account", "Synthetic_Renewal__c"], "non-queryable objects are skipped");
    assert_eq!(objs[1].kind, ObjectKind::Custom);

    let s = sf.describe_object("Account").await.unwrap();
    assert_eq!(s.primary_key, vec!["Id"]);
    assert_eq!(s.cursor_field.as_deref(), Some("SystemModstamp"));
    assert!(s.field("Synthetic_Tier__c").unwrap().custom);
    assert_eq!(s.field("ParentId").unwrap().references, vec!["Account"]);
    assert!(
        s.relationships
            .iter()
            .any(|r| r.to_object == "Account" && r.cardinality == Cardinality::ManyToOne && r.name.as_deref() == Some("Parent"))
    );
    assert!(s.relationships.iter().any(|r| r.to_object == "Contact" && r.cardinality == Cardinality::OneToMany));
    let c = http(&server, AuthConfig::None, &[]).await;
    assert!(SalesforceConnector::new(c, "62.0").is_err(), "api version must look like v62.0");
}

#[tokio::test]
async fn full_read_follows_next_records_url_and_reconciles() {
    let server = MockServer::start().await;
    mount(&server).await;
    Mock::given(method("GET"))
        .and(path(format!("/services/data/{V}/query")))
        .and(query_param("q", "SELECT Id, Name, ParentId, Synthetic_Tier__c, SystemModstamp FROM Account ORDER BY SystemModstamp ASC"))
        .respond_with(ResponseTemplate::new(200).set_body_json(fixture_json("salesforce/query_1.json")))
        .expect(1)
        .mount(&server)
        .await;
    let sf = connector(&server).await;
    let (sink, store) = (Sink::default(), Store::default());
    let opts = SyncOptions::new(ConnectionId::new("org-synthetic").unwrap(), "run-1");
    let r = sync_object(&sf, &sink, &store, "tenant-synthetic", &opts, "Account").await.unwrap();
    assert_eq!((r.records, r.pages), (3, 2));
    assert!(r.reconciliation.reconciled(), "{:?}", r.reconciliation);
    let evs = sink.of_type(EVENT_RECORD_UPSERTED);
    assert!(evs.iter().all(|e| e.payload["fields"]["attributes"]["type"] == "Account"), "payload verbatim");
    assert!(evs.iter().all(|e| e.payload["fields"].get("BillingAddress").is_none()), "compound fields not selected");
}

#[tokio::test]
async fn incremental_read_adds_tombstones_from_get_deleted() {
    let server = MockServer::start().await;
    mount(&server).await;
    let since = chrono::Utc::now() - chrono::Duration::days(1);
    let expected_q = format!(
        "SELECT Id, Name, ParentId, Synthetic_Tier__c, SystemModstamp FROM Account WHERE SystemModstamp >= {} ORDER BY SystemModstamp ASC",
        soql_datetime(since)
    );
    Mock::given(method("GET"))
        .and(path(format!("/services/data/{V}/query")))
        .and(query_param("q", expected_q.as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(fixture_json("salesforce/query_2.json")))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/services/data/{V}/sobjects/Account/deleted/")))
        .and(query_param("start", soql_datetime(since).as_str()))
        .and(query_param_contains("end", "T"))
        .respond_with(ResponseTemplate::new(200).set_body_json(fixture_json("salesforce/deleted.json")))
        .expect(1)
        .mount(&server)
        .await;
    let sf = connector(&server).await;
    let (sink, store) = (Sink::default(), Store::default());
    let mut st = SyncState::initial("salesforce", "org-synthetic", "Account");
    st.watermark = Some(Watermark::Timestamp(since));
    store.save(&st).await.unwrap();
    let r = sync_object(
        &sf,
        &sink,
        &store,
        "tenant-synthetic",
        &SyncOptions::new(ConnectionId::new("org-synthetic").unwrap(), "run-2"),
        "Account",
    )
    .await
    .unwrap();
    assert_eq!((r.records, r.deleted), (1, 1));
    let del = sink.of_type(EVENT_RECORD_DELETED);
    assert_eq!(del[0].payload["record_id"], "001SYNTHETIC0002AAA");
}

#[tokio::test]
async fn request_limit_exceeded_stops_without_retry() {
    let server = MockServer::start().await;
    mount(&server).await;
    Mock::given(method("GET"))
        .and(path(format!("/services/data/{V}/query")))
        .and(query_param_contains("q", "FROM Account ORDER BY"))
        .respond_with(
            ResponseTemplate::new(403).set_body_json(serde_json::json!([{"errorCode": "REQUEST_LIMIT_EXCEEDED", "message": "synthetic"}])),
        )
        .expect(1)
        .mount(&server)
        .await;
    let sf = connector(&server).await;
    sf.describe_object("Account").await.unwrap();
    let req = ReadRequest { object: "Account".into(), watermark: None, page: None, page_size: 2000 };
    let err = sf.read_page(&req).await.unwrap_err();
    assert!(matches!(err, ConnectorError::RateLimited { .. }), "{err}");
}

#[tokio::test]
async fn foreign_next_records_url_is_refused() {
    let server = MockServer::start().await;
    mount(&server).await;
    let sf = connector(&server).await;
    sf.describe_object("Account").await.unwrap();
    let req = ReadRequest {
        object: "Account".into(),
        watermark: None,
        page: Some(axiom_connector_sdk::pagination::PageToken::NextUrl(
            "https://attacker.example.invalid/services/data/v62.0/query/x".into(),
        )),
        page_size: 2000,
    };
    assert!(matches!(sf.read_page(&req).await, Err(ConnectorError::Pagination(_))));
    let bad = ReadRequest { object: "Account; DELETE".into(), watermark: None, page: None, page_size: 1 };
    assert!(sf.read_page(&bad).await.is_err());
}
