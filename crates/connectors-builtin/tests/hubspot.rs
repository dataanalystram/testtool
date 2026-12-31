//! HubSpot connector against a local mock server serving synthetic fixtures in the documented
//! shapes. Covers discovery, describe, full read (cursor pagination), incremental search,
//! reconciliation count, schema drift through the runner, and webhook verification + replay.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axiom_connector_sdk::ConnectionId;
use axiom_connector_sdk::auth::AuthConfig;
use axiom_connector_sdk::connector::Connector;
use axiom_connector_sdk::incremental::{SyncStateStore, Watermark};
use axiom_connector_sdk::runner::{EVENT_RECORD_UPSERTED, EVENT_SCHEMA_DRIFT, EventSink, SyncOptions, sync_object};
use axiom_connector_sdk::schema::ObjectKind;
use axiom_connectors_builtin::hubspot::{HubSpotConnector, parse_webhook_batch, verify_and_parse_webhook};
use axiom_events::NewEvent;
use common::{Sink, Store, fixture_json, http};
use serde_json::json;
use wiremock::matchers::{body_json, body_partial_json, header, method, path, query_param, query_param_is_missing};
use wiremock::{Mock, MockServer, ResponseTemplate};

const TOKEN: &str = "synthetic-private-app-token";

async fn mount_common(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/crm-object-schemas/v3/schemas"))
        .and(header("authorization", format!("Bearer {TOKEN}").as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(fixture_json("hubspot/schemas.json")))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/crm/v3/properties/companies"))
        .respond_with(ResponseTemplate::new(200).set_body_json(fixture_json("hubspot/properties_companies.json")))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/crm/v3/objects/companies"))
        .and(query_param_is_missing("after"))
        .and(query_param("limit", "100"))
        .and(query_param("archived", "false"))
        .respond_with(ResponseTemplate::new(200).set_body_json(fixture_json("hubspot/list_companies_1.json")))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/crm/v3/objects/companies"))
        .and(query_param("after", "1003"))
        .respond_with(ResponseTemplate::new(200).set_body_json(fixture_json("hubspot/list_companies_2.json")))
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/crm/v3/objects/companies/search"))
        .and(body_json(json!({"limit": 1})))
        .respond_with(ResponseTemplate::new(200).set_body_json(fixture_json("hubspot/search_count.json")))
        .mount(server)
        .await;
}

async fn connector(server: &MockServer) -> HubSpotConnector {
    let c = http(server, AuthConfig::Bearer { token_secret: "hs-token".into() }, &[("hs-token", TOKEN)]).await;
    HubSpotConnector::new(c).unwrap()
}

#[tokio::test]
async fn discovery_and_describe_preserve_vendor_names() {
    let server = MockServer::start().await;
    mount_common(&server).await;
    let hs = connector(&server).await;
    let objects = hs.discover_objects().await.unwrap();
    let names: Vec<_> = objects.iter().map(|o| o.name.as_str()).collect();
    assert_eq!(names, vec!["companies", "contacts", "deals", "tickets", "2-9000001"]);
    assert_eq!(objects[4].kind, ObjectKind::Custom);
    assert_eq!(objects[4].label.as_deref(), Some("Synthetic project"));

    let s = hs.describe_object("companies").await.unwrap();
    assert_eq!(s.primary_key, vec!["hs_object_id"]);
    assert_eq!(s.cursor_field.as_deref(), Some("hs_lastmodifieddate"));
    let tier = s.field("synthetic_tier").unwrap();
    assert!(tier.custom, "hubspotDefined=false => custom property");
    assert_eq!(tier.data_type, "enumeration");
    assert!(!s.field("name").unwrap().custom);
    assert_eq!(HubSpotConnector::cursor_property("contacts"), "lastmodifieddate");
    assert!(hs.describe_object("../secrets").await.is_err(), "object names are path-checked");
}

#[tokio::test]
async fn full_then_incremental_sync_with_reconciliation() {
    let server = MockServer::start().await;
    mount_common(&server).await;
    let since_ms = chrono::DateTime::parse_from_rfc3339("2026-11-03T10:00:00Z").unwrap().timestamp_millis().to_string();
    Mock::given(method("POST"))
        .and(path("/crm/v3/objects/companies/search"))
        .and(body_partial_json(json!({
            "filterGroups": [{"filters": [{"propertyName": "hs_lastmodifieddate", "operator": "GTE", "value": since_ms}]}],
            "sorts": [{"propertyName": "hs_lastmodifieddate", "direction": "ASCENDING"}],
            "limit": 100
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(fixture_json("hubspot/search_companies_incremental.json")))
        .expect(1)
        .mount(&server)
        .await;
    let hs = connector(&server).await;
    let (sink, store) = (Sink::default(), Store::default());
    let mut opts = SyncOptions::new(ConnectionId::new("portal-synthetic").unwrap(), "run-1");
    opts.page_size = 100;

    let r1 = sync_object(&hs, &sink, &store, "tenant-synthetic", &opts, "companies").await.unwrap();
    assert_eq!((r1.records, r1.pages), (3, 2));
    assert_eq!(r1.reconciliation.source_count, Some(3));
    assert!(r1.reconciliation.reconciled());
    let ev = &sink.of_type(EVENT_RECORD_UPSERTED)[0];
    assert_eq!(ev.payload["fields"]["properties"]["synthetic_tier"], "gold", "vendor payload kept verbatim");

    // Re-running the same full read emits nothing new.
    let mut again = opts.clone();
    again.run_id = "run-1b".into();
    store.0.lock().unwrap().values_mut().for_each(|s| s.watermark = None);
    sync_object(&hs, &sink, &store, "tenant-synthetic", &again, "companies").await.unwrap();
    assert_eq!(sink.of_type(EVENT_RECORD_UPSERTED).len(), 3);

    // Restore the watermark the first run reached and read incrementally through search.
    let wm = r1.watermark.clone().unwrap();
    assert!(matches!(wm, Watermark::Timestamp(_)));
    let mut st = store.load("hubspot", "portal-synthetic", "companies").await.unwrap().unwrap();
    st.watermark = Some(wm);
    store.save(&st).await.unwrap();
    opts.run_id = "run-2".into();
    let r2 = sync_object(&hs, &sink, &store, "tenant-synthetic", &opts, "companies").await.unwrap();
    assert_eq!(r2.records, 1);
    assert_eq!(sink.of_type(EVENT_RECORD_UPSERTED).len(), 4, "changed record => new version event");
}

#[tokio::test]
async fn breaking_drift_halts_the_run_and_is_recorded() {
    let server = MockServer::start().await;
    mount_common(&server).await;
    let hs = connector(&server).await;
    let (sink, store) = (Sink::default(), Store::default());
    let opts = SyncOptions::new(ConnectionId::new("portal-synthetic").unwrap(), "run-1");
    sync_object(&hs, &sink, &store, "tenant-synthetic", &opts, "companies").await.unwrap();

    // The portal drops a custom property: a breaking change.
    server.reset().await;
    mount_common_without_tier(&server).await;
    let hs = connector(&server).await;
    let mut opts2 = opts.clone();
    opts2.run_id = "run-2".into();
    let err = sync_object(&hs, &sink, &store, "tenant-synthetic", &opts2, "companies").await.unwrap_err();
    assert!(err.to_string().contains("synthetic_tier"), "{err}");
    let drift = sink.of_type(EVENT_SCHEMA_DRIFT);
    assert_eq!(drift.len(), 1);
    assert_eq!(drift[0].payload["breaking"], true);
}

async fn mount_common_without_tier(server: &MockServer) {
    let mut props = fixture_json("hubspot/properties_companies.json");
    props["results"].as_array_mut().unwrap().retain(|p| p["name"] != "synthetic_tier");
    Mock::given(method("GET"))
        .and(path("/crm/v3/properties/companies"))
        .respond_with(ResponseTemplate::new(200).set_body_json(props))
        .mount(server)
        .await;
}

// Documented v3 example (HubSpot "Validating requests" page, Java example values).
const HS_SECRET: &str = "cfc68c0b-4b4e-4ef8-b764-95350e4ea479";
const HS_URI: &str = "https://webhook.site/335453f5-94b3-49d9-b684-a55354d4b8df";
const HS_BODY: &str = "[{\"eventId\":531833541,\"subscriptionId\":3923621,\"portalId\":48807704,\"appId\":16111050,\"occurredAt\":1752613920733,\"subscriptionType\":\"contact.creation\",\"attemptNumber\":0,\"objectId\":138017612137,\"changeFlag\":\"CREATED\",\"changeSource\":\"CRM_UI\",\"sourceId\":\"userId:76023669\"}]";
const HS_TS: &str = "1752613922216";
const HS_SIG: &str = "gbj1XPRvUt0noT7i7fXfTzOD4sLzQmf0VT28ZYq0EYg=";

#[tokio::test]
async fn webhook_verify_parse_and_replay_is_idempotent() {
    let now = chrono::DateTime::from_timestamp_millis(1752613922216 + 1000).unwrap();
    let events = verify_and_parse_webhook(HS_SECRET.as_bytes(), "POST", HS_URI, HS_BODY.as_bytes(), HS_TS, HS_SIG, now).unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].event_id, "531833541");
    assert_eq!(events[0].object_id.as_deref(), Some("138017612137"));
    assert_eq!(events[0].idempotency_key(), "hubspot:48807704:531833541");

    // Tampered body, stale timestamp: rejected.
    let tampered = HS_BODY.replace("CREATED", "DELETED");
    assert!(verify_and_parse_webhook(HS_SECRET.as_bytes(), "POST", HS_URI, tampered.as_bytes(), HS_TS, HS_SIG, now).is_err());
    let late = now + chrono::Duration::minutes(6);
    assert!(verify_and_parse_webhook(HS_SECRET.as_bytes(), "POST", HS_URI, HS_BODY.as_bytes(), HS_TS, HS_SIG, late).is_err());

    // A redelivery of the same event produces the same outbox key: emitted once.
    let sink = Sink::default();
    for _ in 0..3 {
        let evs = parse_webhook_batch(HS_BODY.as_bytes()).unwrap();
        let batch: Vec<NewEvent> = evs
            .iter()
            .map(|e| NewEvent {
                aggregate_type: "connector_webhook".into(),
                aggregate_id: uuid::Uuid::nil(),
                event_type: "connector.webhook.received".into(),
                payload: e.raw.clone(),
                idempotency_key: e.idempotency_key(),
            })
            .collect();
        sink.emit_batch(&batch).await.unwrap();
    }
    assert_eq!(sink.0.lock().unwrap().len(), 1);
}
