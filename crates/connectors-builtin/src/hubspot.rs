//! HubSpot CRM v3, read-only.
//!
//! Official documentation used (reviewed 2026-12-31):
//! * Objects API: list `GET /crm/v3/objects/{objectType}` with `limit`, `after`, `properties`;
//!   response `results[]` (`id`, `properties`, `createdAt`, `updatedAt`, `archived`) and
//!   `paging.next.after`. <https://developers.hubspot.com/docs/api-reference/crm-objects-v3/basic/get-crm-v3-objects-objectType>
//! * Search API: `POST /crm/v3/objects/{objectType}/search` with `filterGroups`, `sorts`,
//!   `properties`, `limit` (max 200), `after`; operator `GTE`; 10,000 results per query;
//!   5 requests/second; response `total`, `results`, `paging.next.after`. Contacts expose
//!   `lastmodifieddate`, other objects `hs_lastmodifieddate`.
//!   <https://developers.hubspot.com/docs/api-reference/legacy/crm/search-the-crm>
//! * Properties API: `GET /crm/v3/properties/{objectType}` → `results[]` (`name`, `label`,
//!   `type`, `fieldType`, `hubspotDefined`, `calculated`).
//!   <https://developers.hubspot.com/docs/api-reference/legacy/crm/properties/get-properties>;
//!   datetime values accept ISO 8601 or epoch milliseconds:
//!   <https://developers.hubspot.com/docs/api-reference/legacy/crm/properties/guide>
//! * Custom object schemas: `GET /crm-object-schemas/v3/schemas` → `results[]` (`objectTypeId`,
//!   `name`, `labels`, `primaryDisplayProperty`, `properties`, `associations[]` with
//!   `fromObjectTypeId` / `toObjectTypeId` / `name`).
//!   <https://developers.hubspot.com/docs/api-reference/legacy/crm/objects/schemas/get-schemas>
//! * Webhook signature v3: <https://developers.hubspot.com/docs/apps/legacy-apps/authentication/validating-requests>
//!   (verification lives in `axiom_connector_sdk::webhook::verify_hubspot_v3`).

use std::collections::HashMap;
use std::sync::Mutex;

use async_trait::async_trait;
use axiom_connector_sdk::connector::{Connector, ObjectRef, ReadRequest, Record};
use axiom_connector_sdk::http::{HttpClient, HttpRequest};
use axiom_connector_sdk::incremental::Watermark;
use axiom_connector_sdk::pagination::{Page, PageToken};
use axiom_connector_sdk::schema::{Cardinality, ObjectKind, ObjectSchema, Relationship};
use axiom_connector_sdk::webhook::verify_hubspot_v3;
use axiom_connector_sdk::{ConnectorError, ConnectorManifest};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};

use crate::common::{field, id_string, parse_timestamp, path_segment, shape};

/// Standard CRM objects read by default (names accepted by the objects and search endpoints).
pub const DEFAULT_STANDARD_OBJECTS: &[(&str, &str)] =
    &[("companies", "Company"), ("contacts", "Contact"), ("deals", "Deal"), ("tickets", "Ticket")];
/// Documented page size limits.
pub const LIST_MAX_LIMIT: u32 = 100;
pub const SEARCH_MAX_LIMIT: u32 = 200;
/// The search endpoints return at most 10,000 results per query.
pub const SEARCH_RESULT_CAP: u64 = 10_000;

#[derive(Debug)]
pub struct HubSpotConnector {
    http: HttpClient,
    manifest: ConnectorManifest,
    standard: Vec<(String, String)>,
    properties: Mutex<HashMap<String, Vec<String>>>,
    schemas: Mutex<HashMap<String, Value>>,
}

impl HubSpotConnector {
    pub fn new(http: HttpClient) -> Result<Self, ConnectorError> {
        Ok(Self {
            http,
            manifest: crate::manifests::load(crate::manifests::HUBSPOT)?,
            standard: DEFAULT_STANDARD_OBJECTS.iter().map(|(a, b)| ((*a).to_owned(), (*b).to_owned())).collect(),
            properties: Mutex::new(HashMap::new()),
            schemas: Mutex::new(HashMap::new()),
        })
    }

    /// Replace the standard objects to read (vendor names, e.g. `line_items`).
    pub fn with_standard_objects(mut self, objects: Vec<(String, String)>) -> Self {
        self.standard = objects;
        self
    }

    /// Property used as the modified-since cursor (documented per object).
    pub fn cursor_property(object: &str) -> &'static str {
        if object == "contacts" || object == "0-1" { "lastmodifieddate" } else { "hs_lastmodifieddate" }
    }

    async fn custom_schemas(&self) -> Result<Vec<Value>, ConnectorError> {
        let v = self.http.send_json(&HttpRequest::get(self.http.url("/crm-object-schemas/v3/schemas")?)).await?;
        let results = v.get("results").and_then(Value::as_array).ok_or_else(|| shape("schemas.results"))?.clone();
        let mut cache = self.schemas.lock().unwrap_or_else(|p| p.into_inner());
        for s in &results {
            if let Some(id) = s.get("objectTypeId").and_then(Value::as_str) {
                cache.insert(id.to_owned(), s.clone());
            }
        }
        Ok(results)
    }

    async fn property_names(&self, object: &str) -> Result<Vec<String>, ConnectorError> {
        if let Some(p) = self.properties.lock().unwrap_or_else(|p| p.into_inner()).get(object) {
            return Ok(p.clone());
        }
        let schema = self.describe_object(object).await?;
        Ok(schema.fields.into_iter().map(|f| f.name).collect())
    }

    fn record(object: &str, r: &Value) -> Result<Record, ConnectorError> {
        let id = r.get("id").and_then(id_string).ok_or_else(|| shape("result without id"))?;
        let updated = r.get("updatedAt").and_then(parse_timestamp);
        Ok(Record {
            object: object.to_owned(),
            id,
            fields: r.clone(),
            modified_at: updated,
            watermark: updated.map(Watermark::Timestamp),
            deleted: r.get("archived").and_then(Value::as_bool).unwrap_or(false),
        })
    }

    fn next_after(v: &Value) -> Option<String> {
        v.pointer("/paging/next/after").and_then(id_string)
    }

    async fn list_page(&self, object: &str, after: Option<&str>, limit: u32, props: &[String]) -> Result<Page<Record>, ConnectorError> {
        let mut req = HttpRequest::get(self.http.url(&format!("/crm/v3/objects/{object}"))?)
            .query("limit", limit.clamp(1, LIST_MAX_LIMIT).to_string())
            .query("archived", "false");
        if !props.is_empty() {
            req = req.query("properties", props.join(","));
        }
        if let Some(a) = after {
            req = req.query("after", a);
        }
        let v = self.http.send_json(&req).await?;
        let results = v.get("results").and_then(Value::as_array).ok_or_else(|| shape("list.results"))?;
        let items = results.iter().map(|r| Self::record(object, r)).collect::<Result<Vec<_>, _>>()?;
        Ok(Page { items, next: Self::next_after(&v).map(PageToken::Cursor) })
    }

    async fn search_page(
        &self,
        object: &str,
        since: DateTime<Utc>,
        after: Option<&str>,
        limit: u32,
        props: &[String],
    ) -> Result<Page<Record>, ConnectorError> {
        let cursor = Self::cursor_property(object);
        let limit = limit.clamp(1, SEARCH_MAX_LIMIT);
        let mut body = json!({
            "filterGroups": [{"filters": [{"propertyName": cursor, "operator": "GTE", "value": since.timestamp_millis().to_string()}]}],
            "sorts": [{"propertyName": cursor, "direction": "ASCENDING"}],
            "properties": props,
            "limit": limit,
        });
        if let Some(a) = after {
            body["after"] = json!(a);
        }
        let v = self.http.send_json(&HttpRequest::post_read(self.http.url(&format!("/crm/v3/objects/{object}/search"))?, body)).await?;
        let results = v.get("results").and_then(Value::as_array).ok_or_else(|| shape("search.results"))?;
        let items = results.iter().map(|r| Self::record(object, r)).collect::<Result<Vec<_>, _>>()?;
        // The 10,000-result cap ends this run early; records are sorted ascending by the cursor,
        // so the next run resumes from the advanced watermark (GTE + idempotency keys absorb overlap).
        let next = Self::next_after(&v).filter(|a| a.parse::<u64>().map(|n| n + u64::from(limit) <= SEARCH_RESULT_CAP).unwrap_or(false));
        Ok(Page { items, next: next.map(PageToken::Cursor) })
    }
}

#[async_trait]
impl Connector for HubSpotConnector {
    fn manifest(&self) -> &ConnectorManifest {
        &self.manifest
    }

    async fn discover_objects(&self) -> Result<Vec<ObjectRef>, ConnectorError> {
        let mut out: Vec<ObjectRef> =
            self.standard.iter().map(|(n, l)| ObjectRef { name: n.clone(), label: Some(l.clone()), kind: ObjectKind::Standard }).collect();
        for s in self.custom_schemas().await? {
            let Some(id) = s.get("objectTypeId").and_then(Value::as_str) else { continue };
            let label = s.pointer("/labels/singular").and_then(Value::as_str).or_else(|| s.get("name").and_then(Value::as_str));
            out.push(ObjectRef { name: id.to_owned(), label: label.map(str::to_owned), kind: ObjectKind::Custom });
        }
        Ok(out)
    }

    async fn describe_object(&self, object: &str) -> Result<ObjectSchema, ConnectorError> {
        let object = path_segment(object)?;
        let v = self.http.send_json(&HttpRequest::get(self.http.url(&format!("/crm/v3/properties/{object}"))?)).await?;
        let results = v.get("results").and_then(Value::as_array).ok_or_else(|| shape("properties.results"))?;
        let mut fields = Vec::with_capacity(results.len());
        for p in results {
            let Some(name) = p.get("name").and_then(Value::as_str) else { continue };
            let t = p.get("type").and_then(Value::as_str).unwrap_or("unknown");
            let custom = !p.get("hubspotDefined").and_then(Value::as_bool).unwrap_or(false);
            fields.push(field(name, p.get("label").and_then(Value::as_str), t, true, custom, vec![]));
        }
        self.properties
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(object.to_owned(), fields.iter().map(|f| f.name.clone()).collect());

        let custom_schema = self.schemas.lock().unwrap_or_else(|p| p.into_inner()).get(object).cloned();
        let relationships = custom_schema
            .as_ref()
            .and_then(|s| s.get("associations"))
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|r| {
                        Some(Relationship {
                            name: r.get("name").and_then(Value::as_str).map(str::to_owned),
                            from_object: r.get("fromObjectTypeId")?.as_str()?.to_owned(),
                            from_field: None,
                            to_object: r.get("toObjectTypeId")?.as_str()?.to_owned(),
                            cardinality: Cardinality::Unknown,
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        let kind = if object.starts_with("2-") || custom_schema.is_some() { ObjectKind::Custom } else { ObjectKind::Standard };
        Ok(ObjectSchema {
            name: object.to_owned(),
            label: custom_schema.as_ref().and_then(|s| s.pointer("/labels/singular")).and_then(Value::as_str).map(str::to_owned),
            kind,
            primary_key: vec!["hs_object_id".into()],
            cursor_field: Some(Self::cursor_property(object).to_owned()),
            fields,
            relationships,
            vendor_metadata: custom_schema
                .map(|s| json!({"objectTypeId": s.get("objectTypeId"), "fullyQualifiedName": s.get("fullyQualifiedName")}))
                .unwrap_or(Value::Null),
        })
    }

    async fn read_page(&self, req: &ReadRequest) -> Result<Page<Record>, ConnectorError> {
        let object = path_segment(&req.object)?;
        let props = self.property_names(object).await?;
        let after = match &req.page {
            Some(PageToken::Cursor(c)) => Some(c.as_str()),
            None => None,
            Some(other) => return Err(ConnectorError::Pagination(format!("unexpected page token {other:?}"))),
        };
        match &req.watermark {
            Some(Watermark::Timestamp(since)) => self.search_page(object, *since, after, req.page_size, &props).await,
            None => self.list_page(object, after, req.page_size, &props).await,
            Some(other) => Err(ConnectorError::Config(format!("HubSpot watermark must be a timestamp, got {other:?}"))),
        }
    }

    async fn count(&self, object: &str) -> Result<Option<u64>, ConnectorError> {
        let object = path_segment(object)?;
        let v = self
            .http
            .send_json(&HttpRequest::post_read(self.http.url(&format!("/crm/v3/objects/{object}/search"))?, json!({"limit": 1})))
            .await?;
        Ok(v.get("total").and_then(Value::as_u64))
    }
}

/// One event from a webhook delivery (the body is a JSON array of events).
#[derive(Debug, Clone, PartialEq)]
pub struct WebhookEvent {
    pub event_id: String,
    pub subscription_type: Option<String>,
    pub object_id: Option<String>,
    pub occurred_at: Option<DateTime<Utc>>,
    pub portal_id: Option<String>,
    /// The event exactly as delivered.
    pub raw: Value,
}

impl WebhookEvent {
    /// Outbox idempotency key: HubSpot may redeliver the same event (`attemptNumber`).
    pub fn idempotency_key(&self) -> String {
        format!("hubspot:{}:{}", self.portal_id.as_deref().unwrap_or("-"), self.event_id)
    }
}

/// Verify the v3 signature, then parse the delivery.
#[allow(clippy::too_many_arguments)]
pub fn verify_and_parse_webhook(
    client_secret: &[u8],
    method: &str,
    uri: &str,
    body: &[u8],
    timestamp_ms: &str,
    signature_b64: &str,
    now: DateTime<Utc>,
) -> Result<Vec<WebhookEvent>, ConnectorError> {
    verify_hubspot_v3(client_secret, method, uri, body, timestamp_ms, signature_b64, now)?;
    parse_webhook_batch(body)
}

/// Parse a (verified) delivery body.
pub fn parse_webhook_batch(body: &[u8]) -> Result<Vec<WebhookEvent>, ConnectorError> {
    let v: Value = serde_json::from_slice(body)?;
    let arr = v.as_array().ok_or_else(|| ConnectorError::Webhook("delivery body is not a JSON array".into()))?;
    arr.iter()
        .map(|e| {
            Ok(WebhookEvent {
                event_id: e.get("eventId").and_then(id_string).ok_or_else(|| ConnectorError::Webhook("event without eventId".into()))?,
                subscription_type: e.get("subscriptionType").and_then(Value::as_str).map(str::to_owned),
                object_id: e.get("objectId").and_then(id_string),
                occurred_at: e.get("occurredAt").and_then(crate::common::from_millis),
                portal_id: e.get("portalId").and_then(id_string),
                raw: e.clone(),
            })
        })
        .collect()
}
