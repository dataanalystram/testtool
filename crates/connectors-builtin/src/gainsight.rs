//! Gainsight (NXT) Data and Data Management APIs, read-only.
//!
//! Official documentation used (reviewed 2026-12-31):
//! * Authentication: header `Accesskey` on every request; access keys do not expire.
//!   Synchronous limits 100 calls/minute and 100,000/day, fixed window.
//!   <https://support.gainsight.com/docs/company-api-documentation>
//! * Read API: `POST /v1/data/objects/query/{objectName}` with `select`, `where`
//!   (`conditions`, `expression`), `orderBy` (`{"field": "asc"}`), `limit`, `offset`; at most
//!   5,000 records per call, continue with `offset`. Response
//!   `{"result", "errorCode", "errorDesc", "requestId", "data": {"records": [...]}}`; datetime
//!   values in records are epoch milliseconds.
//!   <https://support.gainsight.com/docs/company-api-documentation>,
//!   <https://support.gainsight.com/docs/gainsight-custom-object-api-documentation>
//! * Data Management APIs: object list `GET /v1/meta/services/objects/list` →
//!   `data[]` (`objectName`, `label`, `objectType`, `readable`, …) and describe
//!   `GET /v1/meta/services/objects/{objectName}/describe` (`ic`, `cl`, `idd`) →
//!   `data[0].fields[]` (`fieldName`, `label`, `dataType`, `meta.nillable`,
//!   `meta.fieldGroupType`, `meta.lookupDetail.lookupObjects[].objectName`).
//!   <https://support.gainsight.com/docs/data-management-apis-2>
//!
//! Incremental sync is done client-side: the documentation shows `BTW`/`IN` conditions on date
//! fields but not the datetime literal format for `ModifiedDate`, so the connector reads every
//! page ordered by `Gsid` and only emits records whose `ModifiedDate` is at/after the watermark
//! (unchanged records would be absorbed by the idempotency keys anyway).

use std::collections::HashMap;
use std::sync::Mutex;

use async_trait::async_trait;
use axiom_connector_sdk::connector::{Connector, ObjectRef, ReadRequest, Record};
use axiom_connector_sdk::http::{HttpClient, HttpRequest};
use axiom_connector_sdk::incremental::Watermark;
use axiom_connector_sdk::pagination::{Page, PageToken, next_offset};
use axiom_connector_sdk::schema::{Cardinality, ObjectKind, ObjectSchema, Relationship};
use axiom_connector_sdk::{ConnectorError, ConnectorManifest};
use serde_json::{Value, json};

use crate::common::{field, from_millis, id_string, path_segment, shape};

pub const ACCESS_KEY_HEADER: &str = "Accesskey";
pub const READ_MAX_LIMIT: u32 = 5000;

#[derive(Debug, Clone)]
struct Described {
    select: Vec<String>,
    order_by: Option<String>,
    cursor: Option<String>,
}

#[derive(Debug)]
pub struct GainsightConnector {
    http: HttpClient,
    manifest: ConnectorManifest,
    described: Mutex<HashMap<String, Described>>,
}

/// Fail on `"result": false` envelopes (HTTP 200 with a Gainsight error code).
fn envelope(v: &Value) -> Result<&Value, ConnectorError> {
    if v.get("result").and_then(Value::as_bool) == Some(false) {
        let code = v.get("errorCode").and_then(Value::as_str).unwrap_or("unknown");
        let desc = v.get("errorDesc").and_then(Value::as_str).unwrap_or("");
        let short: String = desc.chars().take(200).collect();
        return Err(ConnectorError::Source(format!("Gainsight error {code}: {short}")));
    }
    v.get("data").ok_or_else(|| shape("missing data"))
}

impl GainsightConnector {
    /// `http` must use `AuthConfig::ApiKeyHeader { header: "Accesskey", .. }` and the tenant's
    /// Gainsight domain as base URL.
    pub fn new(http: HttpClient) -> Result<Self, ConnectorError> {
        Ok(Self { http, manifest: crate::manifests::load(crate::manifests::GAINSIGHT)?, described: Mutex::new(HashMap::new()) })
    }

    async fn described(&self, object: &str) -> Result<Described, ConnectorError> {
        if let Some(d) = self.described.lock().unwrap_or_else(|p| p.into_inner()).get(object) {
            return Ok(d.clone());
        }
        self.describe_object(object).await?;
        self.described.lock().unwrap_or_else(|p| p.into_inner()).get(object).cloned().ok_or_else(|| shape("describe cache"))
    }
}

#[async_trait]
impl Connector for GainsightConnector {
    fn manifest(&self) -> &ConnectorManifest {
        &self.manifest
    }

    async fn discover_objects(&self) -> Result<Vec<ObjectRef>, ConnectorError> {
        let v = self.http.send_json(&HttpRequest::get(self.http.url("/v1/meta/services/objects/list")?)).await?;
        let data = envelope(&v)?.as_array().ok_or_else(|| shape("objects/list data"))?;
        Ok(data
            .iter()
            .filter(|o| o.get("readable").and_then(Value::as_bool).unwrap_or(true))
            .filter_map(|o| {
                let kind = match o.get("objectType").and_then(Value::as_str) {
                    Some("CUSTOM") => ObjectKind::Custom,
                    Some("STANDARD") => ObjectKind::Standard,
                    _ => ObjectKind::System,
                };
                Some(ObjectRef {
                    name: o.get("objectName")?.as_str()?.to_owned(),
                    label: o.get("label").and_then(Value::as_str).map(str::to_owned),
                    kind,
                })
            })
            .collect())
    }

    async fn describe_object(&self, object: &str) -> Result<ObjectSchema, ConnectorError> {
        let object = path_segment(object)?;
        let req = HttpRequest::get(self.http.url(&format!("/v1/meta/services/objects/{object}/describe"))?)
            .query("ic", "false")
            .query("cl", "0")
            .query("idd", "false");
        let v = self.http.send_json(&req).await?;
        let obj = envelope(&v)?.as_array().and_then(|a| a.first()).ok_or_else(|| shape("describe data[0]"))?;
        let raw = obj.get("fields").and_then(Value::as_array).ok_or_else(|| shape("describe fields"))?;
        let mut fields = Vec::with_capacity(raw.len());
        let mut relationships = Vec::new();
        for f in raw {
            let Some(name) = f.get("fieldName").and_then(Value::as_str) else { continue };
            let meta = f.get("meta").cloned().unwrap_or(Value::Null);
            let refs: Vec<String> = meta
                .pointer("/lookupDetail/lookupObjects")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(|o| o.get("objectName").and_then(Value::as_str).map(str::to_owned)).collect())
                .unwrap_or_default();
            for target in &refs {
                relationships.push(Relationship {
                    name: meta.pointer("/lookupDetail/lookupName").and_then(Value::as_str).map(str::to_owned),
                    from_object: object.to_owned(),
                    from_field: Some(name.to_owned()),
                    to_object: target.clone(),
                    cardinality: Cardinality::ManyToOne,
                });
            }
            fields.push(field(
                name,
                f.get("label").and_then(Value::as_str),
                f.get("dataType").and_then(Value::as_str).unwrap_or("UNKNOWN"),
                meta.get("nillable").and_then(Value::as_bool).unwrap_or(true),
                meta.get("fieldGroupType").and_then(Value::as_str) == Some("CUSTOM"),
                refs,
            ));
        }
        let has = |n: &str| fields.iter().any(|f| f.name == n);
        let order_by = has("Gsid").then(|| "Gsid".to_owned());
        let cursor = has("ModifiedDate").then(|| "ModifiedDate".to_owned());
        self.described.lock().unwrap_or_else(|p| p.into_inner()).insert(
            object.to_owned(),
            Described { select: fields.iter().map(|f| f.name.clone()).collect(), order_by: order_by.clone(), cursor: cursor.clone() },
        );
        let kind = match obj.get("objectType").and_then(Value::as_str) {
            Some("CUSTOM") => ObjectKind::Custom,
            Some("STANDARD") => ObjectKind::Standard,
            _ => ObjectKind::System,
        };
        Ok(ObjectSchema {
            name: object.to_owned(),
            label: obj.get("label").and_then(Value::as_str).map(str::to_owned),
            kind,
            primary_key: order_by.into_iter().collect(),
            cursor_field: cursor,
            fields,
            relationships,
            vendor_metadata: json!({"objectType": obj.get("objectType"), "keyPrefix": obj.get("keyPrefix")}),
        })
    }

    async fn read_page(&self, req: &ReadRequest) -> Result<Page<Record>, ConnectorError> {
        let object = path_segment(&req.object)?;
        let d = self.described(object).await?;
        let offset = match &req.page {
            None => 0,
            Some(PageToken::Offset(o)) => *o,
            Some(other) => return Err(ConnectorError::Pagination(format!("unexpected page token {other:?}"))),
        };
        let since = match &req.watermark {
            None => None,
            Some(Watermark::Timestamp(t)) => Some(*t),
            Some(other) => return Err(ConnectorError::Config(format!("Gainsight watermark must be a timestamp, got {other:?}"))),
        };
        let limit = req.page_size.clamp(1, READ_MAX_LIMIT);
        let mut body = json!({"select": d.select, "limit": limit, "offset": offset});
        if let Some(o) = &d.order_by {
            let mut order = serde_json::Map::new();
            order.insert(o.clone(), json!("asc"));
            body["orderBy"] = Value::Object(order);
        }
        let v = self.http.send_json(&HttpRequest::post_read(self.http.url(&format!("/v1/data/objects/query/{object}"))?, body)).await?;
        let recs = envelope(&v)?.get("records").and_then(Value::as_array).ok_or_else(|| shape("data.records"))?;
        let mut items = Vec::with_capacity(recs.len());
        for r in recs {
            let modified = d.cursor.as_deref().and_then(|c| r.get(c)).and_then(from_millis);
            if let (Some(s), Some(m)) = (since, modified)
                && m < s
            {
                continue;
            }
            let id = d
                .order_by
                .as_deref()
                .and_then(|k| r.get(k))
                .and_then(id_string)
                .unwrap_or_else(|| axiom_connector_sdk::idempotency::content_hash(r));
            items.push(Record {
                object: object.to_owned(),
                id,
                fields: r.clone(),
                modified_at: modified,
                watermark: modified.map(Watermark::Timestamp),
                deleted: false,
            });
        }
        Ok(Page { items, next: next_offset(offset, u64::from(limit), recs.len()) })
    }
}
