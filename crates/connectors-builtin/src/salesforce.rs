//! Salesforce REST API, read-only.
//!
//! Official documentation used (reviewed 2026-12-31):
//! * Describe Global `GET /services/data/vXX.X/sobjects/` (standard and custom objects).
//!   <https://developer.salesforce.com/docs/atlas.en-us.api_rest.meta/api_rest/resources_describeGlobal.htm>
//! * sObject Describe `GET /services/data/vXX.X/sobjects/{sObject}/describe/`; result fields
//!   per `DescribeSObjectResult` (`fields[]` with `name`, `label`, `type`, `nillable`, `custom`,
//!   `referenceTo`, `relationshipName`; `childRelationships[]` with `childSObject`, `field`,
//!   `relationshipName`; object `custom`, `queryable`).
//!   <https://developer.salesforce.com/docs/atlas.en-us.api_rest.meta/api_rest/resources_sobject_describe.htm>,
//!   <https://developer.salesforce.com/docs/atlas.en-us.api.meta/api/sforce_api_calls_describesobjects_describesobjectresult.htm>
//! * Query `GET /services/data/vXX.X/query?q=` → `totalSize`, `done`, `nextRecordsUrl`,
//!   `records` (up to 2,000 per batch); follow `nextRecordsUrl` without parameters.
//!   <https://developer.salesforce.com/docs/atlas.en-us.api_rest.meta/api_rest/resources_query.htm>,
//!   <https://developer.salesforce.com/docs/atlas.en-us.api_rest.meta/api_rest/dome_query.htm>
//! * sObject Get Updated `…/sobjects/{sObject}/updated/?start=&end=` → `ids`,
//!   `latestDateCovered` (30 days back; uses `SystemModstamp`, else `LastModifiedDate`).
//!   <https://developer.salesforce.com/docs/atlas.en-us.api_rest.meta/api_rest/resources_getupdated.htm>
//! * sObject Get Deleted `…/sobjects/{sObject}/deleted/?start=&end=` → `deletedRecords`
//!   (record id + deletion time), `earliestDateAvailable`, `latestDateCovered` (15 days back).
//!   <https://developer.salesforce.com/docs/atlas.en-us.api_rest.meta/api_rest/resources_getdeleted.htm>
//! * API request limit errors are reported as `REQUEST_LIMIT_EXCEEDED`; pass it in
//!   `HttpClientConfig::quota_markers` (see [`QUOTA_MARKER`]).

use std::collections::HashMap;
use std::sync::Mutex;

use async_trait::async_trait;
use axiom_connector_sdk::connector::{Connector, ObjectRef, ReadRequest, Record};
use axiom_connector_sdk::http::{HttpClient, HttpRequest};
use axiom_connector_sdk::incremental::Watermark;
use axiom_connector_sdk::pagination::{Page, PageToken};
use axiom_connector_sdk::schema::{Cardinality, ObjectKind, ObjectSchema, Relationship};
use axiom_connector_sdk::{ConnectorError, ConnectorManifest};
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use serde_json::{Value, json};

use crate::common::{field, id_string, parse_timestamp, path_segment, shape, str_list};

pub const QUOTA_MARKER: &str = "REQUEST_LIMIT_EXCEEDED";
/// Get Deleted covers at most 15 days back.
pub const DELETED_WINDOW_DAYS: i64 = 15;
/// Page token meaning "the query is done; fetch the deleted-records window next".
const DELETED_TOKEN: &str = "salesforce:deleted";
/// Field types never selected in bulk SOQL reads: binary bodies are fetched per record, and
/// compound fields are already present as their component fields.
const SKIPPED_TYPES: &[&str] = &["base64", "address", "location"];

#[derive(Debug, Clone)]
struct Described {
    select: Vec<String>,
    cursor: Option<String>,
}

#[derive(Debug)]
pub struct SalesforceConnector {
    http: HttpClient,
    manifest: ConnectorManifest,
    api_version: String,
    described: Mutex<HashMap<String, Described>>,
}

fn valid_version(v: &str) -> bool {
    v.strip_prefix('v').and_then(|r| r.split_once('.')).is_some_and(|(a, b)| {
        !a.is_empty() && !b.is_empty() && a.chars().all(|c| c.is_ascii_digit()) && b.chars().all(|c| c.is_ascii_digit())
    })
}

/// SOQL identifiers come from describe; still refuse anything that is not a plain API name.
fn soql_ident(s: &str) -> Result<&str, ConnectorError> {
    let mut c = s.chars();
    let ok = matches!(c.next(), Some(f) if f.is_ascii_alphabetic()) && c.all(|x| x.is_ascii_alphanumeric() || x == '_') && s.len() <= 255;
    if ok { Ok(s) } else { Err(ConnectorError::Config(format!("not a Salesforce API name: {s:?}"))) }
}

/// SOQL dateTime literal (UTC, `Z`).
pub fn soql_datetime(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Secs, true)
}

impl SalesforceConnector {
    /// `api_version` as in the URL, e.g. `v62.0`. The base URL of `http` is the org's instance URL.
    pub fn new(http: HttpClient, api_version: &str) -> Result<Self, ConnectorError> {
        if !valid_version(api_version) {
            return Err(ConnectorError::Config(format!("api_version must look like v62.0, got {api_version:?}")));
        }
        Ok(Self {
            http,
            manifest: crate::manifests::load(crate::manifests::SALESFORCE)?,
            api_version: api_version.to_owned(),
            described: Mutex::new(HashMap::new()),
        })
    }

    fn data_url(&self, rest: &str) -> Result<url::Url, ConnectorError> {
        self.http.url(&format!("/services/data/{}{rest}", self.api_version))
    }

    async fn described(&self, object: &str) -> Result<Described, ConnectorError> {
        if let Some(d) = self.described.lock().unwrap_or_else(|p| p.into_inner()).get(object) {
            return Ok(d.clone());
        }
        self.describe_object(object).await?;
        self.described.lock().unwrap_or_else(|p| p.into_inner()).get(object).cloned().ok_or_else(|| shape("describe cache"))
    }

    fn records(object: &str, v: &Value, cursor: Option<&str>) -> Result<Vec<Record>, ConnectorError> {
        let recs = v.get("records").and_then(Value::as_array).ok_or_else(|| shape("query.records"))?;
        recs.iter()
            .map(|r| {
                let id = r.get("Id").and_then(id_string).ok_or_else(|| shape("record without Id"))?;
                let modified = cursor.and_then(|c| r.get(c)).and_then(parse_timestamp);
                Ok(Record {
                    object: object.to_owned(),
                    id,
                    fields: r.clone(),
                    modified_at: modified,
                    watermark: modified.map(Watermark::Timestamp),
                    deleted: false,
                })
            })
            .collect()
    }

    fn query_next(v: &Value, incremental: bool) -> Option<PageToken> {
        let done = v.get("done").and_then(Value::as_bool).unwrap_or(true);
        match v.get("nextRecordsUrl").and_then(Value::as_str) {
            Some(u) if !done => Some(PageToken::NextUrl(u.to_owned())),
            _ if incremental => Some(PageToken::Cursor(DELETED_TOKEN.into())),
            _ => None,
        }
    }

    /// Ids updated in `[start, end]` (Get Updated; at most 30 days back).
    pub async fn updated_ids(
        &self,
        object: &str,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> Result<(Vec<String>, Option<DateTime<Utc>>), ConnectorError> {
        let object = soql_ident(object)?;
        let req = HttpRequest::get(self.data_url(&format!("/sobjects/{object}/updated/"))?)
            .query("start", soql_datetime(start))
            .query("end", soql_datetime(end));
        let v = self.http.send_json(&req).await?;
        Ok((str_list(v.get("ids")), v.get("latestDateCovered").and_then(parse_timestamp)))
    }

    /// Records deleted in `[start, end]` (Get Deleted; at most 15 days back), as tombstones.
    pub async fn deleted_records(&self, object: &str, start: DateTime<Utc>, end: DateTime<Utc>) -> Result<Vec<Record>, ConnectorError> {
        let object = soql_ident(object)?;
        let req = HttpRequest::get(self.data_url(&format!("/sobjects/{object}/deleted/"))?)
            .query("start", soql_datetime(start))
            .query("end", soql_datetime(end));
        let v = self.http.send_json(&req).await?;
        let arr = v.get("deletedRecords").and_then(Value::as_array).ok_or_else(|| shape("deletedRecords"))?;
        Ok(arr
            .iter()
            .filter_map(|d| {
                let id = d.get("id").and_then(id_string)?;
                let at = d.get("deletedDate").and_then(parse_timestamp);
                Some(Record { object: object.to_owned(), id, fields: d.clone(), modified_at: at, watermark: None, deleted: true })
            })
            .collect())
    }
}

#[async_trait]
impl Connector for SalesforceConnector {
    fn manifest(&self) -> &ConnectorManifest {
        &self.manifest
    }

    async fn discover_objects(&self) -> Result<Vec<ObjectRef>, ConnectorError> {
        let v = self.http.send_json(&HttpRequest::get(self.data_url("/sobjects/")?)).await?;
        let arr = v.get("sobjects").and_then(Value::as_array).ok_or_else(|| shape("sobjects"))?;
        Ok(arr
            .iter()
            .filter(|o| o.get("queryable").and_then(Value::as_bool).unwrap_or(false))
            .filter_map(|o| {
                let name = o.get("name")?.as_str()?.to_owned();
                let custom = o.get("custom").and_then(Value::as_bool).unwrap_or(false);
                Some(ObjectRef {
                    name,
                    label: o.get("label").and_then(Value::as_str).map(str::to_owned),
                    kind: if custom { ObjectKind::Custom } else { ObjectKind::Standard },
                })
            })
            .collect())
    }

    async fn describe_object(&self, object: &str) -> Result<ObjectSchema, ConnectorError> {
        let object = soql_ident(path_segment(object)?)?;
        let v = self.http.send_json(&HttpRequest::get(self.data_url(&format!("/sobjects/{object}/describe/"))?)).await?;
        let raw = v.get("fields").and_then(Value::as_array).ok_or_else(|| shape("describe.fields"))?;
        let mut fields = Vec::with_capacity(raw.len());
        let mut relationships = Vec::new();
        let mut select = Vec::new();
        for f in raw {
            let Some(name) = f.get("name").and_then(Value::as_str) else { continue };
            let t = f.get("type").and_then(Value::as_str).unwrap_or("unknown");
            let refs = str_list(f.get("referenceTo"));
            for target in &refs {
                relationships.push(Relationship {
                    name: f.get("relationshipName").and_then(Value::as_str).map(str::to_owned),
                    from_object: object.to_owned(),
                    from_field: Some(name.to_owned()),
                    to_object: target.clone(),
                    cardinality: Cardinality::ManyToOne,
                });
            }
            if !SKIPPED_TYPES.contains(&t) && soql_ident(name).is_ok() {
                select.push(name.to_owned());
            }
            fields.push(field(
                name,
                f.get("label").and_then(Value::as_str),
                t,
                f.get("nillable").and_then(Value::as_bool).unwrap_or(true),
                f.get("custom").and_then(Value::as_bool).unwrap_or(false),
                refs,
            ));
        }
        for c in v.get("childRelationships").and_then(Value::as_array).into_iter().flatten() {
            if let Some(child) = c.get("childSObject").and_then(Value::as_str) {
                relationships.push(Relationship {
                    name: c.get("relationshipName").and_then(Value::as_str).map(str::to_owned),
                    from_object: object.to_owned(),
                    from_field: c.get("field").and_then(Value::as_str).map(str::to_owned),
                    to_object: child.to_owned(),
                    cardinality: Cardinality::OneToMany,
                });
            }
        }
        let has = |n: &str| fields.iter().any(|f| f.name == n);
        let cursor = if has("SystemModstamp") {
            Some("SystemModstamp".to_owned())
        } else if has("LastModifiedDate") {
            Some("LastModifiedDate".to_owned())
        } else {
            None
        };
        if !select.iter().any(|s| s == "Id") {
            return Err(shape("describe without Id field"));
        }
        self.described.lock().unwrap_or_else(|p| p.into_inner()).insert(object.to_owned(), Described { select, cursor: cursor.clone() });
        let custom = v.get("custom").and_then(Value::as_bool).unwrap_or(false);
        Ok(ObjectSchema {
            name: object.to_owned(),
            label: v.get("label").and_then(Value::as_str).map(str::to_owned),
            kind: if custom { ObjectKind::Custom } else { ObjectKind::Standard },
            primary_key: vec!["Id".into()],
            cursor_field: cursor,
            fields,
            relationships,
            vendor_metadata: json!({"queryable": v.get("queryable"), "custom": v.get("custom")}),
        })
    }

    async fn read_page(&self, req: &ReadRequest) -> Result<Page<Record>, ConnectorError> {
        let object = soql_ident(path_segment(&req.object)?)?;
        let d = self.described(object).await?;
        let since = match &req.watermark {
            Some(Watermark::Timestamp(t)) => Some(*t),
            None => None,
            Some(other) => return Err(ConnectorError::Config(format!("Salesforce watermark must be a timestamp, got {other:?}"))),
        };
        let incremental = since.is_some();
        match &req.page {
            Some(PageToken::NextUrl(u)) => {
                let v = self.http.send_json(&HttpRequest::get(self.http.follow(u)?)).await?;
                Ok(Page { items: Self::records(object, &v, d.cursor.as_deref())?, next: Self::query_next(&v, incremental) })
            }
            Some(PageToken::Cursor(c)) if c == DELETED_TOKEN => {
                let (Some(start), true) = (since, d.cursor.is_some()) else { return Ok(Page::last(vec![])) };
                let now = Utc::now();
                // Older windows are outside Get Deleted's retention: a full reconcile run covers them.
                if now - start > Duration::days(DELETED_WINDOW_DAYS) {
                    return Ok(Page::last(vec![]));
                }
                Ok(Page::last(self.deleted_records(object, start, now).await?))
            }
            Some(other) => Err(ConnectorError::Pagination(format!("unexpected page token {other:?}"))),
            None => {
                let mut soql = format!("SELECT {} FROM {object}", d.select.join(", "));
                if let Some(c) = &d.cursor {
                    if let Some(t) = since {
                        soql.push_str(&format!(" WHERE {c} >= {}", soql_datetime(t)));
                    }
                    soql.push_str(&format!(" ORDER BY {c} ASC"));
                } else if incremental {
                    return Err(ConnectorError::Unsupported(format!(
                        "{object} has no SystemModstamp/LastModifiedDate for incremental reads"
                    )));
                }
                let v = self.http.send_json(&HttpRequest::get(self.data_url("/query")?).query("q", soql)).await?;
                Ok(Page { items: Self::records(object, &v, d.cursor.as_deref())?, next: Self::query_next(&v, incremental) })
            }
        }
    }

    async fn count(&self, object: &str) -> Result<Option<u64>, ConnectorError> {
        let object = soql_ident(object)?;
        let v =
            self.http.send_json(&HttpRequest::get(self.data_url("/query")?).query("q", format!("SELECT COUNT() FROM {object}"))).await?;
        Ok(v.get("totalSize").and_then(Value::as_u64))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_and_versions() {
        assert!(soql_ident("Renewal__c").is_ok());
        assert!(soql_ident("Account; DELETE").is_err());
        assert!(soql_ident("1Bad").is_err());
        assert!(valid_version("v62.0"));
        assert!(!valid_version("62.0") && !valid_version("v62") && !valid_version("v6x.0"));
    }

    #[test]
    fn datetime_literal_is_utc_z() {
        let t = DateTime::parse_from_rfc3339("2026-12-01T10:20:30.999+01:00").unwrap().with_timezone(&Utc);
        assert_eq!(soql_datetime(t), "2026-12-01T09:20:30Z");
    }
}
