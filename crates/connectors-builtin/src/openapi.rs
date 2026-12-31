//! Generic REST connector driven by an OpenAPI 3 document (read-only).
//!
//! The tenant supplies the vendor's own OpenAPI 3.x document (YAML or JSON). Every `GET`
//! operation without path parameters whose `200` response is a JSON array, or an object with
//! an array `results` property, becomes a readable object. Item schemas are resolved through
//! local `$ref`s and `allOf`, so properties, types and nullability come from the document, not
//! from guesses. Pagination follows what the document declares:
//!
//! * a `next` link in the response object (followed only on the configured origin),
//! * otherwise `page` / `page_size` query parameters, stopping on a short or empty page.
//!
//! Specification: OpenAPI 3.0/3.1 <https://spec.openapis.org/oas/v3.1.0>.

use std::collections::BTreeMap;

use async_trait::async_trait;
use axiom_connector_sdk::connector::{Connector, ObjectRef, ReadRequest, Record};
use axiom_connector_sdk::http::{HttpClient, HttpRequest};
use axiom_connector_sdk::idempotency::content_hash;
use axiom_connector_sdk::pagination::{Page, PageToken};
use axiom_connector_sdk::schema::{FieldSchema, ObjectKind, ObjectSchema};
use axiom_connector_sdk::{ConnectorError, ConnectorManifest};
use serde_json::{Map, Value, json};

use crate::common::{field, id_string, shape};

/// How deep `$ref` / `allOf` chains are followed before the document is rejected.
const MAX_REF_DEPTH: usize = 32;

#[derive(Debug, Clone)]
pub struct Resource {
    /// The OpenAPI path, e.g. `/v1/courses`; also the object name.
    pub path: String,
    pub operation_id: Option<String>,
    pub summary: Option<String>,
    /// `Some("results")` for paginated envelopes, `None` for bare arrays.
    pub list_key: Option<String>,
    pub has_next_link: bool,
    pub has_count: bool,
    pub page_param: bool,
    pub page_size_param: bool,
    /// Resolved item schema.
    pub item_schema: Value,
}

#[derive(Debug)]
pub struct OpenApiConnector {
    http: HttpClient,
    manifest: ConnectorManifest,
    doc: Value,
    resources: BTreeMap<String, Resource>,
}

/// Resolve local `$ref`s and merge `allOf` (properties and required lists).
pub fn resolve(doc: &Value, schema: &Value, depth: usize) -> Result<Value, ConnectorError> {
    if depth > MAX_REF_DEPTH {
        return Err(ConnectorError::Config("OpenAPI $ref/allOf nesting too deep".into()));
    }
    if let Some(r) = schema.get("$ref").and_then(Value::as_str) {
        let ptr = r.strip_prefix('#').ok_or_else(|| ConnectorError::Config(format!("only local $ref is supported: {r}")))?;
        let target = doc.pointer(ptr).ok_or_else(|| ConnectorError::Config(format!("unresolvable $ref {r}")))?;
        return resolve(doc, target, depth + 1);
    }
    if let Some(parts) = schema.get("allOf").and_then(Value::as_array) {
        let mut props = Map::new();
        let mut required = Vec::new();
        let mut base = schema.clone();
        if let Some(o) = base.as_object_mut() {
            o.remove("allOf");
        }
        for p in parts {
            let r = resolve(doc, p, depth + 1)?;
            if let Some(m) = r.get("properties").and_then(Value::as_object) {
                props.extend(m.clone());
            }
            if let Some(a) = r.get("required").and_then(Value::as_array) {
                required.extend(a.iter().cloned());
            }
            for k in ["type", "nullable", "description", "format"] {
                if base.get(k).is_none()
                    && let Some(v) = r.get(k)
                {
                    base[k] = v.clone();
                }
            }
        }
        if let Some(m) = schema.get("properties").and_then(Value::as_object) {
            props.extend(m.clone());
        }
        base["properties"] = Value::Object(props);
        base["required"] = Value::Array(required);
        return Ok(base);
    }
    Ok(schema.clone())
}

fn param_names(doc: &Value, op: &Value, path_item: &Value) -> Result<Vec<String>, ConnectorError> {
    let mut out = Vec::new();
    for list in [path_item.get("parameters"), op.get("parameters")].into_iter().flatten() {
        for p in list.as_array().into_iter().flatten() {
            let p = resolve(doc, p, 0)?;
            if p.get("in").and_then(Value::as_str) == Some("query")
                && let Some(n) = p.get("name").and_then(Value::as_str)
            {
                out.push(n.to_owned());
            }
        }
    }
    Ok(out)
}

/// Data type label kept verbatim from the document: `type` plus `format` when present.
fn type_label(s: &Value) -> String {
    let t = match s.get("type") {
        Some(Value::String(t)) => t.clone(),
        Some(Value::Array(ts)) => ts.iter().filter_map(Value::as_str).filter(|t| *t != "null").collect::<Vec<_>>().join("|"),
        _ if s.get("properties").is_some() => "object".into(),
        _ => "any".into(),
    };
    match s.get("format").and_then(Value::as_str) {
        Some(f) => format!("{t}:{f}"),
        None => t,
    }
}

fn nullable(s: &Value) -> bool {
    s.get("nullable").and_then(Value::as_bool).unwrap_or(false)
        || s.get("type").and_then(Value::as_array).is_some_and(|ts| ts.iter().any(|t| t == "null"))
}

impl OpenApiConnector {
    /// `include`: object paths to expose (all eligible paths when `None`). An included path that
    /// is not an eligible list operation is an error, never silently dropped.
    pub fn new(http: HttpClient, manifest: ConnectorManifest, spec: &str, include: Option<&[&str]>) -> Result<Self, ConnectorError> {
        let doc: Value =
            serde_norway::from_str(spec).map_err(|e| ConnectorError::Config(format!("OpenAPI document is not YAML/JSON: {e}")))?;
        let version = doc.get("openapi").and_then(Value::as_str).unwrap_or("");
        if !version.starts_with("3.") {
            return Err(ConnectorError::Config(format!("only OpenAPI 3.x documents are supported (got {version:?})")));
        }
        let paths =
            doc.get("paths").and_then(Value::as_object).ok_or_else(|| ConnectorError::Config("OpenAPI document has no paths".into()))?;
        let mut resources = BTreeMap::new();
        for (path, item) in paths {
            if path.contains('{') || !path.starts_with('/') {
                continue;
            }
            let Some(op) = item.get("get") else { continue };
            let Some(schema) = op.pointer("/responses/200/content/application~1json/schema") else { continue };
            let schema = resolve(&doc, schema, 0)?;
            let (list_key, items, has_next_link, has_count) = if schema.get("type").and_then(Value::as_str) == Some("array") {
                (None, schema.get("items").cloned(), false, false)
            } else if let Some(results) = schema.pointer("/properties/results") {
                let results = resolve(&doc, results, 0)?;
                if results.get("type").and_then(Value::as_str) != Some("array") {
                    continue;
                }
                let props = schema.get("properties");
                (
                    Some("results".to_owned()),
                    results.get("items").cloned(),
                    props.and_then(|p| p.get("next")).is_some(),
                    props.and_then(|p| p.get("count")).is_some(),
                )
            } else {
                continue;
            };
            let Some(items) = items else { continue };
            let item_schema = resolve(&doc, &items, 0)?;
            let params = param_names(&doc, op, item)?;
            resources.insert(
                path.clone(),
                Resource {
                    path: path.clone(),
                    operation_id: op.get("operationId").and_then(Value::as_str).map(str::to_owned),
                    summary: op.get("summary").and_then(Value::as_str).map(str::to_owned),
                    list_key,
                    has_next_link,
                    has_count,
                    page_param: params.iter().any(|p| p == "page"),
                    page_size_param: params.iter().any(|p| p == "page_size"),
                    item_schema,
                },
            );
        }
        if let Some(inc) = include {
            for p in inc {
                if !resources.contains_key(*p) {
                    return Err(ConnectorError::Config(format!("{p} is not a list operation in the OpenAPI document")));
                }
            }
            resources.retain(|k, _| inc.contains(&k.as_str()));
        }
        Ok(Self { http, manifest, doc, resources })
    }

    pub fn resources(&self) -> impl Iterator<Item = &Resource> {
        self.resources.values()
    }

    fn resource(&self, object: &str) -> Result<&Resource, ConnectorError> {
        self.resources.get(object).ok_or_else(|| ConnectorError::Config(format!("unknown object {object}")))
    }

    fn first_page_request(&self, r: &Resource, page: u64, page_size: u32) -> Result<HttpRequest, ConnectorError> {
        let mut req = HttpRequest::get(self.http.url(&r.path)?);
        if r.page_param {
            req = req.query("page", page.to_string());
        }
        if r.page_size_param {
            req = req.query("page_size", page_size.max(1).to_string());
        }
        Ok(req)
    }
}

#[async_trait]
impl Connector for OpenApiConnector {
    fn manifest(&self) -> &ConnectorManifest {
        &self.manifest
    }

    async fn discover_objects(&self) -> Result<Vec<ObjectRef>, ConnectorError> {
        Ok(self
            .resources
            .values()
            .map(|r| ObjectRef { name: r.path.clone(), label: r.summary.clone(), kind: ObjectKind::Standard })
            .collect())
    }

    async fn describe_object(&self, object: &str) -> Result<ObjectSchema, ConnectorError> {
        let r = self.resource(object)?;
        let required: Vec<&str> = r
            .item_schema
            .get("required")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let mut fields: Vec<FieldSchema> = Vec::new();
        if let Some(props) = r.item_schema.get("properties").and_then(Value::as_object) {
            for (name, s) in props {
                // Field types come from the document; a direct $ref is labelled with its target,
                // allOf compositions are resolved.
                let resolved = match s.get("$ref").and_then(Value::as_str) {
                    Some(rf) => json!({"type": format!("ref:{}", rf.rsplit('/').next().unwrap_or(rf))}),
                    None => resolve(&self.doc, s, 0)?,
                };
                let null = nullable(s) || nullable(&resolved) || !required.contains(&name.as_str());
                fields.push(field(name, s.get("description").and_then(Value::as_str), &type_label(&resolved), null, false, vec![]));
            }
        }
        let pk = if fields.iter().any(|f| f.name == "id") { vec!["id".to_owned()] } else { vec![] };
        Ok(ObjectSchema {
            name: r.path.clone(),
            label: r.summary.clone(),
            kind: ObjectKind::Standard,
            primary_key: pk,
            cursor_field: None,
            fields,
            relationships: vec![],
            vendor_metadata: json!({"operationId": r.operation_id, "list_key": r.list_key}),
        })
    }

    async fn read_page(&self, req: &ReadRequest) -> Result<Page<Record>, ConnectorError> {
        let r = self.resource(&req.object)?;
        let (http_req, page_no) = match &req.page {
            None => (self.first_page_request(r, 1, req.page_size)?, 1),
            Some(PageToken::PageNumber(n)) => (self.first_page_request(r, *n, req.page_size)?, *n),
            Some(PageToken::NextUrl(u)) => (HttpRequest::get(self.http.follow(u)?), 0),
            Some(other) => return Err(ConnectorError::Pagination(format!("unexpected page token {other:?}"))),
        };
        let v = self.http.send_json(&http_req).await?;
        let raw = match &r.list_key {
            Some(k) => v.get(k).and_then(Value::as_array).ok_or_else(|| shape("list key missing"))?,
            None => v.as_array().ok_or_else(|| shape("expected a JSON array"))?,
        };
        let items: Vec<Record> = raw
            .iter()
            .map(|item| Record {
                object: r.path.clone(),
                id: item.get("id").and_then(id_string).unwrap_or_else(|| content_hash(item)),
                fields: item.clone(),
                modified_at: None,
                watermark: None,
                deleted: false,
            })
            .collect();
        let next = if r.has_next_link {
            v.get("next").and_then(Value::as_str).filter(|s| !s.is_empty()).map(|s| PageToken::NextUrl(s.to_owned()))
        } else if r.page_param && r.page_size_param && page_no > 0 && !items.is_empty() && items.len() >= req.page_size.max(1) as usize {
            Some(PageToken::PageNumber(page_no + 1))
        } else {
            None
        };
        Ok(Page { items, next })
    }

    async fn count(&self, object: &str) -> Result<Option<u64>, ConnectorError> {
        let r = self.resource(object)?;
        if !r.has_count {
            return Ok(None);
        }
        let v = self.http.send_json(&self.first_page_request(r, 1, 1)?).await?;
        Ok(v.get("count").and_then(Value::as_u64))
    }
}
