//! SYNTHETIC fixture connectors for tests (`test-impls` feature / unit tests only).
//!
//! Each connector serves schemas built from the field names and vendor data types DOCUMENTED by
//! the vendor (see `docs/research/m10/SOURCES.md` and `fixtures/connectors/`), and records with
//! invented values only. They implement the read-only M2 [`Connector`] contract; there is no
//! write path. Records are mutable so tests can simulate changes, deletions and schema drift.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axiom_connector_sdk::connector::{Connector, ObjectRef, ReadRequest, Record};
use axiom_connector_sdk::incremental::Watermark;
use axiom_connector_sdk::manifest::ManifestValidator;
use axiom_connector_sdk::pagination::{Page, PageToken};
use axiom_connector_sdk::schema::{Cardinality, FieldSchema, ObjectKind, ObjectSchema, Relationship};
use axiom_connector_sdk::{ConnectorError, ConnectorManifest};
use chrono::{DateTime, Utc};
use serde_json::Value;

/// A field in a vendor's own terms.
pub fn f(name: &str, data_type: &str, nullable: bool, custom: bool, references: &[&str]) -> FieldSchema {
    FieldSchema {
        name: name.into(),
        label: None,
        data_type: data_type.into(),
        nullable,
        custom,
        references: references.iter().map(|s| s.to_string()).collect(),
    }
}

fn obj(name: &str, kind: ObjectKind, pk: &str, cursor: Option<&str>, fields: Vec<FieldSchema>, rels: Vec<Relationship>) -> ObjectSchema {
    ObjectSchema {
        name: name.into(),
        label: None,
        kind,
        primary_key: vec![pk.into()],
        cursor_field: cursor.map(str::to_string),
        fields,
        relationships: rels,
        vendor_metadata: Value::Null,
    }
}

fn rel(from: &str, field: Option<&str>, to: &str, c: Cardinality, name: Option<&str>) -> Relationship {
    Relationship {
        name: name.map(str::to_string),
        from_object: from.into(),
        from_field: field.map(str::to_string),
        to_object: to.into(),
        cardinality: c,
    }
}

/// Salesforce Account (sObject describe: `id`, `string`, `reference` + `referenceTo`, `picklist`,
/// `currency`, `url`, `datetime`, custom `__c`).
pub fn salesforce_account() -> ObjectSchema {
    obj(
        "Account",
        ObjectKind::Standard,
        "Id",
        Some("SystemModstamp"),
        vec![
            f("Id", "id", false, false, &[]),
            f("Name", "string", false, false, &[]),
            f("ParentId", "reference", true, false, &["Account"]),
            f("Industry", "picklist", true, false, &[]),
            f("AnnualRevenue", "currency", true, false, &[]),
            f("Website", "url", true, false, &[]),
            f("SystemModstamp", "datetime", false, false, &[]),
            f("Synthetic_Tier__c", "picklist", true, true, &[]),
        ],
        vec![
            rel("Account", Some("ParentId"), "Account", Cardinality::ManyToOne, Some("Parent")),
            rel("Account", None, "Contact", Cardinality::OneToMany, Some("Contacts")),
        ],
    )
}

/// A Salesforce custom object (`__c`) with a lookup to Account.
pub fn salesforce_renewal() -> ObjectSchema {
    obj(
        "Synthetic_Renewal__c",
        ObjectKind::Custom,
        "Id",
        Some("SystemModstamp"),
        vec![
            f("Id", "id", false, false, &[]),
            f("Name", "string", false, false, &[]),
            f("Account__c", "reference", true, true, &["Account"]),
            f("Renewal_Date__c", "date", true, true, &[]),
            f("SystemModstamp", "datetime", false, false, &[]),
        ],
        vec![],
    )
}

/// HubSpot companies (properties API: `string`, `number`, `datetime`, `enumeration`; custom =
/// `hubspotDefined` false).
pub fn hubspot_companies() -> ObjectSchema {
    obj(
        "companies",
        ObjectKind::Standard,
        "hs_object_id",
        Some("hs_lastmodifieddate"),
        vec![
            f("hs_object_id", "number", true, false, &[]),
            f("name", "string", true, false, &[]),
            f("domain", "string", true, false, &[]),
            f("industry", "enumeration", true, false, &[]),
            f("hs_lastmodifieddate", "datetime", true, false, &[]),
            f("synthetic_tier", "enumeration", true, true, &[]),
        ],
        vec![],
    )
}

/// A HubSpot custom object (`2-...` objectTypeId) with a described association to companies (`0-2`).
pub fn hubspot_project() -> ObjectSchema {
    obj(
        "2-9000001",
        ObjectKind::Custom,
        "hs_object_id",
        Some("hs_lastmodifieddate"),
        vec![
            f("hs_object_id", "number", true, false, &[]),
            f("project_name", "string", true, true, &[]),
            f("hs_lastmodifieddate", "datetime", true, false, &[]),
        ],
        vec![rel("2-9000001", None, "0-2", Cardinality::Unknown, Some("synthetic_project_to_company"))],
    )
}

/// Gainsight Company (Company API: `Gsid` GSID, String, Currency, Date, Dropdownlist, GSID lookups).
pub fn gainsight_company() -> ObjectSchema {
    obj(
        "Company",
        ObjectKind::Standard,
        "Gsid",
        Some("ModifiedDate"),
        vec![
            f("Gsid", "GSID", false, false, &[]),
            f("Name", "STRING", false, false, &[]),
            f("Industry", "STRING", true, false, &[]),
            f("Arr", "CURRENCY", true, false, &[]),
            f("RenewalDate", "DATE", true, false, &[]),
            f("Stage", "DROPDOWNLIST", true, false, &[]),
            f("Csm", "GSID", true, false, &["gsuser"]),
            f("Parentcompany", "GSID", true, false, &["Company"]),
            f("ModifiedDate", "DATETIME", true, false, &[]),
        ],
        vec![],
    )
}

/// A Gainsight custom object (`__gc` fields) looking up Company.
pub fn gainsight_health() -> ObjectSchema {
    obj(
        "Synthetic_Health__gc",
        ObjectKind::Custom,
        "Gsid",
        Some("ModifiedDate"),
        vec![
            f("Gsid", "GSID", false, false, &[]),
            f("Company_ID__gc", "GSID", true, true, &["Company"]),
            f("Score__gc", "NUMBER", true, true, &[]),
            f("ModifiedDate", "DATETIME", true, false, &[]),
        ],
        vec![],
    )
}

/// PostgreSQL table described from information_schema.columns + pg_constraint (FK -> references).
pub fn postgres_orders() -> ObjectSchema {
    obj(
        "public.orders",
        ObjectKind::Standard,
        "id",
        Some("updated_at"),
        vec![
            f("id", "bigint", false, false, &[]),
            f("account_id", "bigint", true, false, &["public.accounts"]),
            f("amount", "numeric", true, false, &[]),
            f("currency", "text", true, false, &[]),
            f("updated_at", "timestamp with time zone", false, false, &[]),
        ],
        vec![rel("public.orders", Some("account_id"), "public.accounts", Cardinality::ManyToOne, None)],
    )
}

pub fn postgres_accounts() -> ObjectSchema {
    obj(
        "public.accounts",
        ObjectKind::Standard,
        "id",
        Some("updated_at"),
        vec![
            f("id", "bigint", false, false, &[]),
            f("name", "text", false, false, &[]),
            f("domain", "text", true, false, &[]),
            f("updated_at", "timestamp with time zone", false, false, &[]),
        ],
        vec![],
    )
}

/// A generic REST resource resolved from an OpenAPI 3.1 schema (`string`, `number`, `date-time`).
pub fn rest_invoices() -> ObjectSchema {
    obj(
        "invoices",
        ObjectKind::Standard,
        "id",
        Some("updated_at"),
        vec![
            f("id", "string", false, false, &[]),
            f("customer_id", "string", true, false, &[]),
            f("total", "number", true, false, &[]),
            f("updated_at", "string(date-time)", true, false, &[]),
        ],
        vec![],
    )
}

fn manifest(yaml: &str) -> ConnectorManifest {
    ManifestValidator::new().and_then(|v| v.validate_str(yaml)).map(|m| m.manifest).expect("bundled manifest validates")
}

/// A failure the next `read_page` returns (recovery and rate-limit tests).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailMode {
    Transport,
    /// `RateLimited` with a vendor `Retry-After` of this many seconds.
    RateLimited(u64),
}

/// A synthetic connector with mutable schemas and records.
#[derive(Debug)]
pub struct FixtureConnector {
    manifest: ConnectorManifest,
    pub objects: Mutex<Vec<ObjectSchema>>,
    pub records: Mutex<BTreeMap<String, Vec<Record>>>,
    pub calls: Mutex<Vec<String>>,
    pub fail_reads: Mutex<VecDeque<FailMode>>,
}

impl FixtureConnector {
    pub fn new(manifest: ConnectorManifest, objects: Vec<ObjectSchema>) -> Self {
        Self {
            manifest,
            objects: Mutex::new(objects),
            records: Mutex::new(BTreeMap::new()),
            calls: Mutex::new(Vec::new()),
            fail_reads: Mutex::new(VecDeque::new()),
        }
    }

    /// Make the next `read_page` call fail.
    pub fn fail_next_read(&self, f: FailMode) {
        Self::lock(&self.fail_reads).push_back(f);
    }

    pub fn salesforce() -> Self {
        Self::new(manifest(include_str!("../../../connectors/manifests/salesforce.yaml")), vec![salesforce_account(), salesforce_renewal()])
    }
    pub fn hubspot() -> Self {
        Self::new(manifest(include_str!("../../../connectors/manifests/hubspot.yaml")), vec![hubspot_companies(), hubspot_project()])
    }
    pub fn gainsight() -> Self {
        Self::new(manifest(include_str!("../../../connectors/manifests/gainsight.yaml")), vec![gainsight_company(), gainsight_health()])
    }
    pub fn postgres() -> Self {
        Self::new(manifest(include_str!("../../../connectors/manifests/postgres.yaml")), vec![postgres_accounts(), postgres_orders()])
    }
    pub fn rest() -> Self {
        Self::new(manifest(include_str!("../../../connectors/manifests/openapi.yaml")), vec![rest_invoices()])
    }

    fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
        m.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Replace (or add) one object's schema (simulates vendor schema drift).
    pub fn set_object(&self, o: ObjectSchema) {
        let mut objs = Self::lock(&self.objects);
        objs.retain(|x| x.name != o.name);
        objs.push(o);
    }

    pub fn remove_object(&self, name: &str) {
        Self::lock(&self.objects).retain(|x| x.name != name);
    }

    /// Upsert a record by id (modified_at drives incremental reads).
    pub fn put(&self, object: &str, id: &str, fields: Value, modified_at: DateTime<Utc>) {
        let mut all = Self::lock(&self.records);
        let list = all.entry(object.to_string()).or_default();
        list.retain(|r| r.id != id);
        list.push(Record {
            object: object.into(),
            id: id.into(),
            fields,
            modified_at: Some(modified_at),
            watermark: Some(Watermark::Timestamp(modified_at)),
            deleted: false,
        });
    }

    /// Mark a record deleted at the vendor (a tombstone, as Salesforce getDeleted / HubSpot archived report).
    pub fn delete(&self, object: &str, id: &str, at: DateTime<Utc>) {
        let mut all = Self::lock(&self.records);
        if let Some(r) = all.get_mut(object).and_then(|l| l.iter_mut().find(|r| r.id == id)) {
            r.deleted = true;
            r.modified_at = Some(at);
            r.watermark = Some(Watermark::Timestamp(at));
        }
    }

    pub fn call_log(&self) -> Vec<String> {
        Self::lock(&self.calls).clone()
    }
}

#[async_trait]
impl Connector for FixtureConnector {
    fn manifest(&self) -> &ConnectorManifest {
        &self.manifest
    }

    async fn discover_objects(&self) -> Result<Vec<ObjectRef>, ConnectorError> {
        Self::lock(&self.calls).push("discover_objects".into());
        Ok(Self::lock(&self.objects).iter().map(|o| ObjectRef { name: o.name.clone(), label: o.label.clone(), kind: o.kind }).collect())
    }

    async fn describe_object(&self, object: &str) -> Result<ObjectSchema, ConnectorError> {
        Self::lock(&self.calls).push(format!("describe_object:{object}"));
        Self::lock(&self.objects)
            .iter()
            .find(|o| o.name == object)
            .cloned()
            .ok_or_else(|| ConnectorError::Unsupported(format!("no object {object}")))
    }

    async fn read_page(&self, req: &ReadRequest) -> Result<Page<Record>, ConnectorError> {
        Self::lock(&self.calls).push(format!("read_page:{}", req.object));
        let fail = Self::lock(&self.fail_reads).pop_front();
        match fail {
            Some(FailMode::Transport) => return Err(ConnectorError::Transport("synthetic connection reset".into())),
            Some(FailMode::RateLimited(s)) => return Err(ConnectorError::RateLimited { retry_after: Some(Duration::from_secs(s)) }),
            None => {}
        }
        let mut rows: Vec<Record> = Self::lock(&self.records).get(&req.object).cloned().unwrap_or_default();
        if let Some(Watermark::Timestamp(since)) = &req.watermark {
            rows.retain(|r| r.modified_at.is_some_and(|m| m >= *since));
        }
        rows.sort_by(|a, b| a.modified_at.cmp(&b.modified_at).then_with(|| a.id.cmp(&b.id)));
        let offset = match &req.page {
            Some(PageToken::Offset(o)) => usize::try_from(*o).unwrap_or(usize::MAX),
            None => 0,
            Some(other) => return Err(ConnectorError::Pagination(format!("unexpected token {other:?}"))),
        };
        let size = usize::try_from(req.page_size.max(1)).unwrap_or(100);
        let items: Vec<Record> = rows.iter().skip(offset).take(size).cloned().collect();
        let next = if offset + items.len() < rows.len() { Some(PageToken::Offset((offset + items.len()) as u64)) } else { None };
        Ok(Page { items, next })
    }

    async fn count(&self, object: &str) -> Result<Option<u64>, ConnectorError> {
        let n = Self::lock(&self.records).get(object).map(|l| l.iter().filter(|r| !r.deleted).count()).unwrap_or(0);
        Ok(Some(n as u64))
    }
}

/// Every representative system with whether it exposes a custom object.
pub fn all_connectors() -> Vec<(Arc<FixtureConnector>, bool)> {
    vec![
        (Arc::new(FixtureConnector::salesforce()), true),
        (Arc::new(FixtureConnector::hubspot()), true),
        (Arc::new(FixtureConnector::gainsight()), true),
        (Arc::new(FixtureConnector::postgres()), false),
        (Arc::new(FixtureConnector::rest()), false),
    ]
}
