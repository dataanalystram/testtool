//! M7b against REAL PostgreSQL 18: reader-scoped records (hidden == missing), append-only rules,
//! runs and findings, principal-bound authors, reader coverage of stored runs, the scheduled
//! read-only discovery runner (baseline, unchanged, drift, outbox events, catalog hand-off),
//! dry-run migration lookups, tenant isolation. Synthetic data only.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axiom_authorization::{Classification, Subject, SubjectKind, default_policy};
use axiom_connector_sdk::connector::{Connector, ObjectRef, ReadRequest, Record};
use axiom_connector_sdk::pagination::Page;
use axiom_connector_sdk::schema::{FieldSchema, ObjectKind, ObjectSchema};
use axiom_connector_sdk::{ConnectorError, ConnectorManifest};
use axiom_evidence::Evidence;
use axiom_ontology::model::{DataType, ObjectType, OntologyDefinition, PropertyDef};
use axiom_ontology::security::SecurityContext;
use axiom_ontology_store_pg::store as ostore;
use axiom_reconcile::engine::{FindingKind, reconcile};
use axiom_reconcile::rule::ReconcileRule;
use axiom_reconcile_store_pg::discovery::{ConnectorProvider, DiscoveryRunner, NewSource, SourceRow};
use axiom_reconcile_store_pg::{discovery, migrations, records, rules, runs};
use axiom_tenancy::{ActorType, BoundPrincipal, TenantContext, TenantId, TenantTx};
use axiom_testkit::TestDb;
use serde_json::{Value, json};
use uuid::Uuid;

const SUITE: &str = "reconcile-pg";
const CONTROLS: &[&str] =
    &["DIRECTIVE-M7-AUTOMATION", "SOC2-CC6.1", "SOC2-CC7.2", "SOC2-CC8.1", "ISO27001-A.5.15", "ISO27001-A.8.2", "OWASP-A01"];

fn record(id: &str, expected: &str, ok: bool, actual: String) {
    Evidence::new(SUITE, id).controls(CONTROLS).expected(expected).outcome(ok, actual.clone());
    assert!(ok, "{id}: expected {expected}; actual {actual}");
}

fn tctx(t: Uuid, actor: &str, kind: ActorType) -> TenantContext {
    TenantContext::new(TenantId::from_uuid(t), actor, kind, "corr-reconcile-pg")
}

async fn as_human(db: &TestDb, t: Uuid, id: &str) -> TenantTx {
    db.tdb.begin_as(&tctx(t, id, ActorType::Human), &BoundPrincipal::new(id, ActorType::Human, false)).await.unwrap()
}

async fn as_service(db: &TestDb, t: Uuid) -> TenantTx {
    db.tdb.begin_as(&tctx(t, "test-svc", ActorType::Service), &BoundPrincipal::new("test-svc", ActorType::Service, false)).await.unwrap()
}

fn prop(name: &str, dt: DataType) -> PropertyDef {
    PropertyDef { api_name: name.into(), display_name: name.into(), data_type: dt, ..PropertyDef::default() }
}

fn ontology() -> OntologyDefinition {
    let mut d = axiom_ontology_store_pg::usecase::definition();
    let t: ObjectType = serde_json::from_value(json!({
        "api_name": "service_contract", "display_name": "Service contract (synthetic)",
        "properties": serde_json::to_value(vec![prop("contract_no", DataType::String), prop("total", DataType::Decimal), prop("currency", DataType::String)]).unwrap()
    }))
    .unwrap();
    d.object_types.push(t);
    d
}

const RULE: &str = r#"{
  "schema": "axiom.reconcile/v1", "id": "contract_totals", "name": "CRM vs billing (synthetic)", "object_type": "service_contract",
  "left": {"source_system": "crm"},
  "right": {"source_system": "billing", "markings": ["finance"], "classification": "confidential"},
  "keys": [{"left": "contract_no", "right": "contract_no", "normalize": "trim_lower"}],
  "compare": [{"left": "total", "right": "total", "how": {"kind": "number", "abs_tolerance": 0.05}},
              {"left": "currency", "right": "currency", "how": {"kind": "text", "case_insensitive": true}}]
}"#;

fn reader(t: Uuid, id: &str, markings: &[&str]) -> SecurityContext {
    let s = Subject {
        tenant_id: t,
        id: id.into(),
        kind: SubjectKind::Human,
        roles: ["ontology_admin".to_string()].into_iter().collect(),
        attributes: BTreeMap::new(),
        clearance: Classification::Confidential,
        mfa: false,
        agent_id: None,
        on_behalf_of: None,
    }
    .with_markings(markings.iter().copied());
    let m = s.markings();
    SecurityContext::new(s, Arc::new(default_policy(t)), m)
}

struct Env {
    db: TestDb,
    t: Uuid,
    ids: BTreeMap<String, Uuid>,
}

async fn ent(tx: &mut TenantTx, src: &str, ext: &str, props: Value, class: &str, marks: &[&str]) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO axiom.entities (object_type_id, classification, markings, properties, external_source, external_id, synthetic)
         VALUES ((SELECT id FROM axiom.object_types WHERE api_name = 'service_contract' ORDER BY version DESC LIMIT 1), $1, $2, $3, $4, $5, true)
         RETURNING id",
    )
    .bind(class)
    .bind(marks.iter().map(|m| m.to_string()).collect::<Vec<_>>())
    .bind(props)
    .bind(src)
    .bind(ext)
    .fetch_one(tx.conn())
    .await
    .unwrap()
}

async fn setup() -> Env {
    let db = TestDb::create().await;
    let t = db.provision_tenant("reconcile").await;
    let mut tx = db.begin(&tctx(t, "seed", ActorType::Service)).await.unwrap();
    let v = ostore::save_draft(tx.conn(), &ontology(), "seed").await.unwrap();
    ostore::publish(tx.conn(), v, "seed").await.unwrap();
    tx.commit().await.unwrap();
    let mut tx = as_service(&db, t).await;
    let mut ids = BTreeMap::new();
    let crm = [("C-001", json!(1000), "EUR"), ("C-002", json!(2500), "EUR"), ("C-003", json!(400), "EUR"), ("C-005", json!(120), "EUR")];
    for (no, total, cur) in crm {
        let id =
            ent(&mut tx, "crm", &format!("crm-{no}"), json!({"contract_no": no, "total": total, "currency": cur}), "internal", &[]).await;
        ids.insert(format!("crm:{no}"), id);
    }
    let billing = [
        ("C-001", json!("1000.00"), "EUR", vec!["finance"]),
        ("C-002", json!(2400), "EUR", vec!["finance", "legal"]),
        ("C-003", json!(400), "USD", vec!["finance"]),
        ("C-007", json!(310), "EUR", vec!["finance"]),
    ];
    for (no, total, cur, marks) in billing {
        let id = ent(
            &mut tx,
            "billing",
            &format!("inv-{no}"),
            json!({"contract_no": no, "total": total, "currency": cur}),
            "confidential",
            &marks,
        )
        .await;
        ids.insert(format!("billing:{no}"), id);
    }
    tx.commit().await.unwrap();
    Env { db, t, ids }
}

fn kinds(o: &axiom_reconcile::engine::Outcome) -> Vec<(String, FindingKind)> {
    o.findings.iter().map(|f| (f.match_key.clone(), f.kind)).collect()
}

#[tokio::test]
async fn rp_001_reader_scoped_records_and_runs() {
    let env = setup().await;
    let rule = ReconcileRule::parse(RULE).unwrap();
    let def = ontology();
    rule.validate(Some(&def)).unwrap();

    // Hidden == missing: a reader without `finance` sees no billing record at all; a reader with
    // `finance` but not `legal` does not see C-002's invoice.
    let mut tx = as_human(&env.db, env.t, "fern").await;
    let none = reader(env.t, "olga", &[]);
    let fin = reader(env.t, "finn", &["finance"]);
    let all = reader(env.t, "fern", &["finance", "legal"]);
    let b_none = records::side(&mut tx, &none, Some(&def), "service_contract", "billing").await.unwrap();
    let b_fin = records::side(&mut tx, &fin, Some(&def), "service_contract", "billing").await.unwrap();
    let b_all = records::side(&mut tx, &all, Some(&def), "service_contract", "billing").await.unwrap();
    let crm = records::side(&mut tx, &all, Some(&def), "service_contract", "crm").await.unwrap();
    record(
        "RP-001-hidden-equals-missing",
        "billing records: 0 without finance, 3 with finance (legal-marked hidden), 4 with finance+legal; crm 4",
        b_none.is_empty() && b_fin.len() == 3 && b_all.len() == 4 && crm.len() == 4,
        format!("{} {} {} {}", b_none.len(), b_fin.len(), b_all.len(), crm.len()),
    );

    // Golden findings for the full reader; the finance-only reader sees C-002 as missing in
    // billing, exactly as if the hidden invoice did not exist.
    let full = reconcile(&rule, &crm, &b_all);
    let partial = reconcile(&rule, &crm, &b_fin);
    record(
        "RP-002-golden-and-partial",
        "full: c-002 mismatch, c-003 mismatch, c-005 missing_in_right, c-007 missing_in_left; finance-only: c-002 missing_in_right",
        kinds(&full)
            == vec![
                ("c-002".to_string(), FindingKind::FieldMismatch),
                ("c-003".to_string(), FindingKind::FieldMismatch),
                ("c-005".to_string(), FindingKind::MissingInRight),
                ("c-007".to_string(), FindingKind::MissingInLeft),
            ]
            && kinds(&partial).first() == Some(&("c-002".to_string(), FindingKind::MissingInRight)),
        format!("{:?} | {:?}", kinds(&full), kinds(&partial)),
    );

    // Store rule + run (append-only, principal-bound).
    let row = rules::create(&mut tx, &rule, "fern").await.unwrap();
    let inputs: Vec<Uuid> = crm.iter().chain(b_all.iter()).map(|r| r.entity_id).collect();
    let run = runs::create(&mut tx, &row, "fern", &full, &inputs).await.unwrap();
    let stored = runs::findings(&mut tx, run.id).await.unwrap();
    tx.commit().await.unwrap();
    let mut tx = as_human(&env.db, env.t, "fern").await;
    let upd = sqlx::query("UPDATE axiom.reconcile_findings SET match_key = 'x' WHERE run_id = $1").bind(run.id).execute(tx.conn()).await;
    let _ = tx.rollback().await;
    let mut tx = as_human(&env.db, env.t, "mallory").await;
    let forged = rules::create(&mut tx, &rule, "fern").await;
    let _ = tx.rollback().await;
    let mut tx = as_service(&env.db, env.t).await;
    let by_service = rules::create(&mut tx, &rule, "test-svc").await;
    let _ = tx.rollback().await;
    record(
        "RP-003-append-only-and-bound-authors",
        "4 findings stored with FACT label and both sides' evidence; UPDATE refused; author must be the bound human (forged / service refused)",
        stored.len() == 4
            && stored.iter().all(|f| f.label == "FACT" && f.markings.contains(&"finance".to_string()))
            && stored[0].evidence.as_array().is_some_and(|e| e.len() == 2)
            && upd.is_err()
            && forged.is_err()
            && by_service.is_err()
            && row.version == 1,
        format!("stored={} upd_err={} forged_err={} svc_err={}", stored.len(), upd.is_err(), forged.is_err(), by_service.is_err()),
    );

    // Reader coverage: the finance-only reader cannot see the legal-marked invoice the run
    // compared, so the run is not shown to them; the full reader covers it.
    let mut tx = as_human(&env.db, env.t, "finn").await;
    let fields: BTreeSet<String> = rule.left_fields().union(&rule.right_fields()).cloned().collect();
    let fin_covers = records::covers(&mut tx, &fin, Some(&def), &run.input_entities, &fields).await.unwrap();
    let all_covers = records::covers(&mut tx, &all, Some(&def), &run.input_entities, &fields).await.unwrap();
    let _ = tx.rollback().await;
    record(
        "RP-004-reader-coverage",
        "a reader missing a compared record does not cover the run; a reader seeing all does",
        !fin_covers && all_covers && run.input_entities.contains(&env.ids["billing:C-002"]),
        format!("fin={fin_covers} all={all_covers}"),
    );

    // Tenant isolation: another tenant sees no rules, runs or records.
    let other = env.db.provision_tenant("reconcile_other").await;
    let mut tx = as_human(&env.db, other, "fern").await;
    let r = rules::list(&mut tx).await.unwrap();
    let rr = runs::get(&mut tx, run.id).await.unwrap();
    let recs = records::side(&mut tx, &reader(other, "fern", &["finance", "legal"]), None, "service_contract", "billing").await.unwrap();
    let _ = tx.rollback().await;
    record(
        "RP-005-tenant-isolation",
        "other tenant: no rules, no run, no records",
        r.is_empty() && rr.is_none() && recs.is_empty(),
        format!("{} {:?} {}", r.len(), rr.is_some(), recs.len()),
    );
}

#[derive(Debug)]
struct Synthetic {
    manifest: ConnectorManifest,
    objects: Mutex<Vec<ObjectSchema>>,
    calls: Mutex<Vec<String>>,
}

#[async_trait]
impl Connector for Synthetic {
    fn manifest(&self) -> &ConnectorManifest {
        &self.manifest
    }
    async fn discover_objects(&self) -> Result<Vec<ObjectRef>, ConnectorError> {
        self.calls.lock().unwrap().push("discover_objects".into());
        Ok(self.objects.lock().unwrap().iter().map(|o| ObjectRef { name: o.name.clone(), label: None, kind: o.kind }).collect())
    }
    async fn describe_object(&self, object: &str) -> Result<ObjectSchema, ConnectorError> {
        self.calls.lock().unwrap().push("describe_object".into());
        self.objects.lock().unwrap().iter().find(|o| o.name == object).cloned().ok_or_else(|| ConnectorError::Unsupported(object.into()))
    }
    async fn read_page(&self, _: &ReadRequest) -> Result<Page<Record>, ConnectorError> {
        self.calls.lock().unwrap().push("read_page".into());
        Err(ConnectorError::Unsupported("never called by discovery".into()))
    }
}

struct Provider(Arc<Synthetic>);

impl ConnectorProvider for Provider {
    fn connector(&self, _: Uuid, _: &SourceRow) -> Option<Arc<dyn Connector>> {
        Some(self.0.clone() as Arc<dyn Connector>)
    }
}

fn obj(name: &str, fields: &[(&str, &str)]) -> ObjectSchema {
    ObjectSchema {
        name: name.into(),
        label: None,
        kind: ObjectKind::Custom,
        primary_key: vec!["Id".into()],
        cursor_field: None,
        fields: fields
            .iter()
            .map(|(n, t)| FieldSchema {
                name: (*n).into(),
                label: None,
                data_type: (*t).into(),
                nullable: true,
                custom: false,
                references: vec![],
            })
            .collect(),
        relationships: vec![],
        vendor_metadata: Value::Null,
    }
}

#[tokio::test]
async fn rp_006_scheduled_read_only_discovery_and_drift() {
    let env = setup().await;
    let manifest = axiom_connector_sdk::manifest::ManifestValidator::new()
        .unwrap()
        .validate_str(include_str!("../../../connectors/manifests/postgres.yaml"))
        .unwrap()
        .manifest;
    let connector_id = manifest.connector.clone();
    let syn = Arc::new(Synthetic {
        manifest,
        objects: Mutex::new(vec![obj("Contract", &[("Id", "id"), ("Number", "string"), ("Amount", "currency")])]),
        calls: Mutex::new(vec![]),
    });
    let mut tx = as_human(&env.db, env.t, "olga").await;
    let src = discovery::create_source(
        &mut tx,
        &NewSource {
            name: "crm".into(),
            connector_id: connector_id.clone(),
            interval_seconds: 300,
            classification: Classification::Internal,
            markings: BTreeSet::new(),
        },
        "olga",
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let mut tx = as_human(&env.db, env.t, "olga").await;
    let ident = sqlx::query("UPDATE axiom.discovery_sources SET markings = '{finance}' WHERE name = 'crm'").execute(tx.conn()).await;
    let _ = tx.rollback().await;
    let runner = DiscoveryRunner::new(env.db.tdb.clone(), Arc::new(Provider(syn.clone())), "discovery-runner");
    let first = runner.tick(env.t, 10).await.unwrap();
    let again = runner.tick(env.t, 10).await.unwrap();
    // Force the next slot and change the schema.
    let mut tx = as_service(&env.db, env.t).await;
    sqlx::query("UPDATE axiom.discovery_sources SET next_due_at = now() - interval '1 second'").execute(tx.conn()).await.unwrap();
    tx.commit().await.unwrap();
    let second = runner.tick(env.t, 10).await.unwrap();
    *syn.objects.lock().unwrap() = vec![
        obj("Contract", &[("Id", "id"), ("Number", "string"), ("Amount", "string"), ("Region", "string")]),
        obj("Invoice", &[("Id", "id")]),
    ];
    let mut tx = as_service(&env.db, env.t).await;
    sqlx::query("UPDATE axiom.discovery_sources SET next_due_at = now() - interval '1 second'").execute(tx.conn()).await.unwrap();
    tx.commit().await.unwrap();
    let third = runner.tick(env.t, 10).await.unwrap();
    let mut tx = as_service(&env.db, env.t).await;
    let drift = discovery::drift_rows(&mut tx, "crm", 10).await.unwrap();
    let events: Vec<(String,)> =
        sqlx::query_as("SELECT event_type FROM axiom.outbox_events WHERE aggregate_type = 'discovery_source' ORDER BY created_at")
            .fetch_all(tx.conn())
            .await
            .unwrap();
    let snaps: i64 = sqlx::query_scalar("SELECT count(*) FROM axiom.discovery_snapshots").fetch_one(tx.conn()).await.unwrap();
    let _ = tx.rollback().await;
    let calls = syn.calls.lock().unwrap().clone();
    record(
        "RP-006-discovery",
        "first run = baseline snapshot; not due again = nothing; same schema = unchanged; changed schema = drift (Contract breaking type change, Invoice added) + outbox events; connector used read-only (no read_page); source labels immutable",
        first.len() == 1
            && first[0].status == "baseline"
            && again.is_empty()
            && second.len() == 1
            && second[0].status == "unchanged"
            && third[0].status == "drift"
            && drift.len() == 2
            && drift.iter().any(|d| d.object == "Contract" && d.breaking && d.change == "object_changed")
            && drift.iter().any(|d| d.object == "Invoice" && !d.breaking && d.change == "object_added")
            && events.iter().filter(|(e,)| e == "connector.schema_discovered").count() == 2
            && events.iter().filter(|(e,)| e == "connector.schema.drift_detected").count() == 2
            && snaps == 2
            && !calls.iter().any(|c| c == "read_page")
            && ident.is_err()
            && src.connector_id == connector_id,
        format!(
            "first={:?} again={} second={:?} third={:?} drift={:?} events={events:?} snaps={snaps} ident_err={}",
            first.iter().map(|r| &r.status).collect::<Vec<_>>(),
            again.len(),
            second.iter().map(|r| &r.status).collect::<Vec<_>>(),
            third.iter().map(|r| &r.status).collect::<Vec<_>>(),
            drift.iter().map(|d| (&d.object, &d.change, d.breaking)).collect::<Vec<_>>(),
            ident.is_err()
        ),
    );
}

#[tokio::test]
async fn rp_007_migration_existing_is_reader_scoped() {
    let env = setup().await;
    let def = ontology();
    let mut tx = as_human(&env.db, env.t, "olga").await;
    let keys: BTreeSet<String> = ["C-001", "C-002", "C-999"].iter().map(|s| s.to_string()).collect();
    let fin =
        migrations::existing(&mut tx, &reader(env.t, "finn", &["finance"]), &def, "service_contract", "contract_no", &keys).await.unwrap();
    let none = migrations::existing(&mut tx, &reader(env.t, "olga", &[]), &def, "service_contract", "contract_no", &keys).await.unwrap();
    let _ = tx.rollback().await;
    // finn sees crm C-001, C-002 and billing C-001 (C-002's invoice is legal-marked); olga sees crm only.
    record(
        "RP-007-migration-existing",
        "existing records for a dry run are those the planner may see (hidden == missing)",
        fin.contains_key("C-001") && fin.contains_key("C-002") && !fin.contains_key("C-999") && none.len() == 2,
        format!("fin={:?} none={:?}", fin.keys().collect::<Vec<_>>(), none.keys().collect::<Vec<_>>()),
    );
}
