//! M7b against REAL PostgreSQL 18: reader-scoped records (hidden == missing), append-only rules,
//! runs and findings, principal-bound authors, reader coverage of stored runs, the scheduled
//! read-only discovery runner (baseline, unchanged, drift, outbox events, catalog hand-off),
//! dry-run migration lookups, tenant isolation. Synthetic data only.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axiom_agents::definition::HumanSnapshot;
use axiom_authorization::{Classification, Enforcer, Subject, SubjectKind, default_policy};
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
use axiom_reconcile_store_pg::discovery::{ConnectionLabels, ConnectorProvider, DiscoveryRunner, NewSource, SourceRow};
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
    let other = env.db.provision_tenant("reconcileother").await;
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

struct Provider {
    syn: Arc<Synthetic>,
    floors: Mutex<BTreeMap<String, ConnectionLabels>>,
}

impl Provider {
    fn new(syn: Arc<Synthetic>) -> Self {
        Self { syn, floors: Mutex::new(BTreeMap::new()) }
    }
    fn floor(&self, source: &str, class: Classification, markings: &[&str]) {
        self.floors
            .lock()
            .unwrap()
            .insert(source.into(), ConnectionLabels { classification: class, markings: markings.iter().map(|m| m.to_string()).collect() });
    }
}

impl ConnectorProvider for Provider {
    fn connector(&self, _: Uuid, _: &SourceRow) -> Option<Arc<dyn Connector>> {
        Some(self.syn.clone() as Arc<dyn Connector>)
    }
    fn labels(&self, _: Uuid, s: &SourceRow) -> Option<ConnectionLabels> {
        Some(
            self.floors
                .lock()
                .unwrap()
                .get(&s.name)
                .cloned()
                .unwrap_or(ConnectionLabels { classification: Classification::Public, markings: BTreeSet::new() }),
        )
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
            catalog: None,
        },
        "olga",
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let mut tx = as_human(&env.db, env.t, "olga").await;
    let ident = sqlx::query("UPDATE axiom.discovery_sources SET markings = '{finance}' WHERE name = 'crm'").execute(tx.conn()).await;
    let _ = tx.rollback().await;
    let runner = DiscoveryRunner::new(env.db.tdb.clone(), Arc::new(Provider::new(syn.clone())), "discovery-runner");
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
    let events: Vec<(String,)> = sqlx::query_as(
        "SELECT event_type FROM axiom.outbox_events WHERE aggregate_type IN ('discovery_snapshot', 'discovery_drift') ORDER BY created_at",
    )
    .fetch_all(tx.conn())
    .await
    .unwrap();
    let snaps: i64 = sqlx::query_scalar("SELECT count(*) FROM axiom.discovery_snapshots").fetch_one(tx.conn()).await.unwrap();
    let _ = tx.rollback().await;
    let calls = syn.calls.lock().unwrap().clone();
    record(
        "RP-006-discovery",
        "first run = baseline snapshot; not due again = nothing; same schema = unchanged; changed schema = drift (Contract breaking type change, Invoice added) + outbox events (an unlinked source publishes reference-only snapshot events, never the catalog's); connector used read-only (no read_page); source labels immutable",
        first.len() == 1
            && first[0].status == "baseline"
            && again.is_empty()
            && second.len() == 1
            && second[0].status == "unchanged"
            && third[0].status == "drift"
            && drift.len() == 2
            && drift.iter().any(|d| d.object == "Contract" && d.breaking && d.change == "object_changed")
            && drift.iter().any(|d| d.object == "Invoice" && !d.breaking && d.change == "object_added")
            && events.iter().filter(|(e,)| e == "discovery.snapshot_recorded").count() == 2
            && !events.iter().any(|(e,)| e == "connector.schema_discovered")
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
        "existing records for a dry run are those the planner may see (hidden == missing); two visible records sharing a key are reported (also_matching), never silently picked",
        fin.contains_key("C-001")
            && fin.contains_key("C-002")
            && !fin.contains_key("C-999")
            && none.len() == 2
            && fin["C-001"].also_matching == 1
            && fin["C-002"].also_matching == 0
            && none["C-001"].also_matching == 0
            && fin["C-001"].classification >= Classification::Internal,
        format!("fin={:?} none={:?}", fin.keys().collect::<Vec<_>>(), none.keys().collect::<Vec<_>>()),
    );
}

/// A raw INSERT of a rule version as the bound principal (bypasses the store helpers).
async fn raw_version(tx: &mut TenantTx, rule: &ReconcileRule, version: i32, author: &str) -> Result<(), sqlx::Error> {
    let def = serde_json::to_value(rule).unwrap();
    sqlx::query(
        "INSERT INTO axiom.reconcile_rules (rule_id, version, definition, definition_sha256, object_type, classification, markings, created_by)
         VALUES ($1, $2, $3, $4, 'service_contract', 'confidential', '{finance}', $5)",
    )
    .bind(&rule.id)
    .bind(version)
    .bind(&def)
    .bind("0".repeat(64))
    .bind(author)
    .execute(tx.conn())
    .await
    .map(|_| ())
}

fn code(r: &Result<(), sqlx::Error>) -> String {
    match r {
        Ok(()) => "ok".into(),
        Err(e) => e.as_database_error().and_then(|d| d.code()).map(|c| c.to_string()).unwrap_or_else(|| "other".into()),
    }
}

#[tokio::test]
async fn rp_008_rule_versions_only_from_the_latest_author_or_a_granted_editor() {
    let env = setup().await;
    let rule = ReconcileRule::parse(RULE).unwrap();
    let mut tx = as_human(&env.db, env.t, "fern").await;
    let v1 = rules::create(&mut tx, &rule, "fern").await.unwrap();
    tx.commit().await.unwrap();

    // A second author (who may not even see the rule) cannot add a version, through the store or
    // raw SQL, and cannot re-take the id with a "first" version.
    let mut tx = as_human(&env.db, env.t, "finn").await;
    let store_v2 = rules::create_version(&mut tx, &rule, "finn").await;
    let _ = tx.rollback().await;
    let mut tx = as_human(&env.db, env.t, "finn").await;
    let raw_v2 = raw_version(&mut tx, &rule, 2, "finn").await;
    let _ = tx.rollback().await;
    let mut tx = as_human(&env.db, env.t, "finn").await;
    let raw_v1 = raw_version(&mut tx, &rule, 1, "finn").await;
    let _ = tx.rollback().await;
    let mut tx = as_human(&env.db, env.t, "finn").await;
    let store_v1 = rules::create(&mut tx, &rule, "finn").await;
    let _ = tx.rollback().await;
    let mut tx = as_human(&env.db, env.t, "fern").await;
    let gap = raw_version(&mut tx, &rule, 5, "fern").await;
    let _ = tx.rollback().await;
    let mut tx = as_human(&env.db, env.t, "finn").await;
    let self_grant = rules::grant_editor(&mut tx, &rule.id, 1, "finn2", "finn").await;
    let _ = tx.rollback().await;
    record(
        "RP-008a-no-takeover",
        "a non-author's version 2 is refused (store Forbidden, raw SQL 42501); a 'first' version of a taken id is a unique violation (23505 / Conflict); a version gap is refused; a non-author cannot grant edits",
        matches!(store_v2, Err(axiom_reconcile_store_pg::StoreError::Forbidden(_)))
            && code(&raw_v2) == "42501"
            && code(&raw_v1) == "23505"
            && matches!(store_v1, Err(axiom_reconcile_store_pg::StoreError::Conflict(_)))
            && code(&gap) == "42501"
            && self_grant.is_err()
            && v1.version == 1,
        format!(
            "store_v2={store_v2:?} raw_v2={} raw_v1={} store_v1={store_v1:?} gap={} grant={self_grant:?}",
            code(&raw_v2),
            code(&raw_v1),
            code(&gap)
        ),
    );

    // The author adds v2 and grants finn edits on v2; finn adds v3; the grant on v2 has lapsed for
    // anyone else, and fern (no longer the latest author, no grant on v3) is refused.
    let mut tx = as_human(&env.db, env.t, "fern").await;
    let v2 = rules::create_version(&mut tx, &rule, "fern").await.unwrap();
    rules::grant_editor(&mut tx, &rule.id, 2, "finn", "fern").await.unwrap();
    tx.commit().await.unwrap();
    let mut tx = as_human(&env.db, env.t, "finn").await;
    let v3 = rules::create_version(&mut tx, &rule, "finn").await.unwrap();
    tx.commit().await.unwrap();
    let mut tx = as_human(&env.db, env.t, "fern").await;
    let fern_v4 = rules::create_version(&mut tx, &rule, "fern").await;
    let _ = tx.rollback().await;
    let mut tx = as_human(&env.db, env.t, "fern").await;
    let stale_grant = rules::grant_editor(&mut tx, &rule.id, 2, "olga", "fern").await;
    let _ = tx.rollback().await;
    record(
        "RP-008b-author-and-granted-editor",
        "v2 by the author; v3 by the editor the author granted on v2; then the former author is refused v4 and a grant on a superseded version is refused",
        v2.version == 2
            && v3.version == 3
            && v3.created_by == "finn"
            && matches!(fern_v4, Err(axiom_reconcile_store_pg::StoreError::Forbidden(_)))
            && stale_grant.is_err(),
        format!("v2={} v3={} fern_v4={fern_v4:?} stale={stale_grant:?}", v2.version, v3.version),
    );
}

async fn catalog_source(env: &Env, name: &str, connector: &str, class: Classification) -> Uuid {
    let mut tx = as_service(&env.db, env.t).await;
    let id = axiom_catalog_store_pg::assets::create_source(
        tx.conn(),
        &axiom_catalog::model::NewSource {
            name: name.into(),
            source_system: "postgres".into(),
            description: None,
            connector_id: Some(connector.into()),
            classification: class,
        },
        "seed-svc",
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    id
}

fn steward() -> HumanSnapshot {
    HumanSnapshot {
        id: "stella".into(),
        roles: ["steward".to_string()].into_iter().collect(),
        clearance: Classification::Confidential,
        markings: BTreeSet::new(),
        groups: BTreeSet::new(),
    }
}

fn enforcer(t: Uuid, with_steward: bool) -> Enforcer {
    let e = Enforcer::new();
    let mut p = default_policy(t);
    if with_steward {
        p.roles.extend(axiom_catalog::policy::steward_grants("steward"));
    }
    e.bootstrap_policy(p).unwrap();
    e
}

fn new_source(name: &str, connector: &str, class: Classification, catalog: Option<(Uuid, HumanSnapshot)>) -> NewSource {
    NewSource {
        name: name.into(),
        connector_id: connector.into(),
        interval_seconds: 300,
        classification: class,
        markings: BTreeSet::new(),
        catalog,
    }
}

async fn assets_of(env: &Env, source: Uuid) -> i64 {
    let mut tx = as_service(&env.db, env.t).await;
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM axiom.catalog_assets WHERE source_id = $1")
        .bind(source)
        .fetch_one(tx.conn())
        .await
        .unwrap();
    let _ = tx.rollback().await;
    n
}

async fn due_now(env: &Env) {
    let mut tx = as_service(&env.db, env.t).await;
    sqlx::query("UPDATE axiom.discovery_sources SET next_due_at = now() - interval '1 second'").execute(tx.conn()).await.unwrap();
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn rp_009_catalog_link_is_explicit_and_labels_have_a_floor() {
    let env = setup().await;
    let manifest = axiom_connector_sdk::manifest::ManifestValidator::new()
        .unwrap()
        .validate_str(include_str!("../../../connectors/manifests/postgres.yaml"))
        .unwrap()
        .manifest;
    let pg = manifest.connector.clone();
    let syn = Arc::new(Synthetic {
        manifest,
        objects: Mutex::new(vec![obj("Contract", &[("Id", "id"), ("Number", "string")])]),
        calls: Mutex::new(vec![]),
    });
    // A catalog source of ANOTHER connector, and one of this connector.
    let foreign = catalog_source(&env, "finance_wh", "other_connector", Classification::Confidential).await;
    let own = catalog_source(&env, "pg_cat", &pg, Classification::Internal).await;

    // Name collision: a discovery source named after the foreign catalog source, not linked.
    let mut tx = as_human(&env.db, env.t, "olga").await;
    discovery::create_source(&mut tx, &new_source("finance_wh", &pg, Classification::Internal, None), "olga").await.unwrap();
    tx.commit().await.unwrap();
    // Linking to the foreign connector's catalog source, or below its labels, is refused by the DB.
    let mut tx = as_human(&env.db, env.t, "olga").await;
    let foreign_link =
        discovery::create_source(&mut tx, &new_source("steal", &pg, Classification::Confidential, Some((foreign, steward()))), "olga")
            .await;
    let _ = tx.rollback().await;
    let mut tx = as_human(&env.db, env.t, "olga").await;
    let restricted_cat = catalog_source(&env, "pg_secret", &pg, Classification::Confidential).await;
    let low_link = discovery::create_source(
        &mut tx,
        &new_source("downgrade", &pg, Classification::Internal, Some((restricted_cat, steward()))),
        "olga",
    )
    .await;
    let _ = tx.rollback().await;
    // A proper link, and a source labelled below its connection.
    let mut tx = as_human(&env.db, env.t, "olga").await;
    discovery::create_source(&mut tx, &new_source("pg_disc", &pg, Classification::Internal, Some((own, steward()))), "olga").await.unwrap();
    discovery::create_source(&mut tx, &new_source("low_labels", &pg, Classification::Internal, None), "olga").await.unwrap();
    tx.commit().await.unwrap();
    let mut tx = as_human(&env.db, env.t, "olga").await;
    let relink = sqlx::query("UPDATE axiom.discovery_sources SET catalog_source_id = $1 WHERE name = 'finance_wh'")
        .bind(foreign)
        .execute(tx.conn())
        .await;
    let _ = tx.rollback().await;

    let provider = Provider::new(syn.clone());
    provider.floor("low_labels", Classification::Confidential, &["finance"]);
    let runner = DiscoveryRunner::new(env.db.tdb.clone(), Arc::new(provider), "discovery-runner").with_enforcer(enforcer(env.t, true));
    let first = runner.tick(env.t, 10).await.unwrap();
    let by = |n: &str| first.iter().find(|r| r.source == n).cloned().unwrap();
    let mut tx = as_service(&env.db, env.t).await;
    let schema_events: i64 =
        sqlx::query_scalar("SELECT count(*) FROM axiom.outbox_events WHERE event_type = 'connector.schema_discovered'")
            .fetch_one(tx.conn())
            .await
            .unwrap();
    let low_snaps: i64 = sqlx::query_scalar("SELECT count(*) FROM axiom.discovery_snapshots WHERE source_name = 'low_labels'")
        .fetch_one(tx.conn())
        .await
        .unwrap();
    let labelled: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM axiom.outbox_events WHERE aggregate_type = 'discovery_snapshot' AND payload ? 'classification' AND payload ? 'markings'",
    )
    .fetch_one(tx.conn())
    .await
    .unwrap();
    let _ = tx.rollback().await;
    let (foreign_assets, own_assets) = (assets_of(&env, foreign).await, assets_of(&env, own).await);
    record(
        "RP-009a-name-collision-and-label-floor",
        "a same-named unlinked source never reaches the foreign catalog source (0 assets, no schema event for it); links to another connector or below the catalog labels are refused (42501); the link is immutable; the linked source ingests into its own catalog source; a source labelled below its connection is refused before any snapshot; snapshot events carry labels",
        by("finance_wh").status == "baseline"
            && by("finance_wh").catalog.is_none()
            && foreign_assets == 0
            && matches!(foreign_link, Err(axiom_reconcile_store_pg::StoreError::Forbidden(_)))
            && matches!(low_link, Err(axiom_reconcile_store_pg::StoreError::Forbidden(_)))
            && relink.is_err()
            && by("pg_disc").catalog.is_some()
            && by("pg_disc").catalog_refused.is_none()
            && own_assets > 0
            && schema_events == 1
            && by("low_labels").status.contains("labelled below its connection")
            && low_snaps == 0
            && labelled >= 2,
        format!(
            "first={:?} foreign_assets={foreign_assets} own_assets={own_assets} foreign_link={foreign_link:?} low_link={low_link:?} relink_err={} schema_events={schema_events} low_snaps={low_snaps} labelled={labelled}",
            first.iter().map(|r| (&r.source, &r.status, r.catalog.is_some(), &r.catalog_refused)).collect::<Vec<_>>(),
            relink.is_err()
        ),
    );

    // Re-checked every run: under a policy where the linker may no longer update the catalog
    // source, the next change is snapshotted but never ingested.
    *syn.objects.lock().unwrap() = vec![obj("Contract", &[("Id", "id"), ("Number", "string")]), obj("Invoice", &[("Id", "id")])];
    due_now(&env).await;
    let no_rights = DiscoveryRunner::new(env.db.tdb.clone(), Arc::new(Provider::new(syn.clone())), "discovery-runner")
        .with_enforcer(enforcer(env.t, false));
    let second = no_rights.tick(env.t, 10).await.unwrap();
    let pg2 = second.iter().find(|r| r.source == "pg_disc").cloned().unwrap();
    let after = assets_of(&env, own).await;
    record(
        "RP-009b-link-rechecked-each-run",
        "without catalog update rights for the linker: drift recorded, catalog untouched, refusal reported",
        pg2.status == "drift"
            && pg2.catalog.is_none()
            && pg2.catalog_refused.as_deref().is_some_and(|w| w.contains("no longer update"))
            && after == own_assets,
        format!("{pg2:?} assets {own_assets}->{after}"),
    );
}

/// M0.5: a linked source stops ingesting into the catalog as soon as its linker is offboarded
/// (M0.4 principal lifecycle); drift is still recorded.
#[tokio::test]
async fn rp_010_offboarded_linker_stops_catalog_ingest() {
    use axiom_authorization::principals::{PRINCIPAL_ADMIN_CAPABILITY, PrincipalStatus, set_status};
    let env = setup().await;
    let manifest = axiom_connector_sdk::manifest::ManifestValidator::new()
        .unwrap()
        .validate_str(include_str!("../../../connectors/manifests/postgres.yaml"))
        .unwrap()
        .manifest;
    let pg = manifest.connector.clone();
    let syn = Arc::new(Synthetic {
        manifest,
        objects: Mutex::new(vec![obj("Contract", &[("Id", "id"), ("Number", "string")])]),
        calls: Mutex::new(vec![]),
    });
    let own = catalog_source(&env, "pg_cat_m05", &pg, Classification::Internal).await;
    let mut tx = as_human(&env.db, env.t, "olga").await;
    discovery::create_source(&mut tx, &new_source("pg_m05", &pg, Classification::Internal, Some((own, steward()))), "olga")
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let runner = DiscoveryRunner::new(env.db.tdb.clone(), Arc::new(Provider::new(syn.clone())), "discovery-runner")
        .with_enforcer(enforcer(env.t, true));
    let first = runner.tick(env.t, 10).await.unwrap();
    let f = first.iter().find(|r| r.source == "pg_m05").cloned().unwrap();
    let before = assets_of(&env, own).await;

    // An MFA administrator offboards the linker.
    let admin = BoundPrincipal::new("ada", ActorType::Human, true).with_capability(PRINCIPAL_ADMIN_CAPABILITY);
    let mut tx = env.db.tdb.begin_as(&tctx(env.t, "ada", ActorType::Human), &admin).await.unwrap();
    set_status(&mut tx, "stella", PrincipalStatus::Offboarded, "synthetic offboarding").await.unwrap();
    tx.commit().await.unwrap();

    *syn.objects.lock().unwrap() = vec![obj("Contract", &[("Id", "id"), ("Number", "string")]), obj("Invoice", &[("Id", "id")])];
    due_now(&env).await;
    let second = runner.tick(env.t, 10).await.unwrap();
    let s = second.iter().find(|r| r.source == "pg_m05").cloned().unwrap();
    let after = assets_of(&env, own).await;
    record(
        "RP-010-offboarded-linker-stops-catalog-ingest",
        "while the linker is active the source ingests; after the linker is offboarded the next change is recorded as drift but the catalog is untouched and the refusal names the principal status",
        f.catalog.is_some()
            && before > 0
            && s.status == "drift"
            && s.catalog.is_none()
            && s.catalog_refused.as_deref().is_some_and(|w| w.contains("disabled or offboarded"))
            && after == before,
        format!("first={f:?} second={s:?} assets {before}->{after}"),
    );
}
