//! M10 against REAL PostgreSQL 18: three representative systems (Salesforce, HubSpot, Gainsight
//! fixture connectors in documented shapes, synthetic values) discovered, auto-mapped by
//! suggestion into ONE common ontology type, approved by a steward (SoD), synced with field-level
//! provenance; updates, deletions (soft delete, lineage kept), idempotent re-runs,
//! reconciliation, resumable recovery after failures and rate limits, drift blocking until
//! re-approval, identity links with a review queue, relationship proposals, forced RLS tenant
//! isolation, database guards, credential references and hostile metadata.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::sync::Arc;

use axiom_cloud::{SecretProvider, SecretValue};
use axiom_cloud_local::MemorySecretStore;
use axiom_connector_sdk::connector::Connector;
use axiom_connector_sdk::schema::FieldSchema;
use axiom_dataintel::contract_shim::Decimal;
use axiom_dataintel::dq::DqThresholds;
use axiom_dataintel::fixtures::{self, FailMode, FixtureConnector};
use axiom_dataintel::identity::{DeterministicKey, FuzzyRule, MatchConfig, Normalizer};
use axiom_dataintel::mapping::MappingSpec;
use axiom_dataintel::suggest::suggest;
use axiom_dataintel::workflow::{Actor, MappingAction, MappingStatus};
use axiom_dataintel_store_pg::sync::{PageOutcome, SyncOptions, sync_all, sync_page};
use axiom_dataintel_store_pg::{StoreError, discovery, identity, mappings, quality};
use axiom_evidence::Evidence;
use axiom_ontology::model::{DataType, ObjectType, OntologyDefinition, PropertyDef};
use axiom_ontology_store_pg::store as ostore;
use axiom_tenancy::{ActorType, BoundPrincipal, TenantContext, TenantId, TenantTx};
use axiom_testkit::TestDb;
use chrono::{DateTime, Duration, TimeZone, Utc};
use serde_json::{Value, json};
use uuid::Uuid;

const SUITE: &str = "dataintel-pg";
const CONTROLS: &[&str] =
    &["DIRECTIVE-M10-DATA-INTEL", "SOC2-CC6.1", "SOC2-CC7.2", "SOC2-CC8.1", "ISO27001-A.5.15", "ISO27001-A.8.2", "OWASP-A01", "OWASP-A03"];
const CONN: &str = "prod";
const OPTS: SyncOptions = SyncOptions { page_size: 100, synthetic: true };

fn record(id: &str, expected: &str, ok: bool, actual: String) {
    Evidence::new(SUITE, id).controls(CONTROLS).expected(expected).outcome(ok, actual.clone());
    assert!(ok, "{id}: expected {expected}; actual {actual}");
}

fn tctx(t: Uuid, actor: &str, kind: ActorType) -> TenantContext {
    TenantContext::new(TenantId::from_uuid(t), actor, kind, "corr-dataintel-pg")
}

async fn as_(db: &TestDb, t: Uuid, id: &str, kind: ActorType, mfa: bool) -> TenantTx {
    db.tdb.begin_as(&tctx(t, id, kind), &BoundPrincipal::new(id, kind, mfa)).await.unwrap()
}

async fn svc(db: &TestDb, t: Uuid) -> TenantTx {
    as_(db, t, "svc-dataintel", ActorType::Service, false).await
}

const AUTHOR: Actor<'static> = Actor { id: "ana", human: true, steward: false };
const STEWARD: Actor<'static> = Actor { id: "sid", human: true, steward: true };

fn prop(n: &str, t: DataType, required: bool) -> PropertyDef {
    PropertyDef { api_name: n.into(), display_name: n.into(), data_type: t, required, ..PropertyDef::default() }
}

/// The synthetic use case plus one common `customer_account` type every system maps into.
fn ontology() -> OntologyDefinition {
    let mut d = axiom_ontology_store_pg::usecase::definition();
    d.object_types.push(ObjectType {
        api_name: "customer_account".into(),
        display_name: "Customer account (common, synthetic)".into(),
        properties: vec![
            prop("account_name", DataType::String, true),
            prop("industry", DataType::String, false),
            prop("annual_revenue", DataType::Decimal, false),
            prop("domain", DataType::String, false),
            prop("tier", DataType::String, false),
            prop("last_modified", DataType::Timestamp, false),
        ],
        shared_properties: vec![],
        implements: vec![],
        classification: "internal".into(),
        markings: vec![],
        title_property: Some("account_name".into()),
        source_mappings: vec![],
    });
    d.link_types.push(
        serde_json::from_value(
            json!({"api_name": "account_parent", "source": "customer_account", "target": "customer_account", "cardinality": "many_to_one"}),
        )
        .unwrap(),
    );
    d
}

fn t0() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 11, 1, 10, 0, 0).unwrap()
}

fn ts(d: DateTime<Utc>) -> String {
    d.to_rfc3339()
}

fn salesforce() -> Arc<FixtureConnector> {
    let c = FixtureConnector::salesforce();
    for (i, (id, name, ind, rev, web)) in [
        ("001SYN0000000001", "Example Alpha Ltd", "Software", 250000, "https://www.example-alpha.test"),
        ("001SYN0000000002", "Example Beta Industries", "Hardware", 120000, "https://example-beta.test/home"),
        ("001SYN0000000003", "Example Gamma", "Healthcare", 90000, "example-gamma.test"),
    ]
    .into_iter()
    .enumerate()
    {
        let at = t0() + Duration::minutes(i as i64);
        c.put("Account", id, json!({"Id": id, "Name": name, "Industry": ind, "AnnualRevenue": rev, "Website": web, "Synthetic_Tier__c": "Gold", "SystemModstamp": ts(at)}), at);
    }
    Arc::new(c)
}

fn hubspot() -> Arc<FixtureConnector> {
    let c = FixtureConnector::hubspot();
    for (i, (id, name, dom)) in [
        ("1001", "Example Alpha", "example-alpha.test"),
        ("1002", "Example Beta Industries Inc", "example-beta.test"),
        ("1003", "Unrelated Delta", "delta.test"),
    ]
    .into_iter()
    .enumerate()
    {
        let at = t0() + Duration::minutes(i as i64);
        c.put("companies", id, json!({"id": id, "properties": {"hs_object_id": id, "name": name, "domain": dom, "industry": "SOFTWARE", "hs_lastmodifieddate": ts(at), "synthetic_tier": "gold"}, "archived": false}), at);
    }
    Arc::new(c)
}

fn gainsight() -> Arc<FixtureConnector> {
    let c = FixtureConnector::gainsight();
    for (i, (id, name, arr)) in [("1P0SYN01", "Example Alpha", 250000), ("1P0SYN02", "Exampel Gamma", 91000)].into_iter().enumerate() {
        let at = t0() + Duration::minutes(i as i64);
        c.put(
            "Company",
            id,
            json!({"Gsid": id, "Name": name, "Industry": "Software", "Arr": arr, "ModifiedDate": at.timestamp_millis()}),
            at,
        );
    }
    Arc::new(c)
}

struct Env {
    db: TestDb,
    alpha: Uuid,
    beta: Uuid,
}

async fn env() -> Env {
    let db = TestDb::create().await;
    let alpha = db.provision_tenant("dataintel-a").await;
    let beta = db.provision_tenant("dataintel-b").await;
    for t in [alpha, beta] {
        let mut tx = db.begin(&tctx(t, "seed", ActorType::Service)).await.unwrap();
        let v = ostore::save_draft(tx.conn(), &ontology(), "seed").await.unwrap();
        ostore::publish(tx.conn(), v, "seed").await.unwrap();
        tx.commit().await.unwrap();
    }
    Env { db, alpha, beta }
}

async fn discover(e: &Env, t: Uuid, c: &dyn Connector) -> discovery::DiscoveryRun {
    let mut tx = svc(&e.db, t).await;
    let r = discovery::discover_and_record(&mut tx, c, CONN, "svc-dataintel").await.unwrap();
    tx.commit().await.unwrap();
    r
}

/// Suggest (auto-map), create as the author, submit, approve as the steward.
async fn map_and_approve(e: &Env, t: Uuid, c: &dyn Connector, object: &str, key: &str) -> mappings::MappingRow {
    let mut tx = svc(&e.db, t).await;
    let snap = discovery::latest(&mut tx, c.connector_id(), CONN).await.unwrap().unwrap();
    let schema = discovery::schema(&mut tx, snap.id).await.unwrap().unwrap();
    tx.commit().await.unwrap();
    let s = suggest(c.connector_id(), CONN, schema.object(object).unwrap(), &ontology(), "customer_account").unwrap();
    assert!(s.issues.is_empty(), "{key}: {:?}", s.issues);
    let mut tx = as_(&e.db, t, "ana", ActorType::Human, false).await;
    let m = mappings::create_version(&mut tx, key, &s.spec, "ana").await.unwrap();
    let m = mappings::decide(&mut tx, m.id, MappingAction::Submit, AUTHOR, None).await.unwrap();
    tx.commit().await.unwrap();
    let mut tx = as_(&e.db, t, "sid", ActorType::Human, true).await;
    let m = mappings::decide(&mut tx, m.id, MappingAction::Approve, STEWARD, Some("looks right")).await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(m.status, MappingStatus::Approved);
    m
}

async fn sync(e: &Env, t: Uuid, c: &dyn Connector, key: &str) -> axiom_dataintel_store_pg::sync::RunSummary {
    match sync_all(
        &e.db.tdb,
        &tctx(t, "svc-dataintel", ActorType::Service),
        &BoundPrincipal::new("svc-dataintel", ActorType::Service, false),
        c,
        key,
        OPTS,
        50,
    )
    .await
    .unwrap()
    {
        PageOutcome::Finished(s) => s,
        other => panic!("{key}: run did not finish: {other:?}"),
    }
}

async fn scalar_i64(tx: &mut TenantTx, sql: &'static str, key: &str) -> i64 {
    sqlx::query_scalar(sql).bind(key).fetch_one(tx.conn()).await.unwrap()
}

#[tokio::test]
async fn dp_001_three_systems_auto_mapped_into_one_ontology_with_provenance_updates_deletions_reconciliation() {
    let e = env().await;
    let (sf, hs, gs) = (salesforce(), hubspot(), gainsight());
    let mut keys = Vec::new();
    for (c, object, key) in
        [(sf.clone(), "Account", "sf_account"), (hs.clone(), "companies", "hs_company"), (gs.clone(), "Company", "gs_company")]
    {
        let run = discover(&e, e.alpha, c.as_ref()).await;
        let out = run.outcome.unwrap();
        record(
            &format!("DP-001-discovery-{key}"),
            "snapshot v1 with standard + custom objects, relationship proposals, a capability version",
            out.changed
                && out.snapshot.version == 1
                && out.snapshot.custom_object_count >= 1
                && out.proposals_added >= 1
                && run.capability_version == 1,
            format!("{:?}", out.snapshot),
        );
        map_and_approve(&e, e.alpha, c.as_ref(), object, key).await;
        let s = sync(&e, e.alpha, c.as_ref(), key).await;
        keys.push((key, s.counts.created));
    }
    record(
        "DP-001-three-systems-materialised",
        "3 + 3 + 2 objects created in one common type",
        keys == vec![("sf_account", 3), ("hs_company", 3), ("gs_company", 2)],
        format!("{keys:?}"),
    );

    let mut tx = svc(&e.db, e.alpha).await;
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM axiom.entities e JOIN axiom.object_types t ON t.tenant_id = e.tenant_id AND t.id = e.object_type_id WHERE t.api_name = 'customer_account'")
        .fetch_one(tx.conn())
        .await
        .unwrap();
    // Provenance completeness: every property of every materialised object has a provenance row naming its source record.
    let bad: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM axiom.di_record_ledger l JOIN axiom.entities e ON e.tenant_id = l.tenant_id AND e.id = l.entity_id,
                LATERAL jsonb_object_keys(e.properties) AS k(prop)
          WHERE NOT EXISTS (SELECT 1 FROM axiom.di_property_provenance p WHERE p.entity_id = l.entity_id AND p.property = k.prop AND p.record_id = l.record_id)",
    )
    .fetch_one(tx.conn())
    .await
    .unwrap();
    let gs_lm: Value = sqlx::query_scalar(
        "SELECT e.properties -> 'last_modified' FROM axiom.di_record_ledger l JOIN axiom.entities e ON e.id = l.entity_id AND e.tenant_id = l.tenant_id WHERE l.mapping_key = 'gs_company' AND l.record_id = '1P0SYN01'",
    )
    .fetch_one(tx.conn())
    .await
    .unwrap();
    tx.commit().await.unwrap();
    record(
        "DP-002-provenance-complete",
        "8 objects, zero properties without field-level provenance",
        n == 8 && bad == 0,
        format!("objects={n} missing={bad}"),
    );
    record(
        "DP-002b-transforms",
        "Gainsight epoch millis became an RFC 3339 timestamp",
        gs_lm == json!("2026-11-01T10:00:00.000Z"),
        gs_lm.to_string(),
    );

    // Idempotent re-run: the inclusive watermark re-reads the newest record; nothing is rewritten.
    let mut tx = svc(&e.db, e.alpha).await;
    let prov_before = scalar_i64(&mut tx, "SELECT count(*) FROM axiom.di_property_provenance WHERE mapping_key = $1", "sf_account").await;
    let ver_before = scalar_i64(&mut tx, "SELECT coalesce(sum(e.version), 0)::bigint FROM axiom.di_record_ledger l JOIN axiom.entities e ON e.id = l.entity_id AND e.tenant_id = l.tenant_id WHERE l.mapping_key = $1", "sf_account").await;
    tx.commit().await.unwrap();
    let again = sync(&e, e.alpha, sf.as_ref(), "sf_account").await;
    let mut tx = svc(&e.db, e.alpha).await;
    let prov_after = scalar_i64(&mut tx, "SELECT count(*) FROM axiom.di_property_provenance WHERE mapping_key = $1", "sf_account").await;
    let ver_after = scalar_i64(&mut tx, "SELECT coalesce(sum(e.version), 0)::bigint FROM axiom.di_record_ledger l JOIN axiom.entities e ON e.id = l.entity_id AND e.tenant_id = l.tenant_id WHERE l.mapping_key = $1", "sf_account").await;
    tx.commit().await.unwrap();
    record(
        "DP-003-idempotent",
        "re-run: 0 created / 0 updated, provenance rows and entity versions unchanged",
        again.counts.created == 0
            && again.counts.updated == 0
            && again.counts.unchanged >= 1
            && prov_before == prov_after
            && ver_before == ver_after,
        format!("{:?} prov {prov_before}->{prov_after} ver {ver_before}->{ver_after}", again.counts),
    );

    // Update: a changed record is picked up incrementally and re-materialised with new provenance.
    let later = t0() + Duration::hours(2);
    sf.put("Account", "001SYN0000000001", json!({"Id": "001SYN0000000001", "Name": "Example Alpha Ltd", "Industry": "Fintech", "AnnualRevenue": 260000, "Website": "https://www.example-alpha.test", "Synthetic_Tier__c": "Gold", "SystemModstamp": ts(later)}), later);
    let upd = sync(&e, e.alpha, sf.as_ref(), "sf_account").await;
    let mut tx = svc(&e.db, e.alpha).await;
    let row: (Value, i64) = sqlx::query_as(
        "SELECT e.properties, (SELECT count(*) FROM axiom.entity_history h WHERE h.entity_id = e.id)
           FROM axiom.di_record_ledger l JOIN axiom.entities e ON e.id = l.entity_id AND e.tenant_id = l.tenant_id WHERE l.mapping_key = 'sf_account' AND l.record_id = '001SYN0000000001'",
    )
    .fetch_one(tx.conn())
    .await
    .unwrap();
    tx.commit().await.unwrap();
    record(
        "DP-004-update",
        "1 updated, new values in the ontology, previous version kept in entity history",
        upd.counts.updated == 1
            && upd.counts.created == 0
            && row.0["industry"] == json!("Fintech")
            && row.0["annual_revenue"].as_f64() == Some(260000.0)
            && row.1 >= 1,
        format!("{:?} {row:?}", upd.counts),
    );

    // Deletion propagation: a vendor tombstone retires the object (soft delete), lineage kept.
    sf.delete("Account", "001SYN0000000002", later + Duration::minutes(5));
    let del = sync(&e, e.alpha, sf.as_ref(), "sf_account").await;
    let mut tx = svc(&e.db, e.alpha).await;
    let gone: (Option<DateTime<Utc>>, Option<DateTime<Utc>>, i64, i64) = sqlx::query_as(
        "SELECT e.valid_to, l.deleted_at, (SELECT count(*) FROM axiom.di_property_provenance p WHERE p.entity_id = e.id),
                (SELECT count(*) FROM axiom.entity_history h WHERE h.entity_id = e.id)
           FROM axiom.di_record_ledger l JOIN axiom.entities e ON e.id = l.entity_id AND e.tenant_id = l.tenant_id WHERE l.mapping_key = 'sf_account' AND l.record_id = '001SYN0000000002'",
    )
    .fetch_one(tx.conn())
    .await
    .unwrap();
    tx.commit().await.unwrap();
    record(
        "DP-005-deletion",
        "1 retired: valid_to + ledger deleted_at set, provenance and history kept (no hard delete)",
        del.counts.retired == 1 && gone.0.is_some() && gone.1.is_some() && gone.2 > 0 && gone.3 >= 1,
        format!("{:?} {gone:?}", del.counts),
    );

    // Reconciliation: in sync after the sync; an out-of-band change in the ontology is detected.
    let mut tx = svc(&e.db, e.alpha).await;
    let rep = quality::reconcile_mapping(&mut tx, sf.as_ref(), "sf_account", "svc-dataintel").await.unwrap();
    tx.commit().await.unwrap();
    record(
        "DP-006-reconcile-in-sync",
        "2 = 2, equal checksums, no diffs (retired object not an orphan)",
        rep.in_sync && rep.source_count == 2 && rep.target_count == 2,
        format!("{rep:?}"),
    );
    sqlx::query("UPDATE axiom.entities SET properties = properties || '{\"industry\": \"Tampered\"}'::jsonb WHERE id = (SELECT entity_id FROM axiom.di_record_ledger WHERE mapping_key = 'sf_account' AND record_id = '001SYN0000000003')")
        .execute(&e.db.admin)
        .await
        .unwrap();
    let mut tx = svc(&e.db, e.alpha).await;
    let rep = quality::reconcile_mapping(&mut tx, sf.as_ref(), "sf_account", "svc-dataintel").await.unwrap();
    let dq = quality::measure_dq(&mut tx, hs.as_ref(), "hs_company", &DqThresholds::default(), "svc-dataintel").await.unwrap();
    let reports = quality::recon_reports(&mut tx, "sf_account", 10).await.unwrap();
    tx.commit().await.unwrap();
    record(
        "DP-007-reconcile-detects-drift",
        "field diff on industry, checksums differ, report stored",
        !rep.in_sync
            && rep.field_diffs.iter().any(|d| d.property == "industry")
            && rep.source_checksum != rep.target_checksum
            && reports.len() == 2,
        format!("{:?}", rep.field_diffs),
    );
    record(
        "DP-008-dq-measured",
        "completeness/validity/uniqueness/freshness metrics for 3 records",
        dq.iter().all(|m| m.sample_size == 3) && dq.len() >= 4,
        format!("{} metrics", dq.len()),
    );

    // Provenance read names the source record and field for every property.
    let mut tx = svc(&e.db, e.alpha).await;
    let ent: Uuid =
        sqlx::query_scalar("SELECT entity_id FROM axiom.di_record_ledger WHERE mapping_key = 'hs_company' AND record_id = '1001'")
            .fetch_one(tx.conn())
            .await
            .unwrap();
    let prov = quality::provenance(&mut tx, ent).await.unwrap();
    tx.commit().await.unwrap();
    let fields: BTreeSet<String> = prov.iter().map(|p| p["field"].as_str().unwrap().to_string()).collect();
    record(
        "DP-009-provenance-read",
        "HubSpot provenance names the vendor fields (properties envelope)",
        fields.contains("name")
            && fields.contains("domain")
            && prov.iter().all(|p| p["record_id"] == "1001" && p["connector"] == "hubspot"),
        format!("{fields:?}"),
    );
}

#[tokio::test]
async fn dp_010_workflow_separation_of_duties_database_guards_and_tenant_isolation() {
    let e = env().await;
    let sf = salesforce();
    discover(&e, e.alpha, sf.as_ref()).await;
    let mut tx = svc(&e.db, e.alpha).await;
    let snap = discovery::latest(&mut tx, "salesforce", CONN).await.unwrap().unwrap();
    let schema = discovery::schema(&mut tx, snap.id).await.unwrap().unwrap();
    tx.commit().await.unwrap();
    let spec = suggest("salesforce", CONN, schema.object("Account").unwrap(), &ontology(), "customer_account").unwrap().spec;

    // Machine principals cannot author mappings (database guard).
    let mut tx = svc(&e.db, e.alpha).await;
    let r = mappings::create_version(&mut tx, "sf_account", &spec, "svc-dataintel").await;
    let _ = tx.rollback().await;
    record("DP-010-no-machine-author", "service principal refused", matches!(r, Err(StoreError::Forbidden(_))), format!("{r:?}"));

    let mut tx = as_(&e.db, e.alpha, "ana", ActorType::Human, true).await;
    let m = mappings::create_version(&mut tx, "sf_account", &spec, "ana").await.unwrap();
    // Not approved => never materialises.
    let early = sync_page(&mut tx, sf.as_ref(), "sf_account", OPTS, "ana").await;
    record(
        "DP-011-draft-does-not-materialise",
        "sync of a draft mapping refused",
        matches!(early, Err(StoreError::Forbidden(_))),
        format!("{early:?}"),
    );
    let m = mappings::decide(&mut tx, m.id, MappingAction::Submit, AUTHOR, None).await.unwrap();
    // The author (even as a steward with MFA) cannot approve: app check...
    let own = mappings::decide(&mut tx, m.id, MappingAction::Approve, Actor { id: "ana", human: true, steward: true }, None).await;
    tx.commit().await.unwrap();
    record("DP-012-sod-app", "author approving own mapping refused", matches!(own, Err(StoreError::Forbidden(_))), format!("{own:?}"));
    // ...and the database refuses the same update issued directly.
    let mut tx = as_(&e.db, e.alpha, "ana", ActorType::Human, true).await;
    let direct = sqlx::query("UPDATE axiom.di_mappings SET status = 'approved' WHERE id = $1").bind(m.id).execute(tx.conn()).await;
    let _ = tx.rollback().await;
    let code = direct.as_ref().err().and_then(|e| e.as_database_error()).and_then(|d| d.code()).map(|c| c.to_string());
    record("DP-013-sod-db", "direct approval by the author: 42501", code.as_deref() == Some("42501"), format!("{code:?}"));
    // A steward without MFA is refused by the database.
    let mut tx = as_(&e.db, e.alpha, "sid", ActorType::Human, false).await;
    let nomfa = mappings::decide(&mut tx, m.id, MappingAction::Approve, STEWARD, None).await;
    let _ = tx.rollback().await;
    record("DP-014-mfa-required", "steward without MFA refused", matches!(nomfa, Err(StoreError::Forbidden(_))), format!("{nomfa:?}"));
    // A machine approving is refused.
    let mut tx = svc(&e.db, e.alpha).await;
    let machine =
        mappings::decide(&mut tx, m.id, MappingAction::Approve, Actor { id: "svc-dataintel", human: false, steward: true }, None).await;
    let _ = tx.rollback().await;
    record(
        "DP-015-no-machine-approve",
        "service principal approval refused",
        matches!(machine, Err(StoreError::Forbidden(_))),
        format!("{machine:?}"),
    );
    let mut tx = as_(&e.db, e.alpha, "sid", ActorType::Human, true).await;
    let ok = mappings::decide(&mut tx, m.id, MappingAction::Approve, STEWARD, None).await.unwrap();
    let immutable = sqlx::query("UPDATE axiom.di_mappings SET spec = '{}'::jsonb WHERE id = $1").bind(m.id).execute(tx.conn()).await;
    let _ = tx.rollback().await;
    record(
        "DP-016-approved-immutable",
        "approved by a different MFA steward; spec cannot change afterwards",
        ok.status == MappingStatus::Approved && ok.decided_by.as_deref() == Some("sid") && immutable.is_err(),
        format!("{:?}", ok.decided_by),
    );

    // Tenant isolation: beta sees nothing of alpha, cannot address alpha rows, cannot write into alpha.
    let mut tx = as_(&e.db, e.alpha, "sid", ActorType::Human, true).await;
    mappings::decide(&mut tx, m.id, MappingAction::Approve, STEWARD, None).await.unwrap();
    tx.commit().await.unwrap();
    sync(&e, e.alpha, sf.as_ref(), "sf_account").await;
    let mut tx = svc(&e.db, e.beta).await;
    let mut counts = Vec::new();
    for t in [
        "di_schema_snapshots",
        "di_mappings",
        "di_record_ledger",
        "di_property_provenance",
        "di_relationship_proposals",
        "di_connection_tests",
        "di_sync_runs",
    ] {
        let n: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT count(*) FROM axiom.{t}"))).fetch_one(tx.conn()).await.unwrap();
        counts.push((t, n));
    }
    let get = mappings::get(&mut tx, m.id).await.unwrap();
    let cross = sqlx::query("INSERT INTO axiom.di_sync_cursors (tenant_id, mapping_key) VALUES ($1, 'sf_account')")
        .bind(e.alpha)
        .execute(tx.conn())
        .await;
    let _ = tx.rollback().await;
    record(
        "DP-017-tenant-isolation",
        "beta: zero rows in every M10 table, alpha mapping invisible, cross-tenant insert refused by RLS",
        counts.iter().all(|(_, n)| *n == 0) && get.is_none() && cross.is_err(),
        format!("{counts:?} get={:?} cross_err={}", get.map(|g| g.id), cross.is_err()),
    );

    // Append-only lineage: provenance and snapshots cannot be rewritten or deleted.
    let mut tx = svc(&e.db, e.alpha).await;
    let upd = sqlx::query("UPDATE axiom.di_property_provenance SET value_sha256 = repeat('0', 64)").execute(tx.conn()).await;
    let _ = tx.rollback().await;
    let mut tx = svc(&e.db, e.alpha).await;
    let del = sqlx::query("DELETE FROM axiom.di_schema_snapshots").execute(tx.conn()).await;
    let _ = tx.rollback().await;
    record(
        "DP-018-append-only",
        "provenance UPDATE and snapshot DELETE refused",
        upd.is_err() && del.is_err(),
        format!("{} {}", upd.is_err(), del.is_err()),
    );
}

#[tokio::test]
async fn dp_020_recovery_resumes_from_checkpoint_and_rate_limits_defer() {
    let e = env().await;
    let gs = gainsight();
    for i in 3..=7 {
        let at = t0() + Duration::minutes(i);
        let id = format!("1P0SYN0{i}");
        gs.put("Company", &id, json!({"Gsid": id, "Name": format!("Example {i}"), "Industry": "Software", "Arr": 1000 * i, "ModifiedDate": at.timestamp_millis()}), at);
    }
    discover(&e, e.alpha, gs.as_ref()).await;
    map_and_approve(&e, e.alpha, gs.as_ref(), "Company", "gs_company").await;
    let small = SyncOptions { page_size: 2, synthetic: true };
    let p1 = gs_page(&e, gs.as_ref(), small).await;
    gs.fail_next_read(FailMode::Transport);
    let p2 = gs_page(&e, gs.as_ref(), small).await;
    let mut tx = svc(&e.db, e.alpha).await;
    let cur = axiom_dataintel_store_pg::sync::cursor_json(&mut tx, "gs_company").await.unwrap().unwrap();
    tx.commit().await.unwrap();
    record(
        "DP-020-failure-keeps-checkpoint",
        "page 1 committed, page 2 failed (network), checkpoint at page 2, watermark not advanced",
        matches!(p1, PageOutcome::More { .. })
            && matches!(&p2, PageOutcome::Failed { error_class, .. } if error_class == "network")
            && cur["page_token"] == json!({"kind": "offset", "value": 2})
            && cur["watermark"].is_null()
            && cur["consecutive_failures"] == 1,
        format!("{p2:?} {cur}"),
    );
    // Resume to completion: no record twice, all 7 created exactly once.
    let mut last = gs_page(&e, gs.as_ref(), small).await;
    for _ in 0..10 {
        if !matches!(last, PageOutcome::More { .. }) {
            break;
        }
        last = gs_page(&e, gs.as_ref(), small).await;
    }
    let mut tx = svc(&e.db, e.alpha).await;
    let ledger = scalar_i64(&mut tx, "SELECT count(*) FROM axiom.di_record_ledger WHERE mapping_key = $1", "gs_company").await;
    let cur = axiom_dataintel_store_pg::sync::cursor_json(&mut tx, "gs_company").await.unwrap().unwrap();
    tx.commit().await.unwrap();
    let finished = match &last {
        PageOutcome::Finished(s) => s.counts.created == 7 && s.counts.resumed >= 1 && s.watermark_after.is_some(),
        _ => false,
    };
    record(
        "DP-021-resumed-to-completion",
        "resumed run finished: 7 created once, watermark committed, failures reset",
        finished && ledger == 7 && cur["consecutive_failures"] == 0 && !cur["watermark"].is_null(),
        format!("{last:?}"),
    );

    // A vendor rate limit with Retry-After defers the next pages.
    gs.fail_next_read(FailMode::RateLimited(120));
    let rl = gs_page(&e, gs.as_ref(), small).await;
    let deferred = gs_page(&e, gs.as_ref(), small).await;
    record(
        "DP-022-rate-limit-deferral",
        "RateLimited(120 s) recorded, next call deferred without reading",
        matches!(&rl, PageOutcome::Failed { error_class, retry_after_seconds: Some(120), .. } if error_class == "rate_limited")
            && matches!(deferred, PageOutcome::Deferred { .. }),
        format!("{rl:?} {deferred:?}"),
    );
    let mut tx = svc(&e.db, e.alpha).await;
    let h = discovery::health(&mut tx, "gainsight", CONN).await.unwrap();
    tx.commit().await.unwrap();
    record(
        "DP-023-health",
        "connection degraded after a failed sync, freshness known per mapping",
        h.state != axiom_dataintel::health::HealthState::Healthy && h.freshness.iter().any(|f| f.0 == "gs_company" && f.1.is_some()),
        format!("{h:?}"),
    );
}

async fn gs_page(e: &Env, gs: &FixtureConnector, opts: SyncOptions) -> PageOutcome {
    let mut tx = svc(&e.db, e.alpha).await;
    let o = sync_page(&mut tx, gs, "gs_company", opts, "svc-dataintel").await.unwrap();
    tx.commit().await.unwrap();
    o
}

#[tokio::test]
async fn dp_030_breaking_drift_blocks_until_reapproved() {
    let e = env().await;
    let sf = salesforce();
    discover(&e, e.alpha, sf.as_ref()).await;
    let m1 = map_and_approve(&e, e.alpha, sf.as_ref(), "Account", "sf_account").await;
    sync(&e, e.alpha, sf.as_ref(), "sf_account").await;
    // Additive drift does not block.
    let mut acct = fixtures::salesforce_account();
    acct.fields.push(FieldSchema {
        name: "Health__c".into(),
        label: None,
        data_type: "double".into(),
        nullable: true,
        custom: true,
        references: vec![],
    });
    sf.set_object(acct.clone());
    let add = discover(&e, e.alpha, sf.as_ref()).await.outcome.unwrap();
    // Breaking drift (Industry removed) blocks the mapping.
    acct.fields.retain(|f| f.name != "Industry");
    sf.set_object(acct);
    let brk = discover(&e, e.alpha, sf.as_ref()).await.outcome.unwrap();
    let mut tx = svc(&e.db, e.alpha).await;
    let after = mappings::get(&mut tx, m1.id).await.unwrap().unwrap();
    let refused = sync_page(&mut tx, sf.as_ref(), "sf_account", OPTS, "svc-dataintel").await;
    let feed = quality::feed(&mut tx).await.unwrap();
    let _ = tx.rollback().await;
    record(
        "DP-030-drift-blocks",
        "additive drift: not blocked; Industry removed: v3 snapshot, mapping blocked with reason, sync refused, feed item",
        add.blocked.is_empty()
            && brk.snapshot.version == 3
            && brk.blocked.len() == 1
            && after.status == MappingStatus::Blocked
            && after.blocked_reason.as_deref().unwrap_or("").contains("Industry")
            && matches!(refused, Err(StoreError::Forbidden(_)))
            && feed.iter().any(|f| f["rule"] == "mapping_blocked_by_drift"),
        format!("{:?} {:?}", after.status, after.blocked_reason),
    );
    // Re-submitting the unchanged spec cannot be approved (it no longer validates).
    let mut tx = as_(&e.db, e.alpha, "ana", ActorType::Human, false).await;
    mappings::decide(&mut tx, m1.id, MappingAction::Submit, AUTHOR, None).await.unwrap();
    tx.commit().await.unwrap();
    let mut tx = as_(&e.db, e.alpha, "sid", ActorType::Human, true).await;
    let stale = mappings::decide(&mut tx, m1.id, MappingAction::Approve, STEWARD, None).await;
    let _ = tx.rollback().await;
    // A new version without the removed field is approved and materialises again.
    let mut spec2: MappingSpec = m1.spec.clone();
    spec2.fields.retain(|f| f.source != "Industry");
    let mut tx = as_(&e.db, e.alpha, "ana", ActorType::Human, false).await;
    let v2 = mappings::create_version(&mut tx, "sf_account", &spec2, "ana").await.unwrap();
    mappings::decide(&mut tx, v2.id, MappingAction::Submit, AUTHOR, None).await.unwrap();
    tx.commit().await.unwrap();
    let mut tx = as_(&e.db, e.alpha, "sid", ActorType::Human, true).await;
    let v2 = mappings::decide(&mut tx, v2.id, MappingAction::Approve, STEWARD, None).await.unwrap();
    tx.commit().await.unwrap();
    let s = sync(&e, e.alpha, sf.as_ref(), "sf_account").await;
    record(
        "DP-031-reapproval",
        "stale spec not approvable; v2 approved by the steward and syncs",
        matches!(stale, Err(StoreError::Conflict(_))) && v2.version == 2 && v2.status == MappingStatus::Approved && s.mapping_version == 2,
        format!("{stale:?} v2={} run v{}", v2.version, s.mapping_version),
    );
}

#[tokio::test]
async fn dp_040_identity_links_review_queue_and_relationship_decisions() {
    let e = env().await;
    let (sf, hs, gs) = (salesforce(), hubspot(), gainsight());
    for (c, object, key) in
        [(sf.clone(), "Account", "sf_account"), (hs.clone(), "companies", "hs_company"), (gs.clone(), "Company", "gs_company")]
    {
        discover(&e, e.alpha, c.as_ref()).await;
        map_and_approve(&e, e.alpha, c.as_ref(), object, key).await;
        sync(&e, e.alpha, c.as_ref(), key).await;
    }
    let det =
        MatchConfig { deterministic: vec![DeterministicKey { attribute: "domain".into(), normalizer: Normalizer::Domain }], fuzzy: None };
    let fuzzy = MatchConfig {
        deterministic: vec![],
        fuzzy: Some(FuzzyRule {
            attribute: "account_name".into(),
            normalizer: Normalizer::Name,
            auto_accept: Decimal::from_raw(990_000),
            review: Decimal::from_raw(850_000),
        }),
    };
    let mut tx = as_(&e.db, e.alpha, "ana", ActorType::Human, false).await;
    let a = identity::run_matching(&mut tx, "sf_account", "hs_company", &det, "ana").await.unwrap();
    let b = identity::run_matching(&mut tx, "sf_account", "gs_company", &fuzzy, "ana").await.unwrap();
    let again = identity::run_matching(&mut tx, "sf_account", "hs_company", &det, "ana").await.unwrap();
    let queue = identity::links(&mut tx, Some("review"), 100).await.unwrap();
    tx.commit().await.unwrap();
    record(
        "DP-040-identity",
        "2 deterministic domain links SF<->HubSpot; fuzzy SF<->Gainsight: exact name accepted, typo to review; re-run idempotent",
        a.accepted == 2 && b.accepted >= 1 && b.review >= 1 && again.already_linked == 2 && again.accepted == 0 && !queue.is_empty(),
        format!("{a:?} {b:?} {again:?}"),
    );
    let id = Uuid::parse_str(queue[0]["id"].as_str().unwrap()).unwrap();
    let mut tx = as_(&e.db, e.alpha, "ana", ActorType::Human, true).await;
    let own = identity::decide_link(&mut tx, id, true).await;
    let _ = tx.rollback().await;
    let mut tx = as_(&e.db, e.alpha, "sid", ActorType::Human, true).await;
    let decided = identity::decide_link(&mut tx, id, true).await.unwrap();
    tx.commit().await.unwrap();
    record(
        "DP-041-review-decision",
        "creator cannot decide; the steward accepts with evidence kept",
        matches!(own, Err(StoreError::Forbidden(_)))
            && decided["status"] == "accepted"
            && decided["decided_by"] == "sid"
            && decided["evidence"].as_array().is_some_and(|v| !v.is_empty()),
        decided.to_string(),
    );

    let mut tx = svc(&e.db, e.alpha).await;
    let props = identity::proposals(&mut tx, "salesforce", CONN).await.unwrap();
    tx.commit().await.unwrap();
    let parent = props.iter().find(|p| p["key"] == "Account|ParentId|Account").unwrap();
    let pid = Uuid::parse_str(parent["id"].as_str().unwrap()).unwrap();
    let mut tx = as_(&e.db, e.alpha, "sid", ActorType::Human, true).await;
    let missing = identity::decide_proposal(&mut tx, pid, true, Some("no_such_link")).await;
    let approved = identity::decide_proposal(&mut tx, pid, true, Some("account_parent")).await.unwrap();
    tx.commit().await.unwrap();
    record(
        "DP-042-relationship-approval",
        "unknown link type refused; lookup approved onto account_parent",
        matches!(missing, Err(StoreError::Invalid(_))) && approved["status"] == "approved" && approved["link_type"] == "account_parent",
        approved.to_string(),
    );
}

#[tokio::test]
async fn dp_050_adversarial_metadata_credentials_and_capabilities() {
    let e = env().await;
    let sf = FixtureConnector::salesforce();
    let mut evil = fixtures::salesforce_account();
    evil.name = "Account'); DROP TABLE axiom.entities; --".into();
    sf.set_object(evil);
    let mut wide = fixtures::postgres_orders();
    wide.name = "Wide__c".into();
    wide.fields = (0..10_000)
        .map(|i| FieldSchema {
            name: format!("f{i}"),
            label: None,
            data_type: "text".into(),
            nullable: true,
            custom: true,
            references: vec![],
        })
        .collect();
    wide.primary_key = vec!["f0".into()];
    wide.cursor_field = None;
    sf.set_object(wide);
    let run = discover(&e, e.alpha, &sf).await;
    let out = run.outcome.unwrap();
    let mut tx = svc(&e.db, e.alpha).await;
    let body = discovery::schema(&mut tx, out.snapshot.id).await.unwrap().unwrap();
    let entities_alive: i64 = sqlx::query_scalar("SELECT count(*) FROM axiom.entities").fetch_one(tx.conn()).await.unwrap();
    tx.commit().await.unwrap();
    record(
        "DP-050-hostile-schema",
        "hostile object name rejected (never described), 10k-field object stored, tables intact",
        body.rejected.len() == 1
            && body.object("Wide__c").is_some_and(|o| o.fields.len() == 10_000)
            && !sf.call_log().iter().any(|c| c.contains("DROP"))
            && entities_alive >= 0,
        format!("rejected={:?} objects={}", body.rejected, body.objects.len()),
    );

    // Injection in identifiers is refused before SQL.
    let mut tx = as_(&e.db, e.alpha, "ana", ActorType::Human, false).await;
    let bad_conn = discovery::health(&mut tx, "salesforce", "prod'; --").await;
    let acct = fixtures::salesforce_account();
    let good = suggest("salesforce", CONN, &acct, &ontology(), "customer_account").unwrap().spec;
    let mut evil_spec = good.clone();
    evil_spec.source_object = "Account\" OR 1=1".into();
    let bad_spec = mappings::create_version(&mut tx, "sf_account", &evil_spec, "ana").await;
    let bad_key = mappings::create_version(&mut tx, "X; drop", &good, "ana").await;
    let _ = tx.rollback().await;
    record(
        "DP-051-identifier-injection",
        "connection, object and key injection refused as invalid",
        matches!(bad_conn, Err(StoreError::Invalid(_)))
            && matches!(bad_spec, Err(StoreError::Invalid(_)))
            && matches!(bad_key, Err(StoreError::Invalid(_))),
        format!("{bad_conn:?} {bad_spec:?} {bad_key:?}"),
    );

    // Credential rotation: only secret-store references, only existing secrets, only MFA humans.
    let store = MemorySecretStore::default();
    store.put_secret("connectors-salesforce-prod-v2", &SecretValue::new(b"synthetic-token-never-stored".to_vec())).await.unwrap();
    let mut tx = as_(&e.db, e.alpha, "sid", ActorType::Human, true).await;
    let plain = discovery::rotate_credential(&mut tx, &store, "salesforce", CONN, "Bearer eyJhbGciOi.synthetic==", "sid").await;
    let missing = discovery::rotate_credential(&mut tx, &store, "salesforce", CONN, "connectors-salesforce-prod-v9", "sid").await;
    let slashed = discovery::rotate_credential(&mut tx, &store, "salesforce", CONN, "connectors/salesforce/prod/v2", "sid").await;
    let v = discovery::rotate_credential(&mut tx, &store, "salesforce", CONN, "connectors-salesforce-prod-v2", "sid").await.unwrap();
    let current = discovery::current_credential(&mut tx, "salesforce", CONN).await.unwrap();
    let leaked: i64 = sqlx::query_scalar("SELECT count(*) FROM axiom.di_credential_refs WHERE secret_ref LIKE '%synthetic-token%'")
        .fetch_one(tx.conn())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let mut tx = svc(&e.db, e.alpha).await;
    let machine = discovery::rotate_credential(&mut tx, &store, "salesforce", CONN, "connectors-salesforce-prod-v2", "svc-dataintel").await;
    let _ = tx.rollback().await;
    record(
        "DP-052-credential-rotation",
        "plaintext value, path-style (non-portable) name and unknown secret refused; reference v1 recorded by MFA human; machine refused; no value stored",
        matches!(plain, Err(StoreError::Invalid(_)))
            && matches!(missing, Err(StoreError::Invalid(_)))
            && matches!(slashed, Err(StoreError::Invalid(_)))
            && v == 1
            && current == Some((1, "connectors-salesforce-prod-v2".into()))
            && leaked == 0
            && matches!(machine, Err(StoreError::Forbidden(_))),
        format!("{plain:?} {missing:?} {current:?} {machine:?}"),
    );

    // Capability versioning: same manifest => same version; a changed manifest => next version; writes stay disabled.
    let mut tx = svc(&e.db, e.alpha).await;
    let c1 =
        discovery::record_capabilities(&mut tx, &axiom_dataintel::health::Capabilities::of(sf.manifest()), "svc-dataintel").await.unwrap();
    let mut m = sf.manifest().clone();
    m.manifest_version = "9.9.9".into();
    let c2 = discovery::record_capabilities(&mut tx, &axiom_dataintel::health::Capabilities::of(&m), "svc-dataintel").await.unwrap();
    let mut w = axiom_dataintel::health::Capabilities::of(&m);
    w.writes_enabled = true;
    let refused = discovery::record_capabilities(&mut tx, &w, "svc-dataintel").await;
    let test = discovery::test_and_record(&mut tx, &sf, CONN, "svc-dataintel").await.unwrap();
    tx.commit().await.unwrap();
    record(
        "DP-053-capabilities-and-test",
        "capability v1 reused, v2 on change, writes-enabled refused; connection test ok",
        c1 == 1 && c2 == 2 && refused.is_err() && test.ok,
        format!("{c1} {c2} {refused:?} {test:?}"),
    );
}
