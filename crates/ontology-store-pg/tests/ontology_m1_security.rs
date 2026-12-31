//! M1 ontology engine, PostgreSQL: leak-free search and counts, business events (validation,
//! idempotency, append-only, fail-closed payload redaction), entity history (transaction-time
//! reads), one current relationship per pair, and a 100k-edge traversal benchmark.

// Integration-test helpers outside #[test] fns: panicking on setup failure is the intent.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

use axiom_authorization::{Classification, Subject, SubjectKind, default_policy};
use axiom_evidence::Evidence;
use axiom_ontology::api::{EventInput, GraphQuery, SearchRequest};
use axiom_ontology::traverse::TraversalRequest;
use axiom_ontology::{OntologyError, SecurityContext};
use axiom_ontology_store_pg::PgGraph;
use axiom_ontology_store_pg::store::{self, ObjectInput};
use axiom_ontology_store_pg::usecase::{definition, seed};
use axiom_tenancy::{ActorType, TenantContext, TenantId};
use axiom_testkit::TestDb;
use serde_json::{Map, json};
use uuid::Uuid;

const SUITE: &str = "ontology-m1-security";
const CONTROLS: &[&str] = &["DIRECTIVE-M1", "SOC2-CC6.1", "SOC2-CC8.1", "ISO27001-A.8.3"];

fn record(id: &str, expected: &str, ok: bool, actual: String) {
    Evidence::new(SUITE, id).controls(CONTROLS).expected(expected).outcome(ok, actual.clone());
    assert!(ok, "{id}: expected {expected}; actual {actual}");
}

fn ctx(t: Uuid) -> TenantContext {
    TenantContext::new(TenantId::from_uuid(t), "ontology-admin@synthetic", ActorType::Human, "corr-ont-m1")
}

fn sec(t: Uuid, clearance: Classification, markings: &[&str]) -> SecurityContext {
    let s = Subject {
        tenant_id: t,
        id: "u".into(),
        kind: SubjectKind::Human,
        roles: ["analyst".to_string()].into_iter().collect(),
        attributes: BTreeMap::new(),
        clearance,
        mfa: true,
        agent_id: None,
        on_behalf_of: None,
    };
    SecurityContext::new(s, Arc::new(default_policy(t)), markings.iter().map(|m| m.to_string()).collect())
}

fn db_code(e: &sqlx::Error) -> Option<String> {
    e.as_database_error().and_then(|d| d.code()).map(|c| c.to_string())
}

#[tokio::test]
async fn search_counts_events_history_never_leak() {
    let db = TestDb::create().await;
    let t = db.provision_tenant("ontology-m1").await;
    let mut tx = db.begin(&ctx(t)).await.unwrap();
    let rep = seed(tx.conn(), "admin").await.unwrap();
    tx.commit().await.unwrap();
    let (version, def) = {
        let mut tx = db.begin(&ctx(t)).await.unwrap();
        let p = store::published(tx.conn()).await.unwrap().unwrap();
        tx.rollback().await.unwrap();
        p
    };
    let internal = sec(t, Classification::Internal, &[]);
    let confidential = sec(t, Classification::Confidential, &[]);
    let finance = sec(t, Classification::Confidential, &["finance"]);

    // OM-001 search matches VISIBLE values only: customer `arr` is confidential, so an internal
    // reader searching for its exact value gets nothing (and an exact total of 0).
    let mut tx = db.begin(&ctx(t)).await.unwrap();
    let mut g = PgGraph::new(tx.conn());
    let q = SearchRequest { object_type: Some("customer".into()), q: Some("48000000".into()), limit: 10 };
    let hidden_hit = g.search(&internal, Some(&def), &q).await.unwrap();
    let visible_hit = g.search(&confidential, Some(&def), &q).await.unwrap();
    let wildcard = g.search(&confidential, Some(&def), &SearchRequest { object_type: None, q: Some("%".into()), limit: 10 }).await.unwrap();
    drop(g);
    tx.rollback().await.unwrap();
    let ok = hidden_hit.total_visible == 0
        && hidden_hit.items.is_empty()
        && visible_hit.total_visible == 1
        && visible_hit.items.first().is_some_and(|v| v.object.properties.get("arr") == Some(&json!(48_000_000)))
        && wildcard.total_visible == 0;
    record(
        "OM-001-search-visible-values-only",
        "internal reader: 0 hits for a confidential value; confidential reader: 1; LIKE metacharacters matched literally",
        ok,
        format!(
            "hidden={} visible={} wildcard={} seed={rep:?}",
            hidden_hit.total_visible, visible_hit.total_visible, wildcard.total_visible
        ),
    );

    // OM-002 business events: validated, subject-type checked, idempotent, append-only, and
    // payload fields above the reader's clearance (or undeclared) are withheld.
    let mut tx = db.begin(&ctx(t)).await.unwrap();
    let invoice: Uuid = sqlx::query_scalar(
        "SELECT e.id FROM axiom.entities e JOIN axiom.object_types t ON t.tenant_id = e.tenant_id AND t.id = e.object_type_id
         WHERE t.api_name = 'invoice' ORDER BY e.created_at LIMIT 1",
    )
    .fetch_one(tx.conn())
    .await
    .unwrap();
    let customer: Uuid = sqlx::query_scalar(
        "SELECT e.id FROM axiom.entities e JOIN axiom.object_types t ON t.tenant_id = e.tenant_id AND t.id = e.object_type_id
         WHERE t.api_name = 'customer' ORDER BY e.created_at LIMIT 1",
    )
    .fetch_one(tx.conn())
    .await
    .unwrap();
    let mut payload = Map::new();
    payload.insert("days_overdue".into(), json!(45));
    payload.insert("amount".into(), json!(4_800_000));
    let input = EventInput {
        event_type: "invoice_overdue".into(),
        subject: invoice,
        occurred_at: chrono::Utc::now() - chrono::Duration::days(1),
        payload: payload.clone(),
        source_system: "billing".into(),
        source_id: "EVT-1".into(),
        evidence_id: None,
        synthetic: true,
    };
    let id1 = store::record_event(tx.conn(), &def, version, &input).await.unwrap();
    let id2 = store::record_event(tx.conn(), &def, version, &input).await.unwrap();
    let wrong_subject =
        store::record_event(tx.conn(), &def, version, &EventInput { subject: customer, source_id: "EVT-2".into(), ..input.clone() }).await;
    let mut bad_payload = payload.clone();
    bad_payload.insert("bogus".into(), json!(1));
    let bad =
        store::record_event(tx.conn(), &def, version, &EventInput { payload: bad_payload, source_id: "EVT-3".into(), ..input.clone() })
            .await;
    tx.commit().await.unwrap();
    let mut tx = db.begin(&ctx(t)).await.unwrap();
    let upd = sqlx::query("UPDATE axiom.business_events SET payload = '{}'::jsonb WHERE id = $1").bind(id1).execute(tx.conn()).await;
    tx.rollback().await.unwrap();
    let mut tx = db.begin(&ctx(t)).await.unwrap();
    let mut g = PgGraph::new(tx.conn());
    let fin_events = g.events(&finance, Some(&def), invoice, None).await.unwrap();
    let no_def = g.events(&finance, None, invoice, None).await.unwrap();
    let hidden = g.events(&confidential, Some(&def), invoice, None).await.unwrap();
    let past = g.events(&finance, Some(&def), invoice, Some(chrono::Utc::now() - chrono::Duration::days(2))).await.unwrap();
    drop(g);
    tx.rollback().await.unwrap();
    let fe = fin_events.as_ref().and_then(|v| v.first());
    let ok = id1 == id2
        && matches!(wrong_subject, Err(OntologyError::Invalid(_)))
        && matches!(bad, Err(OntologyError::Invalid(_)))
        && upd.as_ref().err().and_then(db_code).as_deref() == Some("42501")
        && fe.is_some_and(|e| {
            e.payload.get("days_overdue") == Some(&json!(45))
                && !e.payload.contains_key("amount")
                && e.redacted_fields == vec!["amount".to_string()]
        })
        && no_def.as_ref().and_then(|v| v.first()).is_some_and(|e| e.payload.is_empty() && e.redacted_fields.len() == 2)
        && hidden.is_none()
        && past.is_some_and(|v| v.is_empty());
    record(
        "OM-002-business-events",
        "replay idempotent; wrong subject type and unknown field rejected; UPDATE 42501; restricted field withheld from confidential reader; no definition = all withheld; hidden subject = None; as_of filters",
        ok,
        format!(
            "same={} wrong={:?} bad={:?} upd={:?} fin={fin_events:?} no_def={no_def:?} hidden={}",
            id1 == id2,
            wrong_subject.is_err(),
            bad.is_err(),
            upd.as_ref().err().and_then(db_code),
            hidden.is_some()
        ),
    );

    // OM-003 entity history: an update keeps the previous version, readable at transaction time.
    let obj = |name: &str| ObjectInput {
        object_type: "project".into(),
        source_system: "delivery".into(),
        source_object: "project".into(),
        source_id: "PRJ-history".into(),
        properties: json!({"name": name, "status": "on_track"}).as_object().cloned().unwrap(),
        classification: None,
        extra_markings: vec![],
        owner: None,
        valid_from: None,
        valid_to: None,
        evidence_id: None,
        synthetic: true,
    };
    let mut tx = db.begin(&ctx(t)).await.unwrap();
    let pid = store::upsert_object(tx.conn(), &def, version, &obj("v1 (synthetic)")).await.unwrap();
    tx.commit().await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let between = chrono::Utc::now();
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let mut tx = db.begin(&ctx(t)).await.unwrap();
    store::upsert_object(tx.conn(), &def, version, &obj("v2 (synthetic)")).await.unwrap();
    tx.commit().await.unwrap();
    let mut tx = db.begin(&ctx(t)).await.unwrap();
    let old = store::object_recorded_at(tx.conn(), pid, between).await.unwrap();
    let now = store::object_recorded_at(tx.conn(), pid, chrono::Utc::now()).await.unwrap();
    let hist: i64 =
        sqlx::query_scalar("SELECT count(*) FROM axiom.entity_history WHERE entity_id = $1").bind(pid).fetch_one(tx.conn()).await.unwrap();
    let hist_upd =
        sqlx::query("UPDATE axiom.entity_history SET properties = '{}'::jsonb WHERE entity_id = $1").bind(pid).execute(tx.conn()).await;
    tx.rollback().await.unwrap();
    let ok = hist == 1
        && old.as_ref().is_some_and(|o| o.properties.get("name") == Some(&json!("v1 (synthetic)")) && o.version == 1)
        && now.as_ref().is_some_and(|o| o.properties.get("name") == Some(&json!("v2 (synthetic)")) && o.version == 2)
        && hist_upd.as_ref().err().and_then(db_code).as_deref() == Some("42501");
    record(
        "OM-003-entity-history",
        "one history row; transaction-time read returns v1 before the update and v2 after; history UPDATE 42501",
        ok,
        format!(
            "hist={hist} old={:?} now={:?} upd={:?}",
            old.map(|o| o.version),
            now.map(|o| o.version),
            hist_upd.as_ref().err().and_then(db_code)
        ),
    );

    // OM-004 relationships: one CURRENT instance per (type, source, target); validity well-formed.
    let mut tx = db.begin(&ctx(t)).await.unwrap();
    let (rt, s, d): (Uuid, Uuid, Uuid) = sqlx::query_as(
        "SELECT relationship_type_id, source_entity_id, target_entity_id FROM axiom.relationships WHERE valid_to IS NULL LIMIT 1",
    )
    .fetch_one(tx.conn())
    .await
    .unwrap();
    let dup = sqlx::query("INSERT INTO axiom.relationships (relationship_type_id, source_entity_id, target_entity_id) VALUES ($1, $2, $3)")
        .bind(rt)
        .bind(s)
        .bind(d)
        .execute(tx.conn())
        .await;
    tx.rollback().await.unwrap();
    let mut tx = db.begin(&ctx(t)).await.unwrap();
    let closed = sqlx::query(
        "INSERT INTO axiom.relationships (relationship_type_id, source_entity_id, target_entity_id, valid_from, valid_to)
         VALUES ($1, $2, $3, now() - interval '10 days', now() - interval '5 days')",
    )
    .bind(rt)
    .bind(s)
    .bind(d)
    .execute(tx.conn())
    .await;
    let inverted = sqlx::query(
        "INSERT INTO axiom.relationships (relationship_type_id, source_entity_id, target_entity_id, valid_from, valid_to)
         VALUES ($1, $2, $3, now(), now() - interval '1 day')",
    )
    .bind(rt)
    .bind(s)
    .bind(d)
    .execute(tx.conn())
    .await;
    tx.rollback().await.unwrap();
    let ok = dup.as_ref().err().and_then(db_code).as_deref() == Some("23505")
        && closed.is_ok()
        && inverted.as_ref().err().and_then(db_code).as_deref() == Some("23514");
    record(
        "OM-004-one-current-relationship",
        "second current link 23505; closed historical link accepted; valid_to <= valid_from 23514",
        ok,
        format!(
            "dup={:?} closed={:?} inverted={:?}",
            dup.as_ref().err().and_then(db_code),
            closed.is_ok(),
            inverted.as_ref().err().and_then(db_code)
        ),
    );
}

/// 10,000 objects and 100,000 links in one tenant: exact counts past the keyset page size, and a
/// depth-6 secure traversal capped at 10,000 visible nodes. Timings are recorded as evidence;
/// the bound is generous (shared CI runner), the measured value is the result.
#[tokio::test]
async fn benchmark_100k_edges() {
    let db = TestDb::create().await;
    let t = db.provision_tenant("ontology-bench").await;
    let mut tx = db.begin(&ctx(t)).await.unwrap();
    let v = store::save_draft(tx.conn(), &definition(), "admin").await.unwrap();
    store::publish(tx.conn(), v, "admin").await.unwrap();
    let started = Instant::now();
    sqlx::query(
        "INSERT INTO axiom.entities (object_type_id, classification, properties, synthetic)
         SELECT t.id, 'internal', jsonb_build_object('name', 'P' || g || ' (synthetic)', 'status', 'on_track'), true
         FROM axiom.object_types t, generate_series(0, 9999) g WHERE t.api_name = 'project'",
    )
    .execute(tx.conn())
    .await
    .unwrap();
    sqlx::query(
        "WITH n AS (SELECT id, row_number() OVER (ORDER BY id) - 1 AS i FROM axiom.entities),
              pairs AS (SELECT g / 10 AS s, (g / 10 + 1 + (g % 10) * 37) % 10000 AS d FROM generate_series(0, 99999) g)
         INSERT INTO axiom.relationships (relationship_type_id, source_entity_id, target_entity_id, synthetic)
         SELECT rt.id, a.id, b.id, true FROM pairs p JOIN n a ON a.i = p.s JOIN n b ON b.i = p.d, axiom.relationship_types rt
         WHERE rt.api_name = 'depends_on'",
    )
    .execute(tx.conn())
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let load_ms = started.elapsed().as_millis();

    let reader = sec(t, Classification::Internal, &[]);
    let mut tx = db.begin(&ctx(t)).await.unwrap();
    let edges: i64 = sqlx::query_scalar("SELECT count(*) FROM axiom.relationships").fetch_one(tx.conn()).await.unwrap();
    let start: Uuid = sqlx::query_scalar("SELECT id FROM axiom.entities ORDER BY id LIMIT 1").fetch_one(tx.conn()).await.unwrap();
    let mut g = PgGraph::new(tx.conn());
    let c0 = Instant::now();
    let counts = g.counts(&reader).await.unwrap();
    let counts_ms = c0.elapsed().as_millis();
    let t0 = Instant::now();
    let sub = g.neighbors(&reader, None, &TraversalRequest::new(start, 6)).await.unwrap().unwrap();
    let traverse_ms = t0.elapsed().as_millis();
    let t1 = Instant::now();
    let small =
        g.neighbors(&reader, None, &TraversalRequest { max_nodes: Some(500), ..TraversalRequest::new(start, 2) }).await.unwrap().unwrap();
    let small_ms = t1.elapsed().as_millis();
    drop(g);
    tx.rollback().await.unwrap();
    let ok = edges == 100_000
        && counts.get("project") == Some(&10_000)
        && sub.nodes.len() <= 10_000
        && !sub.nodes.is_empty()
        && sub.depth_reached <= 6
        && small.nodes.len() <= 500
        && traverse_ms < 120_000;
    record(
        "OM-005-benchmark-100k-edges",
        "100,000 edges; exact count 10,000 projects; depth-6 traversal <= 10,000 nodes within 120 s",
        ok,
        format!(
            "edges={edges} load_ms={load_ms} counts_ms={counts_ms} counts={counts:?} traverse_ms={traverse_ms} nodes={} edges_returned={} depth={} truncated={} small_ms={small_ms} small_nodes={}",
            sub.nodes.len(),
            sub.edges.len(),
            sub.depth_reached,
            sub.truncated,
            small.nodes.len()
        ),
    );
    println!("OM-005 traverse_ms={traverse_ms} counts_ms={counts_ms} load_ms={load_ms} nodes={}", sub.nodes.len());
}
