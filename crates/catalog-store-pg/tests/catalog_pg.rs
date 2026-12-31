//! Catalog storage against REAL PostgreSQL 18 (fresh database per test, migrations applied, RLS
//! forced, runtime role). Synthetic tenants, principals and metadata only.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axiom_authorization::{Classification, FieldRule, RoleGrant, Subject, SubjectKind, Verb, default_policy};
use axiom_catalog::CatalogError;
use axiom_catalog::access::{Decision, DecisionKind, RequestStatus};
use axiom_catalog::classification::LabelSource;
use axiom_catalog::discovery::SchemaDiscoveredV1;
use axiom_catalog::glossary::TermRelation;
use axiom_catalog::lineage::{Direction, LineageLevel, LineageRequest, traverse};
use axiom_catalog::model::{AssetPatch, AssetType, Certification, NewAsset, NewSource, OwnerRole};
use axiom_catalog::policy::catalog_grants;
use axiom_catalog::quality::{ResultStatus, RuleKind, Severity};
use axiom_catalog::security::{ASSET_RESOURCE, Viewer};
use axiom_catalog::tags::TagPolicy;
use axiom_catalog_store_pg::lineage::PgLineage;
use axiom_catalog_store_pg::search::{SearchQuery, search};
use axiom_catalog_store_pg::{assets, discovery, glossary, governance, lineage, requests};
use axiom_evidence::Evidence;
use axiom_tenancy::{ActorType, BoundPrincipal, TenantContext, TenantId, TenantTx};
use axiom_testkit::TestDb;
use serde_json::json;
use uuid::Uuid;

const SUITE: &str = "catalog-store-pg";
const CONTROLS: &[&str] =
    &["DIRECTIVE-M3-CATALOG", "SOC2-CC6.1", "SOC2-CC6.3", "ISO27001-A.5.12", "ISO27001-A.8.3", "OWASP-A01", "CWE-639"];

fn record(id: &str, expected: &str, ok: bool, actual: String) {
    Evidence::new(SUITE, id).controls(CONTROLS).expected(expected).outcome(ok, actual.clone());
    assert!(ok, "{id}: expected {expected}; actual {actual}");
}

async fn tx(db: &TestDb, tenant: Uuid, principal: &str) -> TenantTx {
    let ctx = TenantContext::new(TenantId::from_uuid(tenant), principal, ActorType::Human, "corr-catalog-pg");
    db.tdb.begin_as(&ctx, &BoundPrincipal::new(principal, ActorType::Human, false)).await.unwrap()
}

fn new_asset(t: AssetType, q: &str, parent: Option<Uuid>, class: Classification) -> NewAsset {
    NewAsset {
        asset_type: t,
        qualified_name: q.into(),
        name: q.rsplit('.').next().unwrap_or(q).into(),
        description: Some(format!("Synthetic {} {q}", t.as_str())),
        parent_id: parent,
        source_id: None,
        attributes: json!({}),
        classification: class,
        domain: Some("sales".into()),
        markings: BTreeSet::new(),
    }
}

fn viewer(tenant: Uuid, id: &str, roles: &[&str], clearance: Classification, extra: Vec<RoleGrant>) -> Viewer {
    let mut p = default_policy(tenant);
    p.roles.extend(catalog_grants("analyst", "data_steward"));
    p.roles.extend(extra);
    Viewer::new(
        Subject {
            tenant_id: tenant,
            id: id.into(),
            kind: SubjectKind::Human,
            roles: roles.iter().map(|r| r.to_string()).collect(),
            attributes: BTreeMap::new(),
            clearance,
            mfa: false,
            agent_id: None,
            on_behalf_of: None,
        },
        Arc::new(p),
    )
}

#[tokio::test]
async fn assets_versions_hierarchy_and_isolation() {
    let db = TestDb::create().await;
    let (ta, tb) = (db.provision_tenant("cat-a").await, db.provision_tenant("cat-b").await);
    let mut t = tx(&db, ta, "steward-1").await;
    let src = assets::create_source(
        t.conn(),
        &NewSource {
            name: "warehouse".into(),
            source_system: "postgres".into(),
            description: None,
            connector_id: None,
            classification: Classification::Internal,
        },
        "steward-1",
    )
    .await
    .unwrap();
    let dbs =
        assets::create_asset(t.conn(), &new_asset(AssetType::Database, "wh", None, Classification::Internal), "steward-1").await.unwrap();
    let sch = assets::create_asset(t.conn(), &new_asset(AssetType::Schema, "wh.sales", Some(dbs), Classification::Internal), "steward-1")
        .await
        .unwrap();
    let tbl =
        assets::create_asset(t.conn(), &new_asset(AssetType::Table, "wh.sales.orders", Some(sch), Classification::Internal), "steward-1")
            .await
            .unwrap();
    let col = assets::create_asset(
        t.conn(),
        &new_asset(AssetType::Column, "wh.sales.orders.amount", Some(tbl), Classification::Internal),
        "steward-1",
    )
    .await
    .unwrap();
    // Column under a database: wrong parent type.
    let bad =
        assets::create_asset(t.conn(), &new_asset(AssetType::Column, "wh.amount", Some(dbs), Classification::Internal), "steward-1").await;
    // A unique violation aborts the transaction, so the duplicate runs in a savepoint.
    sqlx::query("SAVEPOINT dup").execute(t.conn()).await.unwrap();
    let dup =
        assets::create_asset(t.conn(), &new_asset(AssetType::Table, "wh.sales.orders", Some(sch), Classification::Internal), "steward-1")
            .await;
    sqlx::query("ROLLBACK TO SAVEPOINT dup").execute(t.conn()).await.unwrap();
    record(
        "CS-001-hierarchy",
        "database > schema > table > column accepted; wrong parent type 422-class Invalid; duplicate qualified name Conflict",
        matches!(bad, Err(CatalogError::Invalid(_))) && matches!(dup, Err(CatalogError::Conflict(_))) && src != Uuid::nil(),
        format!("bad={bad:?} dup={dup:?}"),
    );
    let same = assets::update_asset(t.conn(), tbl, &AssetPatch::default(), "steward-1").await.unwrap().unwrap();
    let changed = assets::update_asset(
        t.conn(),
        tbl,
        &AssetPatch { description: Some("Orders, one row per order (synthetic)".into()), ..Default::default() },
        "steward-1",
    )
    .await
    .unwrap()
    .unwrap();
    let vs = assets::versions(t.conn(), tbl).await.unwrap();
    record(
        "CS-002-versioning",
        "identical patch keeps version 1; real change -> version 2 with two immutable version rows and distinct hashes",
        !same.changed
            && same.version == 1
            && changed.changed
            && changed.version == 2
            && vs.len() == 2
            && vs[0].content_sha256 != vs[1].content_sha256,
        format!("same={same:?} changed={changed:?} versions={}", vs.len()),
    );
    t.commit().await.unwrap();
    // Version history is append-only for the runtime role.
    let mut t = tx(&db, ta, "steward-1").await;
    let tamper =
        sqlx::query("UPDATE axiom.catalog_asset_versions SET changed_by = 'mallory' WHERE asset_id = $1").bind(tbl).execute(t.conn()).await;
    let _ = t.rollback().await;
    // Tenant B sees nothing of tenant A and cannot reference it.
    let mut b = tx(&db, tb, "steward-b").await;
    let seen = assets::get_asset(b.conn(), col).await.unwrap();
    let b_tbl =
        assets::create_asset(b.conn(), &new_asset(AssetType::Table, "other.t", None, Classification::Internal), "steward-b").await.unwrap();
    let cross = lineage::add_edge(b.conn(), b_tbl, tbl, LineageLevel::Table, None, None, "steward-b").await;
    let _ = b.rollback().await;
    record(
        "CS-003-append-only-and-isolation",
        "version rows cannot be updated; another tenant's asset is missing and cannot be linked (NotFound)",
        tamper.is_err() && seen.is_none() && matches!(cross, Err(CatalogError::NotFound)),
        format!("tamper_err={} seen={} cross={cross:?}", tamper.is_err(), seen.is_some()),
    );
}

#[tokio::test]
async fn classification_propagates_through_lineage_and_hides_derived_data() {
    let db = TestDb::create().await;
    let ta = db.provision_tenant("cat-prop").await;
    let mut t = tx(&db, ta, "steward-1").await;
    let raw =
        assets::create_asset(t.conn(), &new_asset(AssetType::Table, "lake.raw_cards", None, Classification::Internal), "s").await.unwrap();
    let mid =
        assets::create_asset(t.conn(), &new_asset(AssetType::Table, "lake.card_spend", None, Classification::Internal), "s").await.unwrap();
    let rpt = assets::create_asset(t.conn(), &new_asset(AssetType::Dashboard, "bi.spend_report", None, Classification::Internal), "s")
        .await
        .unwrap();
    let mdl =
        assets::create_asset(t.conn(), &new_asset(AssetType::Model, "ml.churn_model", None, Classification::Internal), "s").await.unwrap();
    lineage::add_edge(t.conn(), raw, mid, LineageLevel::Table, None, Some("aggregate by month"), "s").await.unwrap();
    lineage::add_edge(t.conn(), mid, rpt, LineageLevel::Table, None, None, "s").await.unwrap();
    governance::assign_label(t.conn(), raw, "pci", true, LabelSource::Manual, "s").await.unwrap();
    let m = assets::get_asset(t.conn(), mid).await.unwrap().unwrap();
    let r = assets::get_asset(t.conn(), rpt).await.unwrap().unwrap();
    let ml = assets::get_asset(t.conn(), mdl).await.unwrap().unwrap();
    let labels = governance::labels(t.conn(), rpt).await.unwrap();
    record(
        "CS-010-pci-propagates-downstream",
        "pci on the raw table raises every downstream asset to restricted (origin recorded); unrelated assets unchanged",
        m.effective_classification == Classification::Restricted
            && r.effective_classification == Classification::Restricted
            && ml.effective_classification == Classification::Internal
            && labels.iter().any(|l| l.label == "pci" && l.source == "propagated" && l.origin_asset == Some(raw)),
        format!(
            "mid={:?} rpt={:?} model={:?} labels={labels:?}",
            m.effective_classification, r.effective_classification, ml.effective_classification
        ),
    );
    // A new consumer of derived data inherits the label in the same transaction.
    lineage::add_edge(t.conn(), rpt, mdl, LineageLevel::Table, None, None, "s").await.unwrap();
    let ml2 = assets::get_asset(t.conn(), mdl).await.unwrap().unwrap();
    // The analyst (clearance confidential) can no longer see derived assets; lineage from the
    // raw table's visible neighbour stops at hidden assets.
    let analyst = viewer(ta, "analyst-1", &["analyst"], Classification::Confidential, vec![]);
    let from_hidden = traverse(&mut PgLineage::new(t.conn()), &analyst, &LineageRequest::new(raw, Direction::Downstream, 5)).await.unwrap();
    governance::remove_label(t.conn(), raw, "pci", "s").await.unwrap();
    let m2 = assets::get_asset(t.conn(), mid).await.unwrap().unwrap();
    let ml3 = assets::get_asset(t.conn(), mdl).await.unwrap().unwrap();
    let visible_now = traverse(&mut PgLineage::new(t.conn()), &analyst, &LineageRequest::new(raw, Direction::Downstream, 5)).await.unwrap();
    t.commit().await.unwrap();
    record(
        "CS-011-propagation-follows-new-edges-and-withdrawal",
        "new edge inherits pci; restricted lineage is hidden from a confidential-cleared analyst (None == missing); removing the source label withdraws every propagated copy",
        ml2.effective_classification == Classification::Restricted
            && from_hidden.is_none()
            && m2.effective_classification == Classification::Internal
            && ml3.effective_classification == Classification::Internal
            && visible_now.as_ref().is_some_and(|g| g.nodes.len() == 4),
        format!(
            "ml2={:?} hidden={} m2={:?} visible_nodes={:?}",
            ml2.effective_classification,
            from_hidden.is_none(),
            m2.effective_classification,
            visible_now.map(|g| g.nodes.len())
        ),
    );
}

#[tokio::test]
async fn markings_propagate_to_derived_assets() {
    let db = TestDb::create().await;
    let ta = db.provision_tenant("cat-mark").await;
    let mut t = tx(&db, ta, "steward-1").await;
    let mut src = new_asset(AssetType::Table, "fin.ledger", None, Classification::Internal);
    src.markings = ["finance".to_string()].into_iter().collect();
    let src = assets::create_asset(t.conn(), &src, "s").await.unwrap();
    let agg = assets::create_asset(t.conn(), &new_asset(AssetType::Table, "fin.ledger_monthly", None, Classification::Internal), "s")
        .await
        .unwrap();
    let agent =
        assets::create_asset(t.conn(), &new_asset(AssetType::Agent, "ai.close_agent", None, Classification::Internal), "s").await.unwrap();
    lineage::add_edge(t.conn(), src, agg, LineageLevel::Table, None, None, "s").await.unwrap();
    lineage::add_edge(t.conn(), agg, agent, LineageLevel::Table, None, None, "s").await.unwrap();
    let a1 = assets::get_asset(t.conn(), agent).await.unwrap().unwrap();
    let bad = assets::update_asset(
        t.conn(),
        agg,
        &AssetPatch { markings: Some(["Bad Label".to_string()].into_iter().collect()), ..Default::default() },
        "s",
    )
    .await;
    // Removing the source marking withdraws it downstream.
    assets::update_asset(t.conn(), src, &AssetPatch { markings: Some(BTreeSet::new()), ..Default::default() }, "s").await.unwrap();
    let a2 = assets::get_asset(t.conn(), agent).await.unwrap().unwrap();
    t.commit().await.unwrap();
    record(
        "CS-012-markings-propagate",
        "a marking on a source table reaches every derived asset (incl. an AI agent) as an effective marking; invalid labels refused; removal withdraws it",
        a1.effective_markings.contains("finance")
            && a1.markings.is_empty()
            && a1.sec().markings.contains("finance")
            && matches!(bad, Err(CatalogError::Invalid(_)))
            && a2.effective_markings.is_empty(),
        format!("before={:?} bad={bad:?} after={:?}", a1.effective_markings, a2.effective_markings),
    );
}

#[tokio::test]
async fn governed_tags_owners_glossary_and_quality() {
    let db = TestDb::create().await;
    let ta = db.provision_tenant("cat-gov").await;
    let mut t = tx(&db, ta, "steward-1").await;
    let tbl = assets::create_asset(t.conn(), &new_asset(AssetType::Table, "wh.orders", None, Classification::Internal), "s").await.unwrap();
    governance::put_tag_policy(
        t.conn(),
        &TagPolicy {
            key: "cost_center".into(),
            description: Some("Finance cost centre (synthetic)".into()),
            allowed_values: ["cc_100".to_string(), "cc_200".to_string()].into_iter().collect(),
            assign_roles: ["data_steward".to_string()].into_iter().collect(),
        },
        "s",
    )
    .await
    .unwrap();
    let analyst: BTreeSet<String> = ["analyst".to_string()].into_iter().collect();
    let steward: BTreeSet<String> = ["data_steward".to_string()].into_iter().collect();
    let denied = governance::add_tag(t.conn(), tbl, "cost_center", "cc_100", &analyst, "a").await;
    let bad_value = governance::add_tag(t.conn(), tbl, "cost_center", "cc_999", &steward, "s").await;
    governance::add_tag(t.conn(), tbl, "cost_center", "cc_100", &steward, "s").await.unwrap();
    governance::add_tag(t.conn(), tbl, "team", "growth", &analyst, "a").await.unwrap();
    let tags = governance::tags(t.conn(), tbl).await.unwrap();
    let rm_denied = governance::remove_tag(t.conn(), tbl, "cost_center", "cc_100", &analyst).await;
    record(
        "CS-020-governed-tags",
        "governed tag: non-assigner Forbidden, disallowed value Invalid, steward assigns; free tag open; governed removal needs assigner role",
        matches!(denied, Err(CatalogError::Forbidden(_)))
            && matches!(bad_value, Err(CatalogError::Invalid(_)))
            && tags.len() == 2
            && matches!(rm_denied, Err(CatalogError::Forbidden(_))),
        format!("denied={denied:?} bad={bad_value:?} tags={tags:?} rm={rm_denied:?}"),
    );
    governance::set_owner(t.conn(), tbl, "owner-1", OwnerRole::TechnicalOwner, "s").await.unwrap();
    governance::set_owner(t.conn(), tbl, "owner-2", OwnerRole::TechnicalOwner, "s").await.unwrap();
    governance::set_owner(t.conn(), tbl, "steward-9", OwnerRole::Steward, "s").await.unwrap();
    let owners = governance::owners(t.conn(), tbl).await.unwrap();
    let row = assets::get_asset(t.conn(), tbl).await.unwrap().unwrap();
    assets::certify(t.conn(), tbl, Certification::Certified, Some("Reviewed (synthetic)"), "steward-9").await.unwrap();
    let cert = assets::get_asset(t.conn(), tbl).await.unwrap().unwrap();
    record(
        "CS-021-ownership-and-certification",
        "one technical owner (replaced), stewards listed, owner drives policy owner; certification records certifier",
        owners.len() == 2
            && row.owner.as_deref() == Some("owner-2")
            && cert.certification == Certification::Certified
            && cert.certified_by.as_deref() == Some("steward-9"),
        format!("owners={owners:?} owner={:?} cert={:?}", row.owner, cert.certification),
    );
    let g = glossary::create_glossary(t.conn(), "Commerce", Some("Synthetic commerce vocabulary"), "s").await.unwrap();
    let mut parent = None;
    let mut depth_err = None;
    for i in 0..6 {
        match glossary::create_category(t.conn(), g, parent, &format!("Level {i}"), "s").await {
            Ok(c) => parent = Some(c),
            Err(e) => depth_err = Some(e),
        }
    }
    let order = glossary::create_term(t.conn(), g, parent, "Order", "A confirmed purchase (synthetic).", "s").await.unwrap();
    let purchase = glossary::create_term(t.conn(), g, None, "Purchase", "Synonym of order (synthetic).", "s").await.unwrap();
    glossary::relate_terms(t.conn(), purchase, TermRelation::Synonym, order, "s").await.unwrap();
    glossary::relate_terms(t.conn(), order, TermRelation::Synonym, purchase, "s").await.unwrap();
    let self_rel = glossary::relate_terms(t.conn(), order, TermRelation::Related, order, "s").await;
    glossary::link_term_asset(t.conn(), order, tbl, "s").await.unwrap();
    let tree = glossary::glossary(t.conn(), g).await.unwrap().unwrap();
    let linked = glossary::asset_terms(t.conn(), tbl).await.unwrap();
    record(
        "CS-022-glossary",
        "categories nest 5 levels (6th Invalid); symmetric relation stored once; self relation Invalid; term linked to asset",
        tree.categories.len() == 5
            && matches!(depth_err, Some(CatalogError::Invalid(_)))
            && tree.relations.len() == 1
            && matches!(self_rel, Err(CatalogError::Invalid(_)))
            && linked.len() == 1,
        format!(
            "cats={} depth_err={depth_err:?} rels={} self={self_rel:?} linked={}",
            tree.categories.len(),
            tree.relations.len(),
            linked.len()
        ),
    );
    let rule =
        requests::add_rule(t.conn(), tbl, "amount not null", &RuleKind::NotNull { column: "amount".into() }, Severity::Critical, "s")
            .await
            .unwrap();
    let rule2 = requests::add_rule(t.conn(), tbl, "fresh daily", &RuleKind::Freshness { max_age_seconds: 86_400 }, Severity::Warning, "s")
        .await
        .unwrap();
    requests::record_result(t.conn(), rule, ResultStatus::Pass, &json!({"null_ratio": 0.0}), "runner").await.unwrap();
    requests::record_result(t.conn(), rule, ResultStatus::Fail, &json!({"null_ratio": 0.2}), "runner").await.unwrap();
    let sample = requests::record_result(t.conn(), rule2, ResultStatus::Fail, &json!({"sample": "000-00-0000"}), "runner").await;
    let q = requests::quality(t.conn(), tbl).await.unwrap();
    t.commit().await.unwrap();
    let mut t = tx(&db, ta, "runner").await;
    let rewrite = sqlx::query("UPDATE axiom.catalog_quality_results SET status = 'pass'").execute(t.conn()).await;
    let _ = t.rollback().await;
    record(
        "CS-023-quality",
        "latest result wins (fail, critical); never-run counted; sample values refused; results append-only",
        q.summary.failing == 1 && q.summary.critical_failures == 1 && q.summary.never_run == 1 && sample.is_err() && rewrite.is_err(),
        format!("summary={:?} sample_err={} rewrite_err={}", q.summary, sample.is_err(), rewrite.is_err()),
    );
}

#[tokio::test]
async fn access_requests_are_never_self_approved() {
    let db = TestDb::create().await;
    let ta = db.provision_tenant("cat-acc").await;
    let mut t = tx(&db, ta, "steward-1").await;
    let tbl =
        assets::create_asset(t.conn(), &new_asset(AssetType::Table, "wh.payroll", None, Classification::Confidential), "s").await.unwrap();
    t.commit().await.unwrap();
    // A request names the bound principal as requester; forging another requester fails.
    let mut a = tx(&db, ta, "alice").await;
    let forged = sqlx::query("INSERT INTO axiom.catalog_access_requests (asset_id, requester, reason) VALUES ($1, 'bob', 'x')")
        .bind(tbl)
        .execute(a.conn())
        .await;
    let _ = a.rollback().await;
    let mut a = tx(&db, ta, "alice").await;
    let req = requests::create_request(a.conn(), tbl, "alice", "Quarterly reconciliation (synthetic)").await.unwrap();
    let approve = Decision { decision: DecisionKind::Approve, note: Some("ok".into()), grant_days: Some(7) };
    let self_rust = requests::decide_request(a.conn(), req, "alice", &approve).await;
    a.commit().await.unwrap();
    // Bypass the Rust check: raw SQL self-approval by the requester's own transaction.
    let mut a = tx(&db, ta, "alice").await;
    let self_sql =
        sqlx::query("UPDATE axiom.catalog_access_requests SET status = 'approved', decided_by = 'alice', decided_at = now() WHERE id = $1")
            .bind(req)
            .execute(a.conn())
            .await;
    let _ = a.rollback().await;
    // Spoofing the decider: alice's transaction claims bob decided.
    let mut a = tx(&db, ta, "alice").await;
    let spoof =
        sqlx::query("UPDATE axiom.catalog_access_requests SET status = 'approved', decided_by = 'bob', decided_at = now() WHERE id = $1")
            .bind(req)
            .execute(a.conn())
            .await;
    let _ = a.rollback().await;
    record(
        "CS-030-no-self-approval",
        "forged requester rejected by DB; requester deciding own request refused in Rust (Forbidden) and in SQL (trigger/check); decider cannot be spoofed",
        forged.is_err() && matches!(self_rust, Err(CatalogError::Forbidden(_))) && self_sql.is_err() && spoof.is_err(),
        format!("forged={} self_rust={self_rust:?} self_sql={} spoof={}", forged.is_err(), self_sql.is_err(), spoof.is_err()),
    );
    let mut b = tx(&db, ta, "bob").await;
    let decided = requests::decide_request(b.conn(), req, "bob", &approve).await.unwrap().unwrap();
    let again = requests::decide_request(b.conn(), req, "bob", &approve).await;
    b.commit().await.unwrap();
    let mut b = tx(&db, ta, "bob").await;
    let extend = sqlx::query("UPDATE axiom.catalog_access_grants SET expires_at = expires_at + interval '1 year'").execute(b.conn()).await;
    let _ = b.rollback().await;
    let mut a = tx(&db, ta, "alice").await;
    let grants = requests::active_grants(a.conn(), "alice").await.unwrap();
    let pending = requests::list_requests(a.conn(), Some(RequestStatus::Pending), 10).await.unwrap();
    a.commit().await.unwrap();
    record(
        "CS-031-approval-grant",
        "bob approves -> one 7-day grant for alice; deciding twice Conflict; grants cannot be extended; nothing left pending",
        decided.status == RequestStatus::Approved
            && decided.grant_id.is_some()
            && matches!(again, Err(CatalogError::Conflict(_)))
            && extend.is_err()
            && grants.len() == 1
            && grants[0].granted_by == "bob"
            && pending.is_empty(),
        format!("decided={decided:?} again={again:?} extend_err={} grants={}", extend.is_err(), grants.len()),
    );
}

fn discovery_payload(fields: &[(&str, &[&str])], complete: bool, snapshot: &str) -> SchemaDiscoveredV1 {
    serde_json::from_value(json!({
        "source_name": "crm_primary",
        "snapshot_id": snapshot,
        "complete": complete,
        "objects": [{
            "name": "contact",
            "kind": "standard",
            "primary_key": ["id"],
            "fields": fields.iter().map(|(n, hints)| json!({"name": n, "data_type": "string", "classification_hints": hints})).collect::<Vec<_>>()
        }]
    }))
    .unwrap()
}

#[tokio::test]
async fn discovery_is_idempotent_and_search_respects_visibility() {
    let db = TestDb::create().await;
    let ta = db.provision_tenant("cat-disc").await;
    let mut t = tx(&db, ta, "connector-svc").await;
    assets::create_source(
        t.conn(),
        &NewSource {
            name: "crm_primary".into(),
            source_system: "crm".into(),
            description: None,
            connector_id: Some("conn-1".into()),
            classification: Classification::Internal,
        },
        "s",
    )
    .await
    .unwrap();
    let e1 = Uuid::now_v7();
    let p1 = discovery_payload(&[("id", &[]), ("email", &["pii"]), ("phone", &[])], true, "snap-1");
    let r1 = discovery::ingest(t.conn(), e1, &p1, "connector-svc").await.unwrap();
    let r1b = discovery::ingest(t.conn(), e1, &p1, "connector-svc").await.unwrap();
    let p2 = discovery_payload(&[("id", &[]), ("email", &["pii"])], true, "snap-2");
    let r2 = discovery::ingest(t.conn(), Uuid::now_v7(), &p2, "connector-svc").await.unwrap();
    let email = assets::asset_by_qualified_name(t.conn(), "crm_primary/contact/email").await.unwrap().unwrap();
    let phone = assets::asset_by_qualified_name(t.conn(), "crm_primary/contact/phone").await.unwrap().unwrap();
    let email_labels = governance::labels(t.conn(), email.id).await.unwrap();
    // A hand-curated asset with a colliding qualified name is never overwritten by a connector.
    let mut hand = new_asset(AssetType::Table, "crm_primary/account", None, Classification::Internal);
    hand.domain = None;
    assets::create_asset(t.conn(), &hand, "s").await.unwrap();
    let hijack: SchemaDiscoveredV1 = serde_json::from_value(json!({
        "source_name": "crm_primary", "snapshot_id": "snap-3",
        "objects": [{"name": "account", "fields": []}]
    }))
    .unwrap();
    let hj = discovery::ingest(t.conn(), Uuid::now_v7(), &hijack, "connector-svc").await;
    record(
        "CS-040-discovery-consumer",
        "first event creates table + 3 columns; redelivery is a no-op duplicate; complete snapshot soft-removes the missing column; pii hint attached as discovered; curated assets not hijacked",
        r1.created == 4
            && r1b.duplicate
            && r2.removed == 1
            && phone.status == axiom_catalog::model::AssetStatus::Removed
            && email_labels.iter().any(|l| l.label == "pii" && l.source == "discovered")
            && email.effective_classification == Classification::Confidential
            && matches!(hj, Err(CatalogError::Conflict(_))),
        format!("r1={r1:?} r1b={r1b:?} r2={r2:?} phone={:?} labels={email_labels:?} hijack={hj:?}", phone.status),
    );
    // Search: a restricted asset and a description-only match.
    assets::create_asset(t.conn(), &new_asset(AssetType::Table, "vault.secret_ledger", None, Classification::Restricted), "s")
        .await
        .unwrap();
    let mut desc_only = new_asset(AssetType::Table, "wh.t_9", None, Classification::Internal);
    desc_only.description = Some("contains ledger totals".into());
    assets::create_asset(t.conn(), &desc_only, "s").await.unwrap();
    let analyst = viewer(ta, "analyst-1", &["analyst"], Classification::Confidential, vec![]);
    let limited = viewer(
        ta,
        "limited-1",
        &["limited"],
        Classification::Confidential,
        vec![RoleGrant {
            id: "limited-assets".into(),
            role: "limited".into(),
            resource_type: ASSET_RESOURCE.into(),
            verbs: [Verb::Read, Verb::List].into_iter().collect(),
            max_classification: Classification::Confidential,
            conditions: vec![],
            fields: FieldRule::Only(["tags".to_string()].into_iter().collect()),
        }],
    );
    let q = |s: &str| SearchQuery { q: Some(s.into()), limit: 50, ..Default::default() };
    let (a_hits, _) = search(t.conn(), &analyst, &q("ledger")).await.unwrap();
    let (l_hits, _) = search(t.conn(), &limited, &q("ledger")).await.unwrap();
    let (removed_hits, _) = search(t.conn(), &analyst, &q("phone")).await.unwrap();
    let (pii, _) = search(t.conn(), &limited, &SearchQuery { label: Some("pii".into()), limit: 10, ..Default::default() }).await.unwrap();
    t.commit().await.unwrap();
    let names = |h: &Vec<axiom_catalog_store_pg::search::SearchHit>| h.iter().map(|x| x.asset.qualified_name.clone()).collect::<Vec<_>>();
    record(
        "CS-050-search-visibility",
        "restricted asset never returned; description-only match returned only to callers who may see descriptions; removed assets excluded; label filter needs label visibility",
        names(&a_hits) == vec!["wh.t_9".to_string()] && l_hits.is_empty() && removed_hits.is_empty() && pii.is_empty(),
        format!("analyst={:?} limited={:?} removed={:?} pii={:?}", names(&a_hits), names(&l_hits), names(&removed_hits), names(&pii)),
    );
}
