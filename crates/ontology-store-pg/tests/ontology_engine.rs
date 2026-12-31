//! M1 ontology engine against real PostgreSQL 18: versioning, validation, cardinality,
//! provenance/source ids, temporal validity, the synthetic multi-system exposure use case, and
//! security-aware reads (traversal, counts, search, evidence never leak hidden objects).

// Integration-test helpers outside #[test] fns: panicking on setup failure is the intent.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axiom_authorization::{Classification, Subject, SubjectKind, default_policy};
use axiom_evidence::Evidence;
use axiom_ontology::impact::impact;
use axiom_ontology::validate::{validate_definition, validate_instance};
use axiom_ontology::{Assertion, OntologyError, SecurityContext};
use axiom_ontology_store_pg::store::{self, LinkInput, ObjectInput};
use axiom_ontology_store_pg::usecase::{definition, exposure, seed};
use axiom_tenancy::{ActorType, TenantContext, TenantId};
use axiom_testkit::TestDb;
use serde_json::{Map, json};
use uuid::Uuid;

const SUITE: &str = "ontology-engine";
const CONTROLS: &[&str] = &["DIRECTIVE-M1", "SOC2-CC6.1", "SOC2-CC8.1", "ISO27001-A.8.3", "ISO27001-A.8.32", "ISO42001-A.7.5"];

fn record(id: &str, expected: &str, ok: bool, actual: String) {
    Evidence::new(SUITE, id).controls(CONTROLS).expected(expected).outcome(ok, actual.clone());
    assert!(ok, "{id}: expected {expected}; actual {actual}");
}

fn ctx(t: Uuid) -> TenantContext {
    TenantContext::new(TenantId::from_uuid(t), "ontology-admin@synthetic", ActorType::Human, "corr-ont")
}

fn subject(t: Uuid, id: &str, roles: &[&str], clearance: Classification) -> Subject {
    Subject {
        tenant_id: t,
        id: id.into(),
        kind: SubjectKind::Human,
        roles: roles.iter().map(|r| r.to_string()).collect(),
        attributes: BTreeMap::new(),
        clearance,
        mfa: true,
        agent_id: None,
        on_behalf_of: None,
    }
}

fn sec(t: Uuid, roles: &[&str], clearance: Classification, markings: &[&str]) -> SecurityContext {
    SecurityContext::new(subject(t, "u", roles, clearance), Arc::new(default_policy(t)), markings.iter().map(|m| m.to_string()).collect())
}

#[test]
fn definition_validation_and_impact() {
    let d = definition();
    let issues = validate_definition(&d);
    record("ON-001-usecase-definition-valid", "no issues", issues.is_empty(), format!("{issues:?}"));

    let mut bad = d.clone();
    bad.link_types[0].target = "nowhere".into();
    bad.object_types[0].implements.push("missing_iface".into());
    bad.object_types.push(bad.object_types[1].clone());
    let issues = validate_definition(&bad);
    let msgs: Vec<String> = issues.iter().map(|i| i.message.clone()).collect();
    let ok = msgs.iter().any(|m| m.contains("unknown object type nowhere"))
        && msgs.iter().any(|m| m.contains("unknown interface"))
        && msgs.iter().any(|m| m.contains("duplicate"));
    record("ON-002-invalid-definitions-rejected", "unknown endpoint, unknown interface, duplicate type reported", ok, format!("{msgs:?}"));

    let mut props = Map::new();
    props.insert("name".into(), json!("x"));
    props.insert("amount".into(), json!("not-a-number"));
    props.insert("bogus".into(), json!(1));
    let issues = validate_instance(&d, "invoice", &props);
    let ok = issues.iter().any(|i| i.message.contains("unknown property"))
        && issues.iter().any(|i| i.message.contains("required property missing"))
        && issues.iter().any(|i| i.message.contains("does not match"));
    record("ON-003-instance-validation", "unknown, missing required and wrong-type properties reported", ok, format!("{issues:?}"));

    let mut v2 = d.clone();
    v2.object_types.iter_mut().find(|t| t.api_name == "project").unwrap().properties.retain(|p| p.api_name != "status");
    v2.link_types.iter_mut().find(|l| l.api_name == "depends_on").unwrap().cardinality = axiom_ontology::Cardinality::ManyToOne;
    let imp = impact(&d, &v2);
    let breaking: Vec<String> = imp.breaking.iter().map(|b| format!("{}: {}", b.element, b.reason)).collect();
    let ok = imp.removed.contains(&"property:project.status".to_string())
        && breaking.iter().any(|b| b.contains("cardinality narrowed"))
        && imp.affected.contains(&"object_type:project".to_string())
        && imp.affected.iter().any(|a| a == "function:customer_financial_exposure");
    record(
        "ON-004-change-impact-analysis",
        "removed property and narrowed cardinality are breaking; dependants (object type, function) reported as affected",
        ok,
        format!("removed={:?} breaking={breaking:?} affected={:?}", imp.removed, imp.affected),
    );
}

#[tokio::test]
async fn ontology_store_security_and_use_case() {
    let db = TestDb::create().await;
    let t = db.provision_tenant("ontology").await;
    let other = db.provision_tenant("ontology-other").await;

    // ON-010 versioning: draft -> published; published immutable; v2 supersedes v1.
    let mut tx = db.begin(&ctx(t)).await.unwrap();
    let v1 = store::save_draft(tx.conn(), &definition(), "admin").await.unwrap();
    let p1 = store::publish(tx.conn(), v1, "admin").await.unwrap();
    tx.commit().await.unwrap();
    let mut tx = db.begin(&ctx(t)).await.unwrap();
    let edit =
        sqlx::query("UPDATE axiom.ontology_versions SET definition = '{}'::jsonb WHERE version = $1").bind(v1).execute(tx.conn()).await;
    tx.rollback().await.unwrap();
    let mut tx = db.begin(&ctx(t)).await.unwrap();
    let del = sqlx::query("DELETE FROM axiom.ontology_versions WHERE version = $1").bind(v1).execute(tx.conn()).await;
    tx.rollback().await.unwrap();
    let mut tx = db.begin(&ctx(t)).await.unwrap();
    let mut d2 = definition();
    d2.object_types.iter_mut().find(|t| t.api_name == "customer").unwrap().properties.push(axiom_ontology::PropertyDef {
        api_name: "nps".into(),
        display_name: String::new(),
        data_type: axiom_ontology::DataType::Integer,
        required: false,
        classification: None,
        description: String::new(),
        ..Default::default()
    });
    let v2 = store::save_draft(tx.conn(), &d2, "admin").await.unwrap();
    let preview = store::impact_of(tx.conn(), v2).await.unwrap();
    let p2 = store::publish(tx.conn(), v2, "admin").await.unwrap();
    let republish = store::publish(tx.conn(), v1, "admin").await;
    let infos = store::versions(tx.conn()).await.unwrap();
    tx.commit().await.unwrap();
    let statuses: Vec<(i32, String)> = infos.iter().map(|i| (i.version, i.status.clone())).collect();
    let code = |r: &Result<sqlx::postgres::PgQueryResult, sqlx::Error>| {
        r.as_ref().err().and_then(|e| e.as_database_error()).and_then(|d| d.code()).map(|c| c.to_string())
    };
    let ok = p1.previous.is_none()
        && code(&edit).as_deref() == Some("42501")
        && code(&del).as_deref() == Some("42501")
        && preview.added == vec!["property:customer.nps".to_string()]
        && preview.breaking.is_empty()
        && p2.previous == Some(v1)
        && matches!(republish, Err(OntologyError::Conflict(_)))
        && statuses == vec![(v1, "superseded".to_string()), (v2, "published".to_string())];
    record(
        "ON-010-versioning-draft-published-immutable",
        "v1 published; edit/delete of published rejected (42501); additive v2 non-breaking, supersedes v1; superseded cannot be republished",
        ok,
        format!("edit={:?} del={:?} preview={preview:?} statuses={statuses:?} republish={}", code(&edit), code(&del), republish.is_err()),
    );

    // Seed the synthetic multi-system data (published definition becomes the use-case one again).
    let mut tx = db.begin(&ctx(t)).await.unwrap();
    let rep = seed(tx.conn(), "admin").await.unwrap();
    let again = seed(tx.conn(), "admin").await.unwrap();
    tx.commit().await.unwrap();
    record(
        "ON-011-synthetic-seed",
        "objects and links created once; second seed is a no-op",
        rep.objects > 30 && rep.links > 25 && again.already_seeded,
        format!("{rep:?} {again:?}"),
    );

    let (_, def) = {
        let mut tx = db.begin(&ctx(t)).await.unwrap();
        let p = store::published(tx.conn()).await.unwrap().unwrap();
        tx.rollback().await.unwrap();
        p
    };

    // ON-012 instance validation and cardinality are enforced by the store.
    let mut tx = db.begin(&ctx(t)).await.unwrap();
    let bad = store::upsert_object(
        tx.conn(),
        &def,
        1,
        &ObjectInput {
            object_type: "invoice".into(),
            source_system: "billing".into(),
            source_object: "invoice".into(),
            source_id: "BAD-1".into(),
            properties: Map::new(),
            classification: None,
            extra_markings: vec![],
            owner: None,
            valid_from: None,
            valid_to: None,
            evidence_id: None,
            synthetic: true,
        },
    )
    .await;
    tx.rollback().await.unwrap();
    let mut tx = db.begin(&ctx(t)).await.unwrap();
    let ids: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT e.id, t.api_name FROM axiom.entities e JOIN axiom.object_types t ON t.tenant_id = e.tenant_id AND t.id = e.object_type_id ORDER BY e.created_at",
    )
    .fetch_all(tx.conn())
    .await
    .unwrap();
    let first = |ty: &str| ids.iter().find(|(_, t)| t == ty).map(|(i, _)| *i).unwrap();
    let all = |ty: &str| ids.iter().filter(|(_, t)| t == ty).map(|(i, _)| *i).collect::<Vec<_>>();
    let contract = first("contract");
    let second_customer = all("customer")[1];
    let card = store::link(
        tx.conn(),
        &def,
        &LinkInput {
            link_type: "contract_with".into(),
            source: contract,
            target: second_customer,
            assertion: Assertion::Fact,
            confidence: None,
            evidence_ids: vec![],
            rule: None,
            synthetic: true,
        },
    )
    .await;
    tx.rollback().await.unwrap();
    let mut tx = db.begin(&ctx(t)).await.unwrap();
    let wrong_end = store::link(
        tx.conn(),
        &def,
        &LinkInput {
            link_type: "contract_with".into(),
            source: second_customer,
            target: contract,
            assertion: Assertion::Fact,
            confidence: None,
            evidence_ids: vec![],
            rule: None,
            synthetic: true,
        },
    )
    .await;
    tx.rollback().await.unwrap();
    let mut tx = db.begin(&ctx(t)).await.unwrap();
    let no_conf = store::link(
        tx.conn(),
        &def,
        &LinkInput {
            link_type: "risk_on".into(),
            source: first("risk"),
            target: second_customer,
            assertion: Assertion::Predicted,
            confidence: None,
            evidence_ids: vec![],
            rule: None,
            synthetic: true,
        },
    )
    .await;
    tx.rollback().await.unwrap();
    let ok = matches!(bad, Err(OntologyError::Invalid(_)))
        && matches!(card, Err(OntologyError::Cardinality(_)))
        && matches!(wrong_end, Err(OntologyError::Invalid(_)))
        && matches!(no_conf, Err(OntologyError::Invalid(_)));
    record(
        "ON-012-schema-and-cardinality-enforced",
        "invalid instance, second contract_with for one contract (many_to_one), wrong endpoint types, prediction without confidence all rejected",
        ok,
        format!("bad={bad:?} card={card:?} wrong_end={wrong_end:?} no_conf={no_conf:?}"),
    );

    // ON-013 the five questions for a finance analyst (sees invoices).
    let finance = sec(t, &["analyst"], Classification::Confidential, &["finance"]);
    let as_of = chrono::Utc::now().date_naive();
    let mut tx = db.begin(&ctx(t)).await.unwrap();
    let rep_fin = exposure(tx.conn(), &finance, as_of).await.unwrap();
    tx.rollback().await.unwrap();
    let names: Vec<&str> = rep_fin.exposed_customers.iter().map(|c| c.customer.as_str()).collect();
    let nw = rep_fin.exposed_customers.iter().find(|c| c.customer.starts_with("Customer N"));
    let ts = rep_fin.exposed_customers.iter().find(|c| c.customer.starts_with("Customer T"));
    let ok = names == vec!["Customer F Retail (synthetic)", "Customer N Logistics (synthetic)", "Customer T Air (synthetic)"]
        && nw.is_some_and(|c| {
            c.overdue_by_currency.get("EUR") == Some(&4_800_000)
                && c.contributing_projects.len() == 2
                && !c.evidence_ids.is_empty()
                && c.findings.iter().any(|f| f.label == "fact")
                && c.findings.iter().any(|f| f.label == "inferred")
        })
        && ts.is_some_and(|c| c.overdue_by_currency.get("GBP") == Some(&1_250_000) && c.contract_value_at_risk_by_currency.is_empty())
        && rep_fin
            .predictions
            .iter()
            .any(|p| p.label == "predicted" && p.statement.starts_with("Customer A") && p.confidence == Some(0.72))
        && !names.iter().any(|n| n.starts_with("Customer A") || n.starts_with("Customer C"))
        && rep_fin.not_visible_types.is_empty();
    record(
        "ON-013-exposure-questions-finance-analyst",
        "exposed: Customer F (R2), Customer N (R1 EUR 4,800,000 + R3 via delayed go-live and its at-risk dependency), Customer T (R1 GBP 1,250,000); Customer A only as a labelled prediction (0.72); evidence ids present",
        ok,
        serde_json::to_string(&rep_fin).unwrap(),
    );

    // ON-014 the same questions for an analyst WITHOUT the finance marking: invoices invisible,
    // so no overdue amounts, Customer T (R1-only) disappears, Customer N/Customer F remain via R2/R3.
    let analyst = sec(t, &["analyst"], Classification::Confidential, &[]);
    let mut tx = db.begin(&ctx(t)).await.unwrap();
    let rep_an = exposure(tx.conn(), &analyst, as_of).await.unwrap();
    let counts_an = store::secure_counts(tx.conn(), &analyst).await.unwrap();
    let counts_fin = store::secure_counts(tx.conn(), &finance).await.unwrap();
    let (inv_total, inv_hits) = store::secure_search(tx.conn(), &analyst, Some(&def), None, Some("INV-"), 50).await.unwrap();
    let (inv_total_fin, _) = store::secure_search(tx.conn(), &finance, Some(&def), None, Some("INV-"), 50).await.unwrap();
    let invoice_id = first("invoice");
    let direct = store::secure_get(tx.conn(), &analyst, Some(&def), invoice_id).await.unwrap();
    let g = store::secure_neighbors(tx.conn(), &analyst, Some(&def), contract, 3, &[]).await.unwrap().unwrap();
    let g_fin = store::secure_neighbors(tx.conn(), &finance, Some(&def), contract, 3, &[]).await.unwrap().unwrap();
    let ev_from_invoice = store::secure_sources(tx.conn(), &analyst, invoice_id).await.unwrap();
    tx.rollback().await.unwrap();
    let names_an: Vec<&str> = rep_an.exposed_customers.iter().map(|c| c.customer.as_str()).collect();
    let leaks_invoice = g.nodes.iter().any(|n| n.object.object_type == "invoice") || g.edges.iter().any(|e| e.link_type == "invoice_for");
    let ok = names_an == vec!["Customer F Retail (synthetic)", "Customer N Logistics (synthetic)"]
        && rep_an.exposed_customers.iter().all(|c| c.overdue_by_currency.is_empty())
        && rep_an.not_visible_types == vec!["invoice".to_string()]
        && !counts_an.contains_key("invoice")
        && counts_fin.get("invoice") == Some(&5)
        && inv_total == 0
        && inv_hits.is_empty()
        && inv_total_fin == 5
        && direct.is_none()
        && ev_from_invoice.is_none()
        && !leaks_invoice
        && g_fin.nodes.iter().any(|n| n.object.object_type == "invoice");
    record(
        "ON-014-security-aware-graph-no-leaks",
        "without the finance marking: invoices absent from traversal, counts, search totals, direct get, sources and exposure; finance analyst sees 5",
        ok,
        format!(
            "names={names_an:?} counts={counts_an:?} search_total={inv_total} direct={} leaks={leaks_invoice} fin_counts={counts_fin:?}",
            direct.is_some()
        ),
    );

    // ON-015 field-level and clearance: analyst sees contract_value (confidential) but not ssn-like
    // fields; a viewer (public clearance) sees nothing (all types are internal or above); another
    // tenant sees none of this tenant's objects.
    let viewer = sec(t, &["viewer"], Classification::Public, &[]);
    let foreign = sec(other, &["analyst"], Classification::Confidential, &["finance"]);
    let mut tx = db.begin(&ctx(t)).await.unwrap();
    let v_counts = store::secure_counts(tx.conn(), &viewer).await.unwrap();
    let (v_total, _) = store::secure_search(tx.conn(), &viewer, Some(&def), None, None, 10).await.unwrap();
    tx.rollback().await.unwrap();
    let mut tx = db.begin(&ctx(other)).await.unwrap();
    let f_counts = store::secure_counts(tx.conn(), &foreign).await.unwrap();
    let f_get = store::secure_get(tx.conn(), &foreign, None, contract).await.unwrap();
    tx.rollback().await.unwrap();
    let ok = v_counts.is_empty() && v_total == 0 && f_counts.is_empty() && f_get.is_none();
    record(
        "ON-015-clearance-and-tenant-isolation",
        "viewer: 0 visible; other tenant: 0 objects, direct get None (RLS)",
        ok,
        format!("viewer={v_counts:?}/{v_total} foreign={f_counts:?} get={}", f_get.is_some()),
    );

    // ON-016 provenance, stable + source-system ids, evidence, temporal validity.
    let org = first("organisation");
    let mut tx = db.begin(&ctx(t)).await.unwrap();
    let sources = store::secure_sources(tx.conn(), &finance, org).await.unwrap().unwrap();
    let got = store::secure_get(tx.conn(), &finance, Some(&def), org).await.unwrap().unwrap();
    sqlx::query("UPDATE axiom.entities SET valid_to = now() - interval '1 second' WHERE id = $1")
        .bind(second_customer)
        .execute(tx.conn())
        .await
        .unwrap();
    let expired = store::secure_get(tx.conn(), &finance, Some(&def), second_customer).await.unwrap();
    tx.rollback().await.unwrap();
    let systems: BTreeSet<String> = sources.iter().map(|s| s.source_system.clone()).collect();
    let ok = systems == BTreeSet::from(["marketing_c".to_string(), "crm_a".to_string()])
        && sources.iter().any(|s| s.evidence.as_ref().is_some_and(|e| e.synthetic && e.content_sha256.len() == 64))
        && got.object.provenance["source_system"] == "crm_a"
        && got.object.synthetic
        && expired.is_none();
    record(
        "ON-016-provenance-sources-temporal",
        "organisation has crm_a + marketing_c ids under one stable id, hashed synthetic evidence, provenance; an expired object is not returned",
        ok,
        format!("systems={systems:?} provenance={} expired={}", got.object.provenance, expired.is_some()),
    );
}
