//! CI-only synthetic catalog for the frontend e2e suite. Written through the PUBLIC
//! `axiom-catalog-store-pg` API inside one tenant-bound transaction opened as a synthetic data-steward
//! principal (the store applies RLS, validation, versioning and lineage label/marking propagation).
//! Nothing here is mounted as a route; it runs once at host start-up against the fresh test database.
//!
//! Shape (all names synthetic):
//!   sources  crm_synthetic (crm), erp_synthetic (erp)
//!   tables   crm.accounts, crm.opportunities                          (internal, domain sales)
//!            erp.invoices                                             (confidential, marking "finance")
//!   views    sales.pipeline_summary  <- accounts, opportunities
//!            finance.receivables     <- invoices                       (inherits "finance" by lineage)
//!   dashb.   Pipeline dashboard      <- pipeline_summary
//!            Revenue overview        <- pipeline_summary, receivables  (inherits "finance" by lineage)
//!   glossary "Commercial terms (synthetic)": Account, Pipeline, Receivable (+ relations, asset links)
//! A caller without the "finance" marking must never see invoices, receivables or Revenue overview:
//! not in search, not in lineage around pipeline_summary, not in glossary term links.
use std::collections::BTreeSet;

use axiom_authorization::Classification;
use axiom_catalog::glossary::TermRelation;
use axiom_catalog::lineage::LineageLevel;
use axiom_catalog::model::{AssetType, Certification, NewAsset, NewSource, OwnerRole};
use axiom_catalog_store_pg::{assets, glossary, governance, lineage};
use axiom_tenancy::{ActorType, BoundPrincipal, TenantContext, TenantDb, TenantId};
use serde_json::json;
use uuid::Uuid;

const STEWARD: &str = "e2e-synthetic-data-steward";

fn e<E: std::fmt::Display>(x: E) -> String {
    x.to_string()
}

fn source(name: &str, system: &str) -> NewSource {
    NewSource {
        name: name.into(),
        source_system: system.into(),
        description: Some(format!("Synthetic {system} source for UI tests")),
        connector_id: None,
        classification: Classification::Internal,
    }
}

#[allow(clippy::too_many_arguments)]
fn asset(
    t: AssetType,
    qn: &str,
    name: &str,
    desc: &str,
    source: Option<Uuid>,
    class: Classification,
    domain: &str,
    markings: &[&str],
) -> NewAsset {
    NewAsset {
        asset_type: t,
        qualified_name: qn.into(),
        name: name.into(),
        description: Some(desc.into()),
        parent_id: None,
        source_id: source,
        attributes: json!({ "synthetic": true }),
        classification: class,
        domain: Some(domain.into()),
        markings: markings.iter().map(|m| m.to_string()).collect::<BTreeSet<_>>(),
    }
}

/// Seed the synthetic catalog for `tenant`. Returns a one-line summary for the host log.
pub async fn seed(tdb: &TenantDb, tenant: Uuid) -> Result<String, String> {
    let ctx = TenantContext::new(TenantId::from_uuid(tenant), STEWARD, ActorType::Human, "e2e-catalog-seed");
    let mut tx = tdb.begin_as(&ctx, &BoundPrincipal::new(STEWARD, ActorType::Human, false)).await.map_err(e)?;
    let c = tx.conn();

    let crm = assets::create_source(c, &source("crm_synthetic", "crm"), STEWARD).await.map_err(e)?;
    let erp = assets::create_source(c, &source("erp_synthetic", "erp"), STEWARD).await.map_err(e)?;

    use AssetType::{Dashboard, Table, View};
    use Classification::{Confidential, Internal};
    let accounts = assets::create_asset(
        c,
        &asset(Table, "crm.accounts", "accounts", "Synthetic customer accounts", Some(crm), Internal, "sales", &[]),
        STEWARD,
    )
    .await
    .map_err(e)?;
    let opps = assets::create_asset(
        c,
        &asset(Table, "crm.opportunities", "opportunities", "Synthetic sales opportunities", Some(crm), Internal, "sales", &[]),
        STEWARD,
    )
    .await
    .map_err(e)?;
    let invoices = assets::create_asset(
        c,
        &asset(Table, "erp.invoices", "invoices", "Synthetic invoices (finance only)", Some(erp), Confidential, "finance", &["finance"]),
        STEWARD,
    )
    .await
    .map_err(e)?;
    let pipeline = assets::create_asset(
        c,
        &asset(View, "sales.pipeline_summary", "pipeline_summary", "Open pipeline by stage (synthetic)", None, Internal, "sales", &[]),
        STEWARD,
    )
    .await
    .map_err(e)?;
    let receivables = assets::create_asset(
        c,
        &asset(View, "finance.receivables", "receivables", "Open receivables (synthetic)", None, Internal, "finance", &[]),
        STEWARD,
    )
    .await
    .map_err(e)?;
    let pipe_dash = assets::create_asset(
        c,
        &asset(Dashboard, "bi.pipeline_dashboard", "Pipeline dashboard", "Pipeline dashboard (synthetic)", None, Internal, "sales", &[]),
        STEWARD,
    )
    .await
    .map_err(e)?;
    let revenue = assets::create_asset(
        c,
        &asset(Dashboard, "bi.revenue_overview", "Revenue overview", "Revenue and receivables (synthetic)", None, Internal, "finance", &[]),
        STEWARD,
    )
    .await
    .map_err(e)?;

    for (s, t, how) in [
        (accounts, pipeline, "join accounts"),
        (opps, pipeline, "aggregate open opportunities by stage"),
        (pipeline, pipe_dash, "dashboard query"),
        (invoices, receivables, "filter unpaid invoices"),
        (receivables, revenue, "dashboard query"),
        (pipeline, revenue, "dashboard query"),
    ] {
        lineage::add_edge(c, s, t, LineageLevel::Table, None, Some(how), STEWARD).await.map_err(e)?;
    }

    assets::certify(c, pipeline, Certification::Certified, Some("Reviewed by the synthetic steward"), STEWARD).await.map_err(e)?;
    governance::set_owner(c, pipeline, STEWARD, OwnerRole::Steward, STEWARD).await.map_err(e)?;

    let g = glossary::create_glossary(c, "Commercial terms (synthetic)", Some("Synthetic business terms for UI tests"), STEWARD)
        .await
        .map_err(e)?;
    let sales = glossary::create_category(c, g, None, "Sales", STEWARD).await.map_err(e)?;
    let fin = glossary::create_category(c, g, None, "Finance", STEWARD).await.map_err(e)?;
    let t_account = glossary::create_term(c, g, Some(sales), "Account", "A customer organisation we sell to (synthetic).", STEWARD)
        .await
        .map_err(e)?;
    let t_pipeline =
        glossary::create_term(c, g, Some(sales), "Pipeline", "Open opportunities expected to close, by stage (synthetic).", STEWARD)
            .await
            .map_err(e)?;
    let t_recv = glossary::create_term(c, g, Some(fin), "Receivable", "Invoiced amount not yet paid (synthetic).", STEWARD)
        .await
        .map_err(e)?;
    glossary::relate_terms(c, t_pipeline, TermRelation::Related, t_account, STEWARD).await.map_err(e)?;
    glossary::relate_terms(c, t_recv, TermRelation::SeeAlso, t_account, STEWARD).await.map_err(e)?;
    glossary::link_term_asset(c, t_account, accounts, STEWARD).await.map_err(e)?;
    glossary::link_term_asset(c, t_pipeline, pipeline, STEWARD).await.map_err(e)?;
    glossary::link_term_asset(c, t_pipeline, pipe_dash, STEWARD).await.map_err(e)?;
    glossary::link_term_asset(c, t_recv, receivables, STEWARD).await.map_err(e)?;
    glossary::link_term_asset(c, t_recv, invoices, STEWARD).await.map_err(e)?;

    tx.commit().await.map_err(e)?;
    Ok(format!("catalog seed: 2 sources, 7 assets, 6 lineage edges, glossary {g} with 3 terms"))
}
