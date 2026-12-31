//! First business use case: customer financial exposure across multiple (synthetic) systems.
//!
//! Systems represented (all data SYNTHETIC, flagged `synthetic = true` and named "(synthetic)";
//! customers use phonetic-alphabet placeholder names and do not refer to any real organisation):
//! "CRM A" (Account, Contact, Contract, Opportunity), "Marketing C" (companies, contacts),
//! "CS platform B" (Company, Person, CTA), a billing system (invoices), a delivery tool (projects),
//! a support desk (tickets) and product telemetry (usage). Field mappings are modelled
//! on the publicly documented object and field names of common CRM, customer-success and marketing
//! platforms (see the connector manifests); system identifiers here are generic.
//!
//! Deterministic rules (no model involved), evaluated ONLY over objects the caller may see:
//! * R1 overdue exposure (FACT): unpaid invoices with `days_overdue > 0`, summed per currency.
//! * R2 renewal risk (INFERRED): active contract ending within 120 days of `as_of` for a customer
//!   whose health score is below 60.
//! * R3 delivery risk (INFERRED): active contract delivered by a project that is `at_risk` or
//!   `delayed` with a contractual milestone, or that depends (transitively) on such a project.
//! * Predictions (PREDICTED) are reported separately and never added to exposure amounts.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{Duration, NaiveDate, Utc};
use serde::Serialize;
use serde_json::{Map, Value, json};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::store::{self, EvidenceInput, LinkInput, ObjectInput};
use axiom_ontology::model::*;
use axiom_ontology::security::SecurityContext;
use axiom_ontology::{OntologyError, VisibleObject};

fn p(name: &str, t: DataType, required: bool) -> PropertyDef {
    PropertyDef {
        api_name: name.into(),
        display_name: String::new(),
        data_type: t,
        required,
        classification: None,
        description: String::new(),
        ..Default::default()
    }
}
fn pc(name: &str, t: DataType, class: &str) -> PropertyDef {
    PropertyDef { classification: Some(class.into()), ..p(name, t, false) }
}
fn en(v: &[&str]) -> DataType {
    DataType::Enum { values: v.iter().map(|s| s.to_string()).collect() }
}
fn map(system: &str, object: &str, f: &[(&str, &str)]) -> SourceMapping {
    SourceMapping { system: system.into(), object: object.into(), fields: f.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect() }
}
fn ot(name: &str, props: Vec<PropertyDef>, class: &str, markings: &[&str], maps: Vec<SourceMapping>) -> ObjectType {
    ObjectType {
        api_name: name.into(),
        display_name: String::new(),
        properties: props,
        shared_properties: vec!["name".into()],
        implements: vec!["named".into()],
        classification: class.into(),
        markings: markings.iter().map(|s| s.to_string()).collect(),
        title_property: Some("name".into()),
        source_mappings: maps,
    }
}
fn lt(name: &str, s: &str, t: &str, c: Cardinality, a: &[Assertion]) -> LinkType {
    LinkType {
        api_name: name.into(),
        display_name: String::new(),
        source: s.into(),
        target: t.into(),
        cardinality: c,
        allowed_assertions: a.to_vec(),
        ..Default::default()
    }
}
fn named(l: LinkType, forward: &str, inverse: &str) -> LinkType {
    LinkType { forward_name: Some(forward.into()), inverse_name: Some(inverse.into()), ..l }
}

/// The customer-exposure ontology (business definition, independent of storage).
pub fn definition() -> OntologyDefinition {
    use Assertion::*;
    use Cardinality::*;
    use DataType as D;
    OntologyDefinition {
        shared_properties: vec![p("name", D::String, true)],
        interfaces: vec![Interface { api_name: "named".into(), display_name: "Named".into(), properties: vec!["name".into()] }],
        object_types: vec![
            ot(
                "organisation",
                vec![p("domain", D::String, false), p("industry", D::String, false), p("region", en(&["emea", "amer", "apac"]), false)],
                "internal",
                &[],
                vec![
                    map("crm_a", "Account", &[("name", "Name"), ("industry", "Industry")]),
                    map("marketing_c", "companies", &[("name", "name"), ("domain", "domain")]),
                ],
            ),
            ot(
                "customer",
                vec![
                    p("segment", en(&["enterprise", "mid_market", "smb"]), false),
                    pc("arr", D::Money, "confidential"),
                    p("currency", en(&["EUR", "USD", "GBP"]), false),
                    p("health_score", D::Integer, false),
                    p("renewal_date", D::Date, false),
                ],
                "internal",
                &[],
                vec![map(
                    "cs_platform_b",
                    "Company",
                    &[("name", "Name"), ("arr", "ARR"), ("health_score", "Overall_Score__gc"), ("renewal_date", "RenewalDate")],
                )],
            ),
            ot(
                "contact",
                vec![pc("email", D::String, "confidential"), p("role", D::String, false)],
                "internal",
                &[],
                vec![
                    map("marketing_c", "contacts", &[("name", "firstname"), ("email", "email")]),
                    map("cs_platform_b", "Person", &[("email", "Email")]),
                ],
            ),
            ot(
                "contract",
                vec![
                    pc("contract_value", D::Money, "confidential"),
                    p("currency", en(&["EUR", "USD", "GBP"]), true),
                    p("start_date", D::Date, false),
                    p("end_date", D::Date, true),
                    p("status", en(&["active", "expired", "pending"]), true),
                ],
                "internal",
                &[],
                vec![map(
                    "crm_a",
                    "Contract",
                    &[("name", "ContractNumber"), ("start_date", "StartDate"), ("end_date", "EndDate"), ("status", "Status")],
                )],
            ),
            ot(
                "invoice",
                vec![
                    p("amount", D::Money, true),
                    p("currency", en(&["EUR", "USD", "GBP"]), true),
                    p("due_date", D::Date, true),
                    p("paid", D::Boolean, true),
                    p("days_overdue", D::Integer, true),
                ],
                "confidential",
                &["finance"],
                vec![],
            ),
            ot(
                "opportunity",
                vec![
                    p("stage", en(&["prospecting", "negotiation", "closed_won", "closed_lost"]), true),
                    pc("amount", D::Money, "confidential"),
                    p("currency", en(&["EUR", "USD", "GBP"]), false),
                    p("close_date", D::Date, false),
                ],
                "internal",
                &[],
                vec![map(
                    "crm_a",
                    "Opportunity",
                    &[("name", "Name"), ("stage", "StageName"), ("amount", "Amount"), ("close_date", "CloseDate")],
                )],
            ),
            ot(
                "project",
                vec![
                    p("status", en(&["on_track", "at_risk", "delayed", "completed"]), true),
                    p("go_live_date", D::Date, false),
                    p("contractual_milestone", D::Boolean, false),
                ],
                "internal",
                &[],
                vec![],
            ),
            ot(
                "product_usage",
                vec![p("period", D::Date, true), p("active_users", D::Integer, true), p("licensed_users", D::Integer, true)],
                "internal",
                &[],
                vec![],
            ),
            ot(
                "support_ticket",
                vec![
                    p("severity", en(&["sev1", "sev2", "sev3", "sev4"]), true),
                    p("status", en(&["open", "closed"]), true),
                    p("opened_at", D::Date, false),
                ],
                "internal",
                &[],
                vec![map("cs_platform_b", "CTA", &[("name", "Name")])],
            ),
            ot(
                "risk",
                vec![
                    p("category", en(&["financial", "delivery", "adoption", "support"]), true),
                    p("severity", en(&["low", "medium", "high"]), true),
                ],
                "internal",
                &[],
                vec![],
            ),
        ],
        link_types: vec![
            lt("customer_of", "customer", "organisation", OneToOne, &[Fact]),
            lt("contact_at", "contact", "organisation", ManyToOne, &[Fact]),
            named(lt("contract_with", "contract", "customer", ManyToOne, &[Fact]), "customer", "contracts"),
            named(lt("invoice_for", "invoice", "contract", ManyToOne, &[Fact]), "contract", "invoices"),
            lt("opportunity_for", "opportunity", "customer", ManyToOne, &[Fact]),
            lt("delivers", "project", "contract", ManyToOne, &[Fact]),
            LinkType {
                backing: Some(LinkBacking::Relationships),
                ..named(lt("depends_on", "project", "project", ManyToMany, &[Fact, Inferred]), "depends_on_projects", "dependent_projects")
            },
            lt("usage_of", "product_usage", "customer", ManyToOne, &[Fact]),
            lt("ticket_for", "support_ticket", "customer", ManyToOne, &[Fact]),
            lt("ticket_affects", "support_ticket", "project", ManyToOne, &[Inferred]),
            lt("risk_on", "risk", "customer", ManyToOne, &[Inferred, Predicted]),
        ],
        action_types: vec![ActionType {
            api_name: "open_exposure_review".into(),
            display_name: "Open exposure review".into(),
            target: "customer".into(),
            parameters: vec![
                p("customer", D::ObjectRef { object_type: "customer".into() }, true),
                p("reason", D::String, true),
                p("new_health_score", D::Integer, true),
            ],
            modifies: vec!["health_score".into()],
            requires_approval: true,
            side_effects: vec![],
            rules: vec![
                ActionRule::ModifyObject {
                    object: "customer".into(),
                    set: [("health_score".to_string(), ValueSource::FromParameter("new_health_score".into()))].into_iter().collect(),
                },
                ActionRule::Notify { recipients: ValueSource::CurrentUser, template: "exposure_review_opened".into() },
            ],
            submission_criteria: vec![SubmissionCriterion {
                all: vec![Condition::CurrentUserInGroup("account_managers".into())],
                message: "Only account managers can open an exposure review".into(),
            }],
        }],
        functions: vec![FunctionContract {
            api_name: "customer_financial_exposure".into(),
            description: "Deterministic exposure per customer (rules R1-R3)".into(),
            inputs: vec![p("as_of", D::Date, true)],
            output: D::Money,
            reads: vec!["customer".into(), "contract".into(), "invoice".into(), "project".into()],
            traverses: vec!["contract_with".into(), "invoice_for".into(), "delivers".into(), "depends_on".into()],
            deterministic: true,
        }],
        metrics: vec![],
        event_types: vec![
            EventType {
                api_name: "invoice_overdue".into(),
                display_name: "Invoice overdue".into(),
                subject: "invoice".into(),
                payload: vec![p("days_overdue", D::Integer, true), pc("amount", D::Money, "restricted")],
            },
            EventType {
                api_name: "ticket_escalated".into(),
                display_name: "Support ticket escalated".into(),
                subject: "support_ticket".into(),
                payload: vec![p("severity", en(&["sev1", "sev2", "sev3"]), true)],
            },
        ],
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SeedReport {
    pub ontology_version: i32,
    pub objects: usize,
    pub links: usize,
    pub already_seeded: bool,
    /// Set when this call saved and published the use-case definition (so the caller can audit it).
    pub published_version: Option<i32>,
    /// Every object written (created or updated), for per-write audit by the caller.
    #[serde(skip)]
    pub written_objects: Vec<Uuid>,
    /// Every link written, for per-write audit by the caller.
    #[serde(skip)]
    pub written_links: Vec<Uuid>,
    /// Evidence records written.
    #[serde(skip)]
    pub written_evidence: Vec<Uuid>,
}

/// What seeding may do to an already published ontology.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplacePublished {
    /// Supersede whatever is published (tests, local tooling).
    Any,
    /// Refuse with [`OntologyError::Conflict`] when a published ontology other than the use-case
    /// definition exists (the demo API route: never replaces a tenant's real ontology).
    OnlyDemoOrNone,
}

struct Seeder<'a> {
    conn: &'a mut PgConnection,
    def: OntologyDefinition,
    version: i32,
    objects: usize,
    links: usize,
    written_objects: Vec<Uuid>,
    written_links: Vec<Uuid>,
    written_evidence: Vec<Uuid>,
}

impl Seeder<'_> {
    async fn obj(
        &mut self,
        t: &str,
        system: &str,
        sobj: &str,
        sid: &str,
        props: Value,
        extra: Option<(&str, &str, &str)>,
    ) -> Result<Uuid, OntologyError> {
        let props: Map<String, Value> = props.as_object().cloned().unwrap_or_default();
        let ty = self.def.object_type(t).cloned().ok_or(OntologyError::NotFound)?;
        let ev = store::insert_evidence(
            &mut *self.conn,
            &EvidenceInput {
                source_system: system.into(),
                source_object: sobj.into(),
                source_id: sid.into(),
                excerpt: json!({"synthetic": true, "record": props}),
                classification: ty.classification.clone(),
                markings: ty.markings.clone(),
                synthetic: true,
            },
        )
        .await?;
        let input = ObjectInput {
            object_type: t.into(),
            source_system: system.into(),
            source_object: sobj.into(),
            source_id: sid.into(),
            properties: props,
            classification: None,
            extra_markings: vec![],
            owner: None,
            valid_from: None,
            valid_to: None,
            evidence_id: Some(ev),
            synthetic: true,
        };
        let id = store::upsert_object(&mut *self.conn, &self.def, self.version, &input).await?;
        if let Some((s2, o2, i2)) = extra {
            store::add_source(&mut *self.conn, id, s2, o2, i2, None).await?;
        }
        self.written_evidence.push(ev);
        self.written_objects.push(id);
        self.objects += 1;
        Ok(id)
    }
    async fn link(&mut self, t: &str, s: Uuid, d: Uuid, a: Assertion, conf: Option<f64>, rule: Option<&str>) -> Result<(), OntologyError> {
        let id = store::link(
            &mut *self.conn,
            &self.def,
            &LinkInput {
                link_type: t.into(),
                source: s,
                target: d,
                assertion: a,
                confidence: conf,
                evidence_ids: vec![],
                rule: rule.map(str::to_string),
                synthetic: true,
            },
        )
        .await?;
        self.written_links.push(id);
        self.links += 1;
        Ok(())
    }
}

fn day(offset: i64) -> String {
    (Utc::now().date_naive() + Duration::days(offset)).format("%Y-%m-%d").to_string()
}

/// Seed the synthetic multi-system dataset into the caller's tenant (idempotent), superseding
/// whatever ontology is published. Tests and local tooling only; the API uses [`seed_with`] with
/// [`ReplacePublished::OnlyDemoOrNone`].
pub async fn seed(conn: &mut PgConnection, actor: &str) -> Result<SeedReport, OntologyError> {
    seed_with(conn, actor, ReplacePublished::Any).await
}

/// Seed the synthetic dataset; `replace` decides whether a published non-demo ontology may be
/// superseded (else [`OntologyError::Conflict`], before any write).
pub async fn seed_with(conn: &mut PgConnection, actor: &str, replace: ReplacePublished) -> Result<SeedReport, OntologyError> {
    let mut published_version = None;
    let version = match store::published(conn).await? {
        Some((v, d)) if d == definition() => v,
        Some(_) if replace == ReplacePublished::OnlyDemoOrNone => {
            return Err(OntologyError::Conflict("a published ontology other than the synthetic demo exists; it is never replaced".into()));
        }
        _ => {
            let v = store::save_draft(conn, &definition(), actor).await?;
            store::publish(conn, v, actor).await?;
            published_version = Some(v);
            v
        }
    };
    let seeded: i64 =
        sqlx::query_scalar("SELECT count(*) FROM axiom.entity_sources WHERE source_system = 'cs_platform_b' AND source_object = 'Company'")
            .fetch_one(&mut *conn)
            .await?;
    if seeded > 0 {
        return Ok(SeedReport {
            ontology_version: version,
            objects: 0,
            links: 0,
            already_seeded: true,
            published_version,
            written_objects: vec![],
            written_links: vec![],
            written_evidence: vec![],
        });
    }
    let mut s = Seeder {
        conn,
        def: definition(),
        version,
        objects: 0,
        links: 0,
        written_objects: vec![],
        written_links: vec![],
        written_evidence: vec![],
    };
    use Assertion::*;
    // (key, name, segment, arr, currency, health, region)
    let customers = [
        ("n", "Customer November (synthetic)", "enterprise", 48_000_000, "EUR", 42, "emea"),
        ("c", "Customer Charlie (synthetic)", "enterprise", 61_000_000, "USD", 81, "amer"),
        ("f", "Customer Foxtrot (synthetic)", "mid_market", 9_500_000, "GBP", 55, "emea"),
        ("t", "Customer Tango (synthetic)", "mid_market", 12_000_000, "GBP", 70, "emea"),
        ("a", "Customer Alfa (synthetic)", "smb", 3_200_000, "EUR", 66, "emea"),
    ];
    let mut cust = BTreeMap::new();
    let mut contracts = BTreeMap::new();
    for (i, (k, name, seg, arr, cur, health, region)) in customers.iter().enumerate() {
        let org = s
            .obj(
                "organisation",
                "crm_a",
                "Account",
                &format!("001SYN{i:012}"),
                json!({"name": name, "industry": "Synthetic", "region": region, "domain": format!("{k}.example")}),
                Some(("marketing_c", "companies", &format!("mc-co-{}", 9000 + i))),
            )
            .await?;
        let c = s.obj("customer", "cs_platform_b", "Company", &format!("cs-co-{k}"), json!({"name": name, "segment": seg, "arr": arr, "currency": cur, "health_score": health, "renewal_date": day(60 + 30 * i as i64)}), None).await?;
        s.link("customer_of", c, org, Fact, None, None).await?;
        let person = s
            .obj(
                "contact",
                "marketing_c",
                "contacts",
                &format!("hs-ct-{}", 500 + i),
                json!({"name": format!("Sam Example {i} (synthetic)"), "email": format!("sam{i}@{k}.example"), "role": "Sponsor"}),
                Some(("cs_platform_b", "Person", &format!("cs-p-{k}"))),
            )
            .await?;
        s.link("contact_at", person, org, Fact, None, None).await?;
        let end = match *k {
            "n" => 60,
            "f" => 90,
            _ => 300,
        };
        let k_id = s.obj("contract", "crm_a", "Contract", &format!("800SYN{i:012}"), json!({"name": format!("C-{k}-2026 (synthetic)"), "contract_value": arr, "currency": cur, "start_date": day(-300), "end_date": day(end), "status": "active"}), None).await?;
        s.link("contract_with", k_id, c, Fact, None, None).await?;
        let opp = s
            .obj(
                "opportunity",
                "crm_a",
                "Opportunity",
                &format!("006SYN{i:012}"),
                json!({"name": format!("Renewal {name}"), "stage": "negotiation", "amount": arr, "currency": cur, "close_date": day(end)}),
                None,
            )
            .await?;
        s.link("opportunity_for", opp, c, Fact, None, None).await?;
        let usage = s.obj("product_usage", "product_telemetry", "monthly_usage", &format!("u-{k}"), json!({"name": format!("Usage {k} (synthetic)"), "period": day(-30), "active_users": 40 + 10 * i as i64, "licensed_users": 100}), None).await?;
        s.link("usage_of", usage, c, Fact, None, None).await?;
        cust.insert(*k, c);
        contracts.insert(*k, (k_id, *cur));
    }
    // Invoices (billing system): overdue for Customer N and Customer T.
    for (k, n, amount, overdue, paid) in [
        ("n", 1, 4_800_000, 45, false),
        ("n", 2, 1_200_000, 0, true),
        ("c", 1, 6_100_000, 0, true),
        ("t", 1, 1_250_000, 10, false),
        ("f", 1, 900_000, 0, true),
    ] {
        let (contract, cur) = contracts[k];
        let inv = s.obj("invoice", "billing", "invoice", &format!("INV-{k}-{n}"), json!({"name": format!("INV-{k}-{n} (synthetic)"), "amount": amount, "currency": cur, "due_date": day(-overdue), "paid": paid, "days_overdue": if paid { 0 } else { overdue }}), None).await?;
        s.link("invoice_for", inv, contract, Fact, None, None).await?;
    }
    // Projects (delivery tool): Customer N go-live delayed, depending on an at-risk migration.
    let migration = s
        .obj(
            "project",
            "delivery",
            "project",
            "PRJ-n-mig",
            json!({"name": "Customer N data migration (synthetic)", "status": "at_risk", "contractual_milestone": false}),
            None,
        )
        .await?;
    let golive = s
        .obj(
            "project",
            "delivery",
            "project",
            "PRJ-n-live",
            json!({"name": "Customer N go-live (synthetic)", "status": "delayed", "go_live_date": day(30), "contractual_milestone": true}),
            None,
        )
        .await?;
    s.link("delivers", golive, contracts["n"].0, Fact, None, None).await?;
    s.link("delivers", migration, contracts["n"].0, Fact, None, None).await?;
    s.link("depends_on", golive, migration, Fact, None, None).await?;
    let ct_proj = s
        .obj(
            "project",
            "delivery",
            "project",
            "PRJ-ct-1",
            json!({"name": "Customer C rollout (synthetic)", "status": "on_track", "contractual_milestone": true}),
            None,
        )
        .await?;
    s.link("delivers", ct_proj, contracts["c"].0, Fact, None, None).await?;
    // Support: a sev1 ticket at Customer N, inferred to affect the migration.
    let t1 = s
        .obj(
            "support_ticket",
            "support_desk",
            "ticket",
            "TCK-1001",
            json!({"name": "Sync failures (synthetic)", "severity": "sev1", "status": "open", "opened_at": day(-5)}),
            None,
        )
        .await?;
    s.link("ticket_for", t1, cust["n"], Fact, None, None).await?;
    s.link("ticket_affects", t1, migration, Inferred, Some(0.8), Some("ticket text mentions migration job ids (rule TA-1)")).await?;
    // A model prediction: Customer A churn risk (never counted as exposure).
    let r = s
        .obj(
            "risk",
            "axiom_model",
            "churn_model_v0",
            "RISK-ad-1",
            json!({"name": "Churn risk (synthetic prediction)", "category": "adoption", "severity": "medium"}),
            None,
        )
        .await?;
    s.link("risk_on", r, cust["a"], Predicted, Some(0.72), Some("synthetic churn model v0 (illustrative)")).await?;
    Ok(SeedReport {
        ontology_version: version,
        objects: s.objects,
        links: s.links,
        already_seeded: false,
        published_version,
        written_objects: s.written_objects,
        written_links: s.written_links,
        written_evidence: s.written_evidence,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub label: &'static str,
    pub rule: &'static str,
    pub statement: String,
    pub object_ids: Vec<Uuid>,
    pub confidence: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CustomerExposure {
    pub customer_id: Uuid,
    pub customer: String,
    /// Overdue amounts per currency in minor units (FACT, rule R1).
    pub overdue_by_currency: BTreeMap<String, i64>,
    /// Contract value at risk per currency in minor units (INFERRED, rules R2/R3).
    pub contract_value_at_risk_by_currency: BTreeMap<String, i64>,
    pub affected_contracts: Vec<Uuid>,
    pub contributing_projects: Vec<Uuid>,
    pub evidence_ids: Vec<Uuid>,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExposureReport {
    pub as_of: String,
    pub synthetic_data: bool,
    pub exposed_customers: Vec<CustomerExposure>,
    pub predictions: Vec<Finding>,
    /// Object types this user cannot see at all (definition-level, from markings); no instance counts.
    pub not_visible_types: Vec<String>,
    /// Properties redacted for this user, per object type.
    pub redacted_properties: BTreeMap<String, BTreeSet<String>>,
    pub objects_considered: usize,
}

fn s<'a>(o: &'a VisibleObject, k: &str) -> Option<&'a str> {
    o.object.properties.get(k).and_then(Value::as_str)
}
fn i(o: &VisibleObject, k: &str) -> Option<i64> {
    o.object.properties.get(k).and_then(Value::as_i64)
}
fn evid(o: &VisibleObject) -> Option<Uuid> {
    o.object.provenance.get("evidence_id").and_then(Value::as_str).and_then(|x| Uuid::parse_str(x).ok())
}

/// Answer the five questions deterministically, over what `sec` may see.
pub async fn exposure(conn: &mut PgConnection, sec: &SecurityContext, as_of: NaiveDate) -> Result<ExposureReport, OntologyError> {
    let def = store::published(conn).await?.map(|(_, d)| d).unwrap_or_else(definition);
    let not_visible_types: Vec<String> =
        def.object_types.iter().filter(|t| !t.markings.iter().all(|m| sec.markings.contains(m))).map(|t| t.api_name.clone()).collect();
    let (_, customers) = store::secure_search(conn, sec, Some(&def), Some("customer"), None, 10_000).await?;
    let mut redacted: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut out = Vec::new();
    let mut predictions = Vec::new();
    let mut considered = customers.len();
    let links = vec![
        "contract_with".into(),
        "invoice_for".into(),
        "delivers".into(),
        "depends_on".into(),
        "risk_on".into(),
        "ticket_for".into(),
        "ticket_affects".into(),
    ];
    for c in &customers {
        let Some(g) = store::secure_neighbors(conn, sec, Some(&def), c.object.id, 4, &links).await? else { continue };
        considered += g.nodes.len().saturating_sub(1);
        for n in &g.nodes {
            if !n.redacted_fields.is_empty() {
                redacted.entry(n.object.object_type.clone()).or_default().extend(n.redacted_fields.iter().cloned());
            }
        }
        let node = |id: Uuid| g.nodes.iter().find(|n| n.object.id == id);
        let name = s(c, "name").unwrap_or("?").to_string();
        let health = i(c, "health_score");
        let contracts: Vec<&VisibleObject> = g
            .edges
            .iter()
            .filter(|e| e.link_type == "contract_with" && e.target == c.object.id)
            .filter_map(|e| node(e.source))
            .filter(|k| s(k, "status") == Some("active"))
            .collect();
        let mut ce = CustomerExposure {
            customer_id: c.object.id,
            customer: name.clone(),
            overdue_by_currency: BTreeMap::new(),
            contract_value_at_risk_by_currency: BTreeMap::new(),
            affected_contracts: vec![],
            contributing_projects: vec![],
            evidence_ids: vec![],
            findings: vec![],
        };
        for k in &contracts {
            let mut reasons: Vec<&'static str> = Vec::new();
            // R1 overdue invoices on this contract (FACT).
            for inv in g.edges.iter().filter(|e| e.link_type == "invoice_for" && e.target == k.object.id).filter_map(|e| node(e.source)) {
                let paid = inv.object.properties.get("paid").and_then(Value::as_bool).unwrap_or(true);
                let overdue = i(inv, "days_overdue").unwrap_or(0);
                if !paid && overdue > 0 {
                    let cur = s(inv, "currency").unwrap_or("?").to_string();
                    *ce.overdue_by_currency.entry(cur.clone()).or_insert(0) += i(inv, "amount").unwrap_or(0);
                    ce.findings.push(Finding {
                        label: "fact",
                        rule: "R1",
                        statement: format!(
                            "{} unpaid, {overdue} days overdue: {} {cur} (minor units)",
                            s(inv, "name").unwrap_or("invoice"),
                            i(inv, "amount").unwrap_or(0)
                        ),
                        object_ids: vec![inv.object.id, k.object.id],
                        confidence: None,
                    });
                    ce.evidence_ids.extend(evid(inv));
                    reasons.push("R1");
                }
            }
            // R2 renewal within 120 days and health below 60 (INFERRED).
            let ends = s(k, "end_date").and_then(|d| NaiveDate::parse_from_str(d, "%Y-%m-%d").ok());
            if let (Some(end), Some(h)) = (ends, health)
                && end >= as_of
                && end <= as_of + Duration::days(120)
                && h < 60
            {
                reasons.push("R2");
                ce.findings.push(Finding {
                    label: "inferred",
                    rule: "R2",
                    statement: format!("contract ends {end} and health score is {h} (< 60)"),
                    object_ids: vec![k.object.id, c.object.id],
                    confidence: None,
                });
            }
            // R3 delivery risk, including transitive project dependencies (INFERRED).
            let delivering: Vec<&VisibleObject> =
                g.edges.iter().filter(|e| e.link_type == "delivers" && e.target == k.object.id).filter_map(|e| node(e.source)).collect();
            let mut seen = BTreeSet::new();
            let mut stack: Vec<Uuid> = delivering.iter().map(|p| p.object.id).collect();
            while let Some(pid) = stack.pop() {
                if !seen.insert(pid) {
                    continue;
                }
                let Some(pr) = node(pid) else { continue };
                let status = s(pr, "status").unwrap_or("");
                if status == "at_risk" || status == "delayed" {
                    ce.contributing_projects.push(pid);
                    ce.evidence_ids.extend(evid(pr));
                    ce.findings.push(Finding {
                        label: "inferred",
                        rule: "R3",
                        statement: format!("{} is {status}", s(pr, "name").unwrap_or("project")),
                        object_ids: vec![pid, k.object.id],
                        confidence: None,
                    });
                    if !reasons.contains(&"R3") {
                        reasons.push("R3");
                    }
                }
                stack.extend(g.edges.iter().filter(|e| e.link_type == "depends_on" && e.source == pid).map(|e| e.target));
                for t in g.edges.iter().filter(|e| e.link_type == "ticket_affects" && e.target == pid) {
                    ce.findings.push(Finding {
                        label: "inferred",
                        rule: "TA-1",
                        statement: format!("support ticket linked to project (confidence {:.2})", t.confidence.unwrap_or(0.0)),
                        object_ids: vec![t.source, pid],
                        confidence: t.confidence,
                    });
                }
            }
            if reasons.iter().any(|r| *r == "R2" || *r == "R3") {
                let cur = s(k, "currency").unwrap_or("?").to_string();
                if let Some(v) = i(k, "contract_value") {
                    *ce.contract_value_at_risk_by_currency.entry(cur).or_insert(0) += v;
                }
            }
            if !reasons.is_empty() {
                ce.affected_contracts.push(k.object.id);
                ce.evidence_ids.extend(evid(k));
            }
        }
        for e in g.edges.iter().filter(|e| e.link_type == "risk_on" && e.target == c.object.id) {
            if let Some(r) = node(e.source) {
                predictions.push(Finding {
                    label: if e.assertion == "predicted" { "predicted" } else { "inferred" },
                    rule: "model",
                    statement: format!("{}: {} ({})", name, s(r, "name").unwrap_or("risk"), s(r, "severity").unwrap_or("?")),
                    object_ids: vec![r.object.id, c.object.id],
                    confidence: e.confidence,
                });
            }
        }
        ce.evidence_ids.sort();
        ce.evidence_ids.dedup();
        ce.contributing_projects.sort();
        ce.contributing_projects.dedup();
        if !ce.affected_contracts.is_empty() {
            out.push(ce);
        }
    }
    out.sort_by(|a, b| a.customer.cmp(&b.customer));
    Ok(ExposureReport {
        as_of: as_of.to_string(),
        synthetic_data: true,
        exposed_customers: out,
        predictions,
        not_visible_types,
        redacted_properties: redacted,
        objects_considered: considered,
    })
}
