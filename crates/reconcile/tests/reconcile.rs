//! M7b core tests: golden CRM-vs-billing findings, determinism, visibility properties, discovery
//! read-only use of the connector contract, migration dry runs. Synthetic data only.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axiom_authorization::{Classification, Subject, SubjectKind, default_policy};
use axiom_ontology::security::{ObjectRecord, SecurityContext};
use axiom_reconcile::engine::{FindingKind, Outcome, SourceRecord, fix_parameters, reader_view, reconcile};
use axiom_reconcile::rule::ReconcileRule;
use proptest::prelude::*;
use serde_json::{Value, json};
use uuid::Uuid;

const RULE: &str = r#"{
  "schema": "axiom.reconcile/v1", "id": "contract_totals", "name": "CRM contract totals vs billing (synthetic)",
  "object_type": "contract",
  "left": {"source_system": "crm", "label": "CRM"},
  "right": {"source_system": "billing", "label": "Billing", "markings": ["finance"], "classification": "confidential"},
  "keys": [{"left": "contract_no", "right": "contract_no", "normalize": "trim_lower"}],
  "compare": [
    {"left": "total", "right": "total", "how": {"kind": "number", "abs_tolerance": 0.05}},
    {"left": "currency", "right": "currency", "how": {"kind": "text", "case_insensitive": true}}
  ],
  "fix": {"executor_agent": "recon-fixer", "action_type": "set_contract_total",
          "parameters": {"contract": {"$ref": "left.id"}, "new_total": {"$ref": "right.properties.total"}, "reason": "billing is authoritative (synthetic)"}}
}"#;

fn rule() -> ReconcileRule {
    let r = ReconcileRule::parse(RULE).unwrap();
    r.validate(None).unwrap();
    r
}

fn id(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

fn rec(n: u128, no: &str, total: Value, cur: &str, markings: &[&str]) -> SourceRecord {
    SourceRecord {
        entity_id: id(n),
        source_id: Some(format!("src-{n}")),
        properties: [("contract_no".to_string(), json!(no)), ("total".to_string(), total), ("currency".to_string(), json!(cur))]
            .into_iter()
            .collect(),
        classification: Classification::Internal,
        markings: markings.iter().map(|m| m.to_string()).collect(),
    }
}

/// The golden synthetic dataset (also used by the PG and HTTP suites).
fn golden() -> (Vec<SourceRecord>, Vec<SourceRecord>) {
    let crm = vec![
        rec(1, "C-001", json!(1000), "EUR", &[]),
        rec(2, "C-002", json!(2500), "EUR", &[]),
        rec(3, "C-003", json!(400), "EUR", &[]),
        rec(4, "C-004", json!(999.99), "EUR", &[]),
        rec(5, "C-005", json!(120), "EUR", &[]),
        rec(6, " c-006 ", json!(75), "eur", &[]),
    ];
    let billing = vec![
        rec(101, "C-001", json!("1000.00"), "EUR", &["finance"]),
        rec(102, "C-002", json!(2400), "EUR", &["finance"]),
        rec(103, "C-003", json!(400), "USD", &["finance"]),
        rec(104, "C-004", json!(1000.0), "EUR", &["finance"]),
        rec(106, "C-006", json!(75), "EUR", &["finance"]),
        rec(107, "C-007", json!(310), "EUR", &["finance"]),
    ];
    (crm, billing)
}

fn kinds(o: &Outcome) -> Vec<(String, FindingKind)> {
    o.findings.iter().map(|f| (f.match_key.clone(), f.kind)).collect()
}

#[test]
fn rc001_golden_mismatches() {
    let (crm, billing) = golden();
    let o = reconcile(&rule(), &crm, &billing);
    assert_eq!(
        kinds(&o),
        vec![
            ("c-002".into(), FindingKind::FieldMismatch),
            ("c-003".into(), FindingKind::FieldMismatch),
            ("c-005".into(), FindingKind::MissingInRight),
            ("c-007".into(), FindingKind::MissingInLeft),
        ]
    );
    assert_eq!((o.counts.matched, o.counts.field_mismatch, o.counts.missing_in_left, o.counts.missing_in_right), (3, 2, 1, 1));
    let c2 = &o.findings[0];
    assert_eq!(c2.label, "FACT");
    assert_eq!(c2.diffs.len(), 1);
    assert_eq!(c2.diffs[0].name, "total");
    assert_eq!(c2.diffs[0].delta, Some(-100.0));
    assert_eq!(c2.evidence.len(), 2, "evidence from both sides");
    assert_eq!(c2.markings, ["finance".to_string()].into_iter().collect::<BTreeSet<_>>());
    assert_eq!(c2.classification, Classification::Confidential);
    // A missing-in-right finding carries the right side's labels too (it is a statement about it).
    assert!(o.findings[2].markings.contains("finance"));
    let c3 = &o.findings[1];
    assert_eq!(c3.diffs[0].name, "currency");
}

#[test]
fn rc002_duplicates_and_missing_keys() {
    let r = rule();
    let crm = vec![rec(1, "C-1", json!(1), "EUR", &[]), rec(2, "c-1 ", json!(1), "EUR", &[]), rec(3, "", json!(1), "EUR", &[])];
    let billing = vec![rec(11, "C-1", json!(1), "EUR", &[])];
    let o = reconcile(&r, &crm, &billing);
    assert_eq!(kinds(&o), vec![(String::new(), FindingKind::MissingKey), ("c-1".into(), FindingKind::DuplicateKey)]);
    assert_eq!(o.findings[1].evidence.len(), 3);
    assert_eq!(o.counts.matched, 0);
}

#[test]
fn rc003_fix_parameters_resolve_from_evidence_only() {
    let (crm, billing) = golden();
    let r = rule();
    let o = reconcile(&r, &crm, &billing);
    let fix = r.fix.as_ref().unwrap();
    let p = fix_parameters(&fix.parameters, &o.findings[0]).unwrap();
    assert_eq!(p["contract"], json!(id(2).to_string()));
    assert_eq!(p["new_total"], json!(2400));
    // missing_in_right has no right record: an unresolvable reference is an error, never a guess.
    assert!(fix_parameters(&fix.parameters, &o.findings[2]).is_err());
}

fn arb_records(base: u128, side_marks: &'static [&'static str]) -> impl Strategy<Value = Vec<SourceRecord>> {
    prop::collection::vec((0u8..6, 0i64..4, any::<bool>(), 0usize..3), 0..12).prop_map(move |v| {
        v.into_iter()
            .enumerate()
            .map(|(i, (k, total, hidden, cur))| {
                let mut marks: Vec<&str> = side_marks.to_vec();
                if hidden {
                    marks.push("legal");
                }
                rec(base + i as u128, &format!("K-{k}"), json!(total * 100), ["EUR", "USD", "eur"][cur], &marks)
            })
            .collect()
    })
}

fn arb_side(
    base: u128,
    side_marks: &'static [&'static str],
    hidden_mark: Option<&'static str>,
) -> impl Strategy<Value = Vec<SourceRecord>> {
    // Keys K-0..K-5 with free duplicates (and padded / lower-case spellings), so hidden records
    // collide with visible keys.
    prop::collection::vec((0u8..6, 0i64..4, 0usize..3, any::<bool>()), 0..12).prop_map(move |v| {
        v.into_iter()
            .enumerate()
            .map(|(i, (k, total, cur, padded))| {
                let mut marks: Vec<&str> = side_marks.to_vec();
                if let Some(h) = hidden_mark {
                    marks.push(h);
                }
                let key = if padded { format!(" k-{k} ") } else { format!("K-{k}") };
                rec(base + i as u128, &key, json!(total * 100), ["EUR", "USD", "eur"][cur], &marks)
            })
            .collect()
    })
}

/// A reader holding `finance` only (admin role: every unmarked / finance record is visible).
fn reader() -> SecurityContext {
    let t = Uuid::from_u128(0xa11a);
    let s = Subject {
        tenant_id: t,
        id: "reader".into(),
        kind: SubjectKind::Human,
        roles: ["axiom_admin".to_string()].into_iter().collect(),
        attributes: BTreeMap::new(),
        clearance: Classification::Restricted,
        mfa: true,
        agent_id: None,
        on_behalf_of: None,
    }
    .with_markings(["finance"]);
    let m = s.markings();
    SecurityContext::new(s, Arc::new(default_policy(t)), m)
}

/// A record as the store holds it (an `axiom.entities` row).
fn stored(sec: &SecurityContext, r: &SourceRecord) -> ObjectRecord {
    ObjectRecord {
        id: r.entity_id,
        object_type: "contract".into(),
        classification: "internal".into(),
        markings: r.markings.iter().cloned().collect(),
        owner: None,
        properties: r.properties.clone(),
        provenance: Value::Null,
        valid_from: sec.now,
        valid_to: None,
        synthetic: true,
        version: 1,
    }
}

/// The store path: rows in entity-id order through `reader_view` (the function the store uses).
fn store_view(sec: &SecurityContext, rows: &[ObjectRecord]) -> Vec<SourceRecord> {
    let mut rows = rows.to_vec();
    rows.sort_by_key(|o| o.id);
    rows.iter().filter_map(|o| reader_view(sec, None, o, None).map(|(r, _)| r)).collect()
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 128, ..ProptestConfig::default() })]

    /// RC-P1: with the VISIBLE records fixed, adding any hidden records (keys colliding with
    /// visible keys, duplicates, either side) through the store's visibility function changes
    /// nothing the reader gets: findings, ids and counts are identical, and no evidence names a
    /// hidden record.
    #[test]
    fn rc_p1_hidden_side_never_affects_visible_results(
        left in arb_side(1, &[], None),
        right in arb_side(1000, &["finance"], None),
        hidden_left in arb_side(5000, &[], Some("legal")),
        hidden_right in arb_side(7000, &["finance"], Some("hr")),
    ) {
        let r = rule();
        let sec = reader();
        let st = |v: &[SourceRecord]| v.iter().map(|x| stored(&sec, x)).collect::<Vec<_>>();
        let (vl, vr) = (st(&left), st(&right));
        let only_visible = reconcile(&r, &store_view(&sec, &vl), &store_view(&sec, &vr));
        prop_assert_eq!(store_view(&sec, &vl).len(), left.len());
        prop_assert_eq!(store_view(&sec, &vr).len(), right.len());
        let ml: Vec<ObjectRecord> = vl.iter().cloned().chain(st(&hidden_left)).collect();
        let mr: Vec<ObjectRecord> = vr.iter().cloned().chain(st(&hidden_right)).collect();
        let with_hidden = reconcile(&r, &store_view(&sec, &ml), &store_view(&sec, &mr));
        prop_assert_eq!(&with_hidden, &only_visible);
        let hidden: BTreeSet<Uuid> = hidden_left.iter().chain(hidden_right.iter()).map(|x| x.entity_id).collect();
        for f in &with_hidden.findings {
            for e in &f.evidence {
                prop_assert!(!hidden.contains(&e.entity_id));
            }
        }
    }

    /// RC-P2: matching is deterministic: input order never changes findings, ids or counts.
    #[test]
    fn rc_p2_matching_is_deterministic(left in arb_records(1, &[]), right in arb_records(1000, &["finance"]), seed in any::<u64>()) {
        let r = rule();
        let a = reconcile(&r, &left, &right);
        let mut l2 = left.clone();
        let mut r2 = right.clone();
        let n = l2.len().max(1);
        l2.rotate_left((seed as usize) % n);
        l2.reverse();
        r2.reverse();
        let b = reconcile(&r, &l2, &r2);
        prop_assert_eq!(&a, &b);
        let total = a.counts.matched * 2 + a.counts.field_mismatch * 2 + a.counts.missing_in_left + a.counts.missing_in_right;
        prop_assert!(total <= a.counts.left_records + a.counts.right_records);
    }

    /// RC-P3: every finding carries at least the union of both sides' markings.
    #[test]
    fn rc_p3_markings_are_the_union(left in arb_records(1, &[]), right in arb_records(1000, &["finance"])) {
        let r = rule();
        let o = reconcile(&r, &left, &right);
        for f in &o.findings {
            prop_assert!(r.markings().is_subset(&f.markings));
            prop_assert!(f.classification >= Classification::Confidential);
        }
    }
}

mod discovery {
    use std::sync::Mutex;

    use async_trait::async_trait;
    use axiom_connector_sdk::connector::{Connector, ObjectRef, ReadRequest, Record};
    use axiom_connector_sdk::pagination::Page;
    use axiom_connector_sdk::schema::{FieldSchema, ObjectKind, ObjectSchema};
    use axiom_connector_sdk::{ConnectorError, ConnectorManifest};
    use axiom_reconcile::discovery::{ChangeKind, drift, inventory};

    /// A synthetic connector that records which contract methods were called.
    #[derive(Debug)]
    struct Synthetic {
        manifest: ConnectorManifest,
        objects: Vec<ObjectSchema>,
        calls: Mutex<Vec<String>>,
    }

    fn manifest() -> ConnectorManifest {
        // A real, schema-validated manifest from the repository (its content is irrelevant here).
        axiom_connector_sdk::manifest::ManifestValidator::new()
            .unwrap()
            .validate_str(include_str!("../../../connectors/manifests/postgres.yaml"))
            .unwrap()
            .manifest
    }

    #[async_trait]
    impl Connector for Synthetic {
        fn manifest(&self) -> &ConnectorManifest {
            &self.manifest
        }
        async fn discover_objects(&self) -> Result<Vec<ObjectRef>, ConnectorError> {
            self.calls.lock().unwrap().push("discover_objects".into());
            Ok(self.objects.iter().map(|o| ObjectRef { name: o.name.clone(), label: None, kind: o.kind }).collect())
        }
        async fn describe_object(&self, object: &str) -> Result<ObjectSchema, ConnectorError> {
            self.calls.lock().unwrap().push("describe_object".into());
            self.objects.iter().find(|o| o.name == object).cloned().ok_or_else(|| ConnectorError::Unsupported(object.into()))
        }
        async fn read_page(&self, _: &ReadRequest) -> Result<Page<Record>, ConnectorError> {
            self.calls.lock().unwrap().push("read_page".into());
            Err(ConnectorError::Unsupported("records are never read by discovery".into()))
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
            vendor_metadata: serde_json::Value::Null,
        }
    }

    #[tokio::test]
    async fn rc004_inventory_is_metadata_only_and_drift_is_detected() {
        let c1 = Synthetic {
            manifest: manifest(),
            objects: vec![obj("Contract", &[("Id", "id"), ("Total", "currency")])],
            calls: Mutex::new(vec![]),
        };
        let a = inventory(&c1).await.unwrap();
        let calls = c1.calls.lock().unwrap().clone();
        assert!(calls.iter().all(|c| c == "discover_objects" || c == "describe_object"), "{calls:?}");
        let c2 = Synthetic {
            manifest: manifest(),
            objects: vec![obj("Contract", &[("Id", "id"), ("Total", "string")]), obj("Invoice", &[("Id", "id")])],
            calls: Mutex::new(vec![]),
        };
        let b = inventory(&c2).await.unwrap();
        let d = drift(&a, &b);
        assert_eq!(d.len(), 2);
        assert_eq!((d[0].object.as_str(), d[0].change, d[0].breaking), ("Contract", ChangeKind::ObjectChanged, true));
        assert_eq!((d[1].object.as_str(), d[1].change), ("Invoice", ChangeKind::ObjectAdded));
    }

    #[test]
    fn rc005_write_capability_is_compiled_out() {
        assert!(!axiom_connector_sdk::write_gate::WriteGate::compiled(), "the connector write path must not be compiled into M7b builds");
    }
}

mod migration {
    use std::collections::{BTreeMap, BTreeSet};

    use axiom_authorization::Classification;
    use axiom_connector_sdk::schema::{FieldSchema, ObjectKind, ObjectSchema};
    use axiom_ontology::model::{DataType, ObjectType, OntologyDefinition, PropertyDef};
    use axiom_reconcile::discovery::Inventory;
    use axiom_reconcile::migration::{Existing, MigrationSpec, RowAction, dry_run};
    use serde_json::{Map, Value, json};

    fn p(n: &str, dt: DataType, required: bool) -> PropertyDef {
        PropertyDef { api_name: n.into(), display_name: n.into(), data_type: dt, required, ..PropertyDef::default() }
    }

    fn object_type(name: &str, props: Vec<PropertyDef>) -> ObjectType {
        serde_json::from_value(json!({"api_name": name, "display_name": name, "properties": serde_json::to_value(props).unwrap()})).unwrap()
    }

    fn onto() -> OntologyDefinition {
        let mut d = OntologyDefinition::default();
        d.object_types.push(object_type("account", vec![p("account_no", DataType::String, true), p("name", DataType::String, true)]));
        d.object_types.push(object_type(
            "contract",
            vec![
                p("contract_no", DataType::String, true),
                p("total", DataType::Decimal, false),
                p("signed_on", DataType::Date, false),
                p("account", DataType::ObjectRef { object_type: "account".into() }, false),
                p("tier", DataType::Enum { values: vec!["gold".into(), "silver".into()] }, false),
            ],
        ));
        d
    }

    fn inv() -> Inventory {
        let o = |name: &str, f: &[(&str, &str)]| ObjectSchema {
            name: name.into(),
            label: None,
            kind: ObjectKind::Standard,
            primary_key: vec!["Id".into()],
            cursor_field: None,
            fields: f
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
        };
        Inventory::normalized(vec![
            o("Account", &[("Id", "id"), ("Name", "string")]),
            o(
                "Contract",
                &[
                    ("Id", "id"),
                    ("Number", "string"),
                    ("Amount", "string"),
                    ("Signed", "string"),
                    ("AccountId", "reference"),
                    ("Tier", "picklist"),
                ],
            ),
        ])
    }

    const SPEC: &str = r#"
schema: axiom.migration/v1
id: crm_to_ontology
source_system: crm
mappings:
  - name: contracts
    source_object: Contract
    target_object_type: contract
    key: {source: Number, target: contract_no}
    fields:
      - {source: Amount, target: total, transform: to_decimal}
      - {source: Signed, target: signed_on, transform: to_date}
      - {source: AccountId, target: account, transform: {lookup: accounts}}
      - {source: Tier, target: tier, transform: lower}
  - name: accounts
    source_object: Account
    target_object_type: account
    key: {source: Id, target: account_no}
    fields:
      - {source: Name, target: name, transform: trim}
"#;

    fn rows(v: Value) -> Vec<Map<String, Value>> {
        v.as_array().unwrap().iter().map(|r| r.as_object().unwrap().clone()).collect()
    }

    #[test]
    fn rc006_validation_orders_dependencies_and_refuses_bad_specs() {
        let spec = MigrationSpec::parse(SPEC).unwrap();
        let order = spec.validate(&inv(), &onto()).unwrap();
        assert_eq!(order, vec!["accounts".to_string(), "contracts".to_string()]);
        let bad = SPEC.replace("transform: to_decimal", "transform: copy").replace("source: Name", "source: Nmae");
        let issues = MigrationSpec::parse(&bad).unwrap().validate(&inv(), &onto()).unwrap_err();
        assert!(issues.iter().any(|i| i.pointer == "/mappings/0/fields/0/transform"), "{issues:?}");
        assert!(issues.iter().any(|i| i.pointer == "/mappings/1/fields/0/source"), "{issues:?}");
        let cyclic = SPEC.replace(
            "{source: Name, target: name, transform: trim}",
            "{source: Name, target: name, transform: trim}\n      - {source: Id, target: name, transform: {lookup: accounts}}",
        );
        assert!(MigrationSpec::parse(&cyclic).unwrap().validate(&inv(), &onto()).is_err());
    }

    #[test]
    fn rc007_dry_run_diff_and_quality() {
        let spec = MigrationSpec::parse(SPEC).unwrap();
        let order = spec.validate(&inv(), &onto()).unwrap();
        let mut input = BTreeMap::new();
        input.insert(
            "accounts".to_string(),
            rows(json!([{"Id": "A-1", "Name": " Synthetic One "}, {"Id": "A-2", "Name": "Synthetic Two"}])),
        );
        input.insert(
            "contracts".to_string(),
            rows(json!([
                {"Number": "C-001", "Amount": "1000", "Signed": "2026-01-15", "AccountId": "A-1", "Tier": "GOLD"},
                {"Number": "C-002", "Amount": "2400", "Signed": "2026-02-01T10:00:00Z", "AccountId": "A-2", "Tier": "silver"},
                {"Number": "C-003", "Amount": "abc", "Signed": "15/01/2026", "AccountId": "A-9", "Tier": "platinum"},
                {"Number": "C-001", "Amount": "1", "AccountId": "A-1"},
                {"Amount": "5"}
            ])),
        );
        let mut existing = BTreeMap::new();
        let mut ex = BTreeMap::new();
        ex.insert(
            "C-002".to_string(),
            Existing {
                entity_id: "00000000-0000-0000-0000-000000000002".into(),
                properties: [("contract_no".to_string(), json!("C-002")), ("total".to_string(), json!(2500.0))].into_iter().collect(),
                classification: Classification::Internal,
                markings: BTreeSet::new(),
                also_matching: 0,
            },
        );
        existing.insert("contracts".to_string(), ex);
        let r = dry_run(&spec, &order, &onto(), &input, &existing);
        let actions: Vec<(&str, RowAction)> = r.diff.iter().map(|d| (d.mapping.as_str(), d.action)).collect();
        assert_eq!(
            actions,
            vec![
                ("accounts", RowAction::Create),
                ("accounts", RowAction::Create),
                ("contracts", RowAction::Create),
                ("contracts", RowAction::Update),
                ("contracts", RowAction::Error),
                ("contracts", RowAction::Error),
                ("contracts", RowAction::Error),
            ]
        );
        assert_eq!(r.diff[2].changes["account"].to, json!("planned:accounts:A-1"));
        assert_eq!(r.diff[2].changes["tier"].to, json!("gold"));
        assert_eq!(r.diff[3].changes["total"].from, json!(2500.0));
        assert_eq!(r.diff[3].changes["total"].to, json!(2400.0));
        let q = &r.quality["contracts"];
        assert_eq!((q.rows, q.create, q.update, q.error, q.duplicate_keys, q.missing_keys, q.unresolved_lookups), (5, 1, 1, 3, 1, 1, 1));
        assert_eq!(q.fields["total"].conversion_failures, 1);
        assert!(r.execution.starts_with("not_available"));
    }

    #[test]
    fn rc008_ambiguous_target_key_is_an_explicit_conflict() {
        let spec = MigrationSpec::parse(SPEC).unwrap();
        let order = spec.validate(&inv(), &onto()).unwrap();
        let mut input = BTreeMap::new();
        input.insert("accounts".to_string(), rows(json!([{"Id": "A-1", "Name": "One"}])));
        input.insert("contracts".to_string(), rows(json!([{"Number": " C-009 ", "Amount": "5", "AccountId": "A-1"}])));
        let mut ex = BTreeMap::new();
        ex.insert(
            "C-009".to_string(),
            Existing {
                entity_id: "00000000-0000-0000-0000-000000000009".into(),
                properties: [("contract_no".to_string(), json!("C-009"))].into_iter().collect(),
                classification: Classification::Confidential,
                markings: ["finance".to_string()].into_iter().collect::<BTreeSet<_>>(),
                also_matching: 1,
            },
        );
        let existing: BTreeMap<String, BTreeMap<String, Existing>> = [("contracts".to_string(), ex)].into_iter().collect();
        let r = dry_run(&spec, &order, &onto(), &input, &existing);
        let c = r.diff.iter().find(|d| d.mapping == "contracts").unwrap();
        assert_eq!(c.action, RowAction::Error);
        assert_eq!(c.key.as_deref(), Some("C-009"), "source keys are trimmed like target keys");
        assert!(c.entity_id.is_none(), "an ambiguous key never names one of the records");
        assert!(c.errors.iter().any(|e| e.contains("matches 2 existing")), "{:?}", c.errors);
        assert_eq!(r.quality["contracts"].duplicate_target_keys, 1);
    }
}
