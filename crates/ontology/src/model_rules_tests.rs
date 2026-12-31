//! Deep-dive recommendations 1-4: typed action rules with edit-order validation, struct and
//! multi-valued properties, link names + backing, and marking semantics.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axiom_authorization::{Classification, Subject, SubjectKind, default_policy};
use chrono::{TimeZone, Utc};
use serde_json::json;
use uuid::Uuid;

use crate::model::*;
use crate::security::{MarkingRemoval, ObjectRecord, SecurityContext};
use crate::validate::{validate_definition, validate_instance};

const TENANT: Uuid = Uuid::from_u128(0x0193_0000_0000_7000_8000_0000_0000_0002);

fn prop(n: &str, t: DataType) -> PropertyDef {
    PropertyDef { api_name: n.into(), data_type: t, ..Default::default() }
}

fn ot(n: &str, props: Vec<PropertyDef>) -> ObjectType {
    ObjectType {
        api_name: n.into(),
        display_name: String::new(),
        properties: props,
        shared_properties: vec![],
        implements: vec![],
        classification: "internal".into(),
        markings: vec![],
        title_property: None,
        source_mappings: vec![],
    }
}

fn base() -> OntologyDefinition {
    OntologyDefinition {
        object_types: vec![
            ot(
                "account",
                vec![
                    prop("name", DataType::String),
                    prop("owner_id", DataType::String),
                    prop("updated_by", DataType::String),
                    prop("updated_at", DataType::Timestamp),
                ],
            ),
            ot("person", vec![prop("person_id", DataType::String), prop("email", DataType::String)]),
            ot("venture", vec![prop("name", DataType::String)]),
            ot("staffing", vec![prop("role", DataType::String)]),
        ],
        link_types: vec![
            LinkType {
                api_name: "account_owner".into(),
                source: "account".into(),
                target: "person".into(),
                cardinality: Cardinality::ManyToOne,
                allowed_assertions: vec![Assertion::Fact],
                forward_name: Some("owner".into()),
                inverse_name: Some("owned_accounts".into()),
                backing: Some(LinkBacking::ForeignKey { property: "owner_id".into() }),
                ..Default::default()
            },
            LinkType {
                api_name: "staffing_person".into(),
                source: "staffing".into(),
                target: "person".into(),
                cardinality: Cardinality::ManyToOne,
                allowed_assertions: vec![Assertion::Fact],
                ..Default::default()
            },
            LinkType {
                api_name: "staffing_venture".into(),
                source: "staffing".into(),
                target: "venture".into(),
                cardinality: Cardinality::ManyToOne,
                allowed_assertions: vec![Assertion::Fact],
                ..Default::default()
            },
            LinkType {
                api_name: "person_venture".into(),
                source: "person".into(),
                target: "venture".into(),
                cardinality: Cardinality::ManyToMany,
                allowed_assertions: vec![Assertion::Fact, Assertion::Inferred],
                backing: Some(LinkBacking::Object {
                    object_type: "staffing".into(),
                    source_link: "staffing_person".into(),
                    target_link: "staffing_venture".into(),
                }),
                ..Default::default()
            },
        ],
        ..Default::default()
    }
}

fn reassign(rules: Vec<ActionRule>) -> ActionType {
    ActionType {
        api_name: "reassign_account_owner".into(),
        target: "account".into(),
        requires_approval: true,
        parameters: vec![
            prop("account", DataType::ObjectRef { object_type: "account".into() }),
            prop("new_owner", DataType::ObjectRef { object_type: "person".into() }),
        ],
        rules,
        ..Default::default()
    }
}

fn set(pairs: &[(&str, ValueSource)]) -> BTreeMap<String, ValueSource> {
    pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()
}

fn issues_of(a: ActionType) -> Vec<String> {
    let mut d = base();
    d.action_types.push(a);
    validate_definition(&d).into_iter().map(|i| format!("{}: {}", i.path, i.message)).collect()
}

#[test]
fn valid_typed_action_and_derived_modifies() {
    let a = reassign(vec![
        ActionRule::ModifyObject {
            object: "account".into(),
            set: set(&[
                ("owner_id", ValueSource::FromObjectParameter { parameter: "new_owner".into(), property: "person_id".into() }),
                ("updated_by", ValueSource::CurrentUser),
                ("updated_at", ValueSource::CurrentTime),
            ]),
        },
        ActionRule::Notify {
            recipients: ValueSource::FromObjectParameter { parameter: "new_owner".into(), property: "email".into() },
            template: "owner_changed".into(),
        },
        ActionRule::Webhook { connector: "crm_write".into(), phase: WebhookPhase::AfterEdits },
    ]);
    assert_eq!(a.effective_modifies(), vec!["owner_id", "updated_at", "updated_by"]);
    let issues = issues_of(a.clone());
    assert!(issues.is_empty(), "{issues:?}");
    // Declared modifies that disagree with the rules are rejected; v1 side_effects too.
    let mut wrong = a.clone();
    wrong.modifies = vec!["name".into()];
    wrong.side_effects = vec!["email".into()];
    let issues = issues_of(wrong);
    assert!(issues.iter().any(|i| i.contains("derived")), "{issues:?}");
    assert!(issues.iter().any(|i| i.contains("side_effects")), "{issues:?}");
    // The canonical form fills the derived field.
    let mut d = base();
    d.action_types.push(a);
    assert_eq!(d.normalized().action_types[0].modifies, vec!["owner_id", "updated_at", "updated_by"]);
}

#[test]
fn edit_order_violations_are_rejected() {
    let create = |alias: &str| ActionRule::CreateObject {
        alias: alias.into(),
        object_type: "account".into(),
        set: set(&[("name", ValueSource::Static(json!("x")))]),
    };
    let modify = |o: &str| ActionRule::ModifyObject { object: o.into(), set: set(&[("name", ValueSource::Static(json!("y")))]) };
    let delete = |o: &str| ActionRule::DeleteObject { object: o.into() };
    let cases: Vec<(&str, Vec<ActionRule>, &str)> = vec![
        ("delete before modify", vec![delete("account"), modify("account")], "after it is deleted"),
        ("delete before add (re-create)", vec![create("acct2"), delete("acct2"), create("acct2")], "after it is deleted"),
        ("modify before add", vec![modify("acct2"), create("acct2")], "before the rule that creates it"),
        ("create twice", vec![create("acct2"), create("acct2")], "created twice"),
        ("function not alone", vec![ActionRule::Function { function: "f".into() }, modify("account")], "only rule"),
        ("unknown reference", vec![modify("ghost")], "neither an object-reference parameter"),
        (
            "link on deleted",
            vec![
                delete("account"),
                ActionRule::CreateLink { link_type: "account_owner".into(), source: "account".into(), target: "new_owner".into() },
            ],
            "linked after it is deleted",
        ),
        (
            "link wrong ends",
            vec![ActionRule::CreateLink { link_type: "account_owner".into(), source: "new_owner".into(), target: "account".into() }],
            "links account to person",
        ),
        (
            "bad static",
            vec![ActionRule::ModifyObject {
                object: "account".into(),
                set: set(&[("updated_at", ValueSource::Static(json!("not a time")))]),
            }],
            "static value",
        ),
        (
            "unknown property",
            vec![ActionRule::ModifyObject { object: "account".into(), set: set(&[("bogus", ValueSource::CurrentUser)]) }],
            "no property bogus",
        ),
    ];
    for (name, rules, needle) in cases {
        let issues = issues_of(reassign(rules));
        assert!(issues.iter().any(|i| i.contains(needle)), "{name}: expected '{needle}' in {issues:?}");
    }
    // Create then modify then link is a valid order.
    let ok = issues_of(reassign(vec![
        create("acct2"),
        modify("acct2"),
        ActionRule::CreateLink { link_type: "account_owner".into(), source: "acct2".into(), target: "new_owner".into() },
    ]));
    assert!(ok.is_empty(), "{ok:?}");
    let crit = ActionType {
        submission_criteria: vec![SubmissionCriterion { all: vec![Condition::ParameterPresent("nope".into())], message: String::new() }],
        ..reassign(vec![])
    };
    let issues = issues_of(crit);
    assert!(
        issues.iter().any(|i| i.contains("unknown parameter nope")) && issues.iter().any(|i| i.contains("failure message")),
        "{issues:?}"
    );
}

#[test]
fn link_names_and_backing() {
    assert!(validate_definition(&base()).is_empty(), "{:?}", validate_definition(&base()));
    let mut d = base();
    d.link_types[3].backing = None;
    assert!(validate_definition(&d).iter().any(|i| i.message.contains("need a backing")));
    let mut d = base();
    d.link_types[3].backing = Some(LinkBacking::ForeignKey { property: "name".into() });
    assert!(validate_definition(&d).iter().any(|i| i.message.contains("cannot back a many-to-many")));
    let mut d = base();
    d.link_types[3].backing = Some(LinkBacking::Object {
        object_type: "staffing".into(),
        source_link: "staffing_venture".into(),
        target_link: "staffing_person".into(),
    });
    assert!(validate_definition(&d).iter().any(|i| i.message.contains("must be a single link")));
    let mut d = base();
    d.link_types[0].backing = Some(LinkBacking::ForeignKey { property: "email".into() });
    assert!(validate_definition(&d).iter().any(|i| i.message.contains("foreign key email")));
    let mut d = base();
    d.link_types[0].forward_name = Some("name".into());
    assert!(validate_definition(&d).iter().any(|i| i.message.contains("shadows a property")));
    let mut d = base();
    d.link_types[3].forward_name = Some("owned_accounts".into());
    assert!(validate_definition(&d).iter().any(|i| i.message.contains("used twice")));
    let mut d = base();
    d.link_types[3].backing = Some(LinkBacking::Relationships);
    assert!(validate_definition(&d).is_empty());
    let mut d = base();
    d.metrics.push(json!({"api_name": "revenue"}));
    assert!(validate_definition(&d).iter().any(|i| i.path == "metrics"));
}

#[test]
fn struct_and_multi_valued_properties() {
    let address = DataType::Struct {
        fields: vec![
            StructField { api_name: "street".into(), data_type: DataType::String },
            StructField { api_name: "city".into(), data_type: DataType::String },
        ],
        main_field: Some("street".into()),
    };
    let mut d = base();
    d.object_types[1].properties.push(PropertyDef {
        multi_valued: true,
        reducer: Some(Reducer::MostRecent),
        ..prop("address", address.clone())
    });
    assert!(validate_definition(&d).is_empty(), "{:?}", validate_definition(&d));
    let mut bad = d.clone();
    bad.object_types[1].properties.push(PropertyDef { reducer: Some(Reducer::MostRecent), ..prop("nick", DataType::String) });
    bad.object_types[1].properties.push(prop(
        "nested",
        DataType::Struct {
            fields: vec![StructField { api_name: "inner".into(), data_type: address.clone() }],
            main_field: Some("missing".into()),
        },
    ));
    let msgs: Vec<String> = validate_definition(&bad).into_iter().map(|i| i.message).collect();
    assert!(msgs.iter().any(|m| m.contains("reducer requires multi_valued")), "{msgs:?}");
    assert!(msgs.iter().any(|m| m.contains("cannot be nested")), "{msgs:?}");
    assert!(msgs.iter().any(|m| m.contains("main_field missing")), "{msgs:?}");

    let good = json!({"person_id": "p1", "address": [
        {"value": {"street": "1 Main St", "city": "Example"}, "source_system": "crm_a", "source_ref": "a-1", "recorded_at": "2026-12-01T00:00:00Z"},
        {"value": {"street": "2 High St"}, "source_system": "cs_platform_b", "source_ref": "b-1", "recorded_at": "2026-12-02T00:00:00Z", "assertion": "inferred"}
    ]});
    assert!(validate_instance(&d, "person", good.as_object().unwrap()).is_empty());
    let wrong = json!({"address": [{"value": {"street": 5}, "source_system": "crm_a", "source_ref": "a-1", "recorded_at": "2026-12-01T00:00:00Z"}]});
    assert!(!validate_instance(&d, "person", wrong.as_object().unwrap()).is_empty());
    let not_list = json!({"address": {"street": "x"}});
    assert!(!validate_instance(&d, "person", not_list.as_object().unwrap()).is_empty());
}

fn sec(markings: &[&str], subject_id: &str) -> SecurityContext {
    let s = Subject {
        tenant_id: TENANT,
        id: subject_id.into(),
        kind: SubjectKind::Human,
        roles: BTreeSet::from(["analyst".to_string()]),
        attributes: BTreeMap::new(),
        clearance: Classification::Confidential,
        mfa: true,
        agent_id: None,
        on_behalf_of: None,
    };
    SecurityContext::new(s, Arc::new(default_policy(TENANT)), markings.iter().map(|m| m.to_string()).collect())
}

#[test]
fn markings_are_and_at_every_level_and_inherited_by_derived_outputs() {
    let mut d = base();
    d.object_types[1].properties.push(PropertyDef { markings: vec!["pii".into()], ..prop("phone", DataType::String) });
    d.object_types[1].properties.push(PropertyDef {
        multi_valued: true,
        reducer: Some(Reducer::MostRecent),
        ..prop("salary", DataType::Integer)
    });
    let o = ObjectRecord {
        id: Uuid::from_u128(7),
        object_type: "person".into(),
        classification: "internal".into(),
        markings: vec!["hr".into()],
        owner: None,
        properties: BTreeMap::from([
            ("email".to_string(), json!("p@example.test")),
            ("phone".to_string(), json!("000")),
            (
                "salary".to_string(),
                json!([
                    {"value": 1, "source_system": "payroll", "source_ref": "x1", "recorded_at": "2026-12-01T00:00:00Z", "markings": ["comp"]},
                    {"value": 2, "source_system": "survey", "source_ref": "x2", "recorded_at": "2026-12-02T00:00:00Z"}
                ]),
            ),
        ]),
        provenance: json!({}),
        valid_from: Utc.with_ymd_and_hms(2020, 1, 1, 0, 0, 0).unwrap(),
        valid_to: None,
        synthetic: true,
        version: 1,
    };
    assert!(sec(&[], "u").present(&o, Some(&d)).is_none(), "object marking missing -> hidden");
    let hr = sec(&["hr"], "u").present(&o, Some(&d)).unwrap();
    assert!(hr.redacted_fields.contains(&"phone".to_string()), "property marking missing -> redacted");
    let salary = hr.object.properties.get("salary").and_then(|v| v.as_array()).map(Vec::len);
    assert_eq!(salary, Some(1), "value marking missing -> value dropped");
    let all = sec(&["hr", "pii", "comp"], "u").present(&o, Some(&d)).unwrap();
    assert!(all.redacted_fields.is_empty());
    let derived = sec(&["hr", "pii", "comp"], "u").derived_markings([&all], Some(&d));
    assert_eq!(derived, BTreeSet::from(["comp".to_string(), "hr".to_string(), "pii".to_string()]));
    let partial_view = sec(&["hr"], "u").derived_markings([&hr], Some(&d));
    assert_eq!(partial_view, BTreeSet::from(["hr".to_string()]), "only what the reader saw contributes");

    // Scoped sessions never exceed the user.
    let user = sec(&["hr", "pii"], "u");
    let agent = user.scoped(&BTreeSet::from(["pii".to_string(), "comp".to_string()]));
    assert_eq!(agent.markings, BTreeSet::from(["pii".to_string()]));

    // Removal needs a reason, a second person and an expand_access grant; the default policy
    // grants none, so removal is refused.
    let removal = |by: &str, why: &str| vec![MarkingRemoval { marking: "pii".into(), approved_by: by.into(), reason: why.into() }];
    assert!(user.remove_markings(&derived, &removal("reviewer", "")).is_err());
    assert!(user.remove_markings(&derived, &removal("u", "aggregate")).is_err());
    assert!(user.remove_markings(&derived, &removal("reviewer", "aggregate")).is_err());
    assert!(!user.can_expand_access("comp"), "a marking the caller does not hold can never be removed");
    assert_eq!(user.remove_markings(&derived, &[]).unwrap(), derived);
}
