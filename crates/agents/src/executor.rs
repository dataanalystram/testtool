//! Typed action-rule planning for M1 ontology action types (pure).
//!
//! [`plan_action`] turns an action type + parameters + the current state of the referenced
//! objects into concrete edits. The same function produces the dry-run diff shown to the
//! reviewer and, at execution, the edits that are applied (the store re-plans against the
//! locked current state and refuses when any object changed since the reviewed version).
//! [`compensation`] derives the inverse edits recorded with every execution.
//!
//! Executable rules: create / modify / create-or-modify / delete object, create / delete link,
//! notify (an outbox event; nothing is sent externally). Refused in M5: function-backed actions
//! and webhooks (external write operations stay disabled until M0.1 is fully integrated) and
//! legacy actions without typed rules.

use std::collections::{BTreeMap, BTreeSet};

use axiom_authorization::Verb;
use axiom_ontology::model::{ActionRule, ActionType, Condition, DataType, OntologyDefinition, ValueSource};
use axiom_ontology::validate::validate_instance;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::AgentError;

/// An object as the executor needs it (loaded through a security-aware read).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ObjectState {
    pub id: Uuid,
    pub object_type: String,
    pub properties: BTreeMap<String, Value>,
    pub version: i32,
}

/// The human the action is executed for (submission criteria are evaluated against them).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActorInfo {
    pub id: String,
    pub groups: BTreeSet<String>,
    pub markings: BTreeSet<String>,
}

/// A reference to an object: existing, or created by an earlier rule of the same action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum ObjRef {
    Existing(Uuid),
    Created(String),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Edit {
    Create { alias: String, object_type: String, properties: BTreeMap<String, Value> },
    Modify { object: Uuid, object_type: String, before: BTreeMap<String, Value>, after: BTreeMap<String, Value>, expected_version: i32 },
    Delete { object: Uuid, object_type: String, expected_version: i32 },
    CreateLink { link_type: String, source: ObjRef, target: ObjRef },
    DeleteLink { link_type: String, source: Uuid, target: Uuid },
    Notify { recipients: Value, template: String },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActionPlan {
    pub action_type: String,
    pub edits: Vec<Edit>,
}

impl ActionPlan {
    /// Existing objects the plan touches, with the version the plan was computed against.
    pub fn touched(&self) -> BTreeMap<Uuid, i32> {
        self.edits
            .iter()
            .filter_map(|e| match e {
                Edit::Modify { object, expected_version, .. } | Edit::Delete { object, expected_version, .. } => {
                    Some((*object, *expected_version))
                }
                _ => None,
            })
            .collect()
    }
    /// The reviewer-facing diff (no hidden data: built only from objects the session could read).
    pub fn diff(&self) -> Value {
        json!({"action_type": self.action_type, "edits": self.edits})
    }
}

/// An inverse edit, applied by a compensation run. `version` is the object's version right after
/// the execution: a compensation is refused when the object changed since (no lost update).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Compensation {
    /// Restore the previous values of the modified properties (Null = property was absent).
    Restore { object: Uuid, properties: BTreeMap<String, Value>, version: i32 },
    /// End the validity of an object the action created.
    Retire { object: Uuid, version: i32 },
    /// Restore an object the action retired, and re-create the links (relationship ids) that
    /// were ended with it.
    Revive {
        object: Uuid,
        version: i32,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        links: Vec<Uuid>,
    },
    /// End a link the action created. `link`: the relationship id the execution created (M0.4;
    /// when recorded, only that link is ended, never one re-created later with the same endpoints).
    Unlink {
        link_type: String,
        source: Uuid,
        target: Uuid,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        link: Option<Uuid>,
    },
    /// Re-create a link the action ended. `link`: the relationship id the execution ended (M0.4;
    /// when recorded, the compensation checks that this is still the ended link it re-creates).
    Relink {
        link_type: String,
        source: Uuid,
        target: Uuid,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        link: Option<Uuid>,
    },
}

fn act<'a>(def: &'a OntologyDefinition, api: &str) -> Result<&'a ActionType, AgentError> {
    def.action_types.iter().find(|a| a.api_name == api).ok_or_else(|| AgentError::Invalid(format!("unknown action type {api}")))
}

/// Refuse action types the M5 executor does not run.
pub fn check_executable(a: &ActionType) -> Result<(), AgentError> {
    if a.rules.is_empty() {
        return Err(AgentError::NotExecutable("action type has no typed rules".into()));
    }
    if !a.side_effects.is_empty() {
        return Err(AgentError::NotExecutable("declared side effects are not executable".into()));
    }
    for r in &a.rules {
        match r {
            ActionRule::Function { .. } => {
                return Err(AgentError::NotExecutable("function-backed actions are not executable in M5".into()));
            }
            ActionRule::Webhook { .. } => return Err(AgentError::NotExecutable("external writes (webhooks) are disabled".into())),
            _ => {}
        }
    }
    Ok(())
}

/// `(resource_type, verb)` pairs the given actions' rules need (least privilege for profiles).
pub fn required_authz(def: &OntologyDefinition, actions: &BTreeSet<String>) -> Result<BTreeSet<(String, Verb)>, AgentError> {
    let mut out = BTreeSet::new();
    for name in actions {
        let a = act(def, name)?;
        check_executable(a)?;
        for r in &a.rules {
            let needs: &[(&str, Verb)] = match r {
                ActionRule::CreateObject { .. } => &[("entity", Verb::Create)],
                ActionRule::ModifyObject { .. } => &[("entity", Verb::Update)],
                ActionRule::CreateOrModifyObject { .. } => &[("entity", Verb::Create), ("entity", Verb::Update)],
                // Deleting an object ends its links (M0.4: each one authorised as a relationship Delete).
                ActionRule::DeleteObject { .. } => &[("entity", Verb::Delete), ("relationship", Verb::Delete)],
                ActionRule::CreateLink { .. } => &[("relationship", Verb::Create)],
                ActionRule::DeleteLink { .. } => &[("relationship", Verb::Delete)],
                _ => &[],
            };
            out.extend(needs.iter().map(|(t, v)| (t.to_string(), *v)));
        }
    }
    Ok(out)
}

fn type_ok(dt: &DataType, v: &Value) -> bool {
    match dt {
        DataType::String => v.is_string(),
        DataType::Integer | DataType::Money => v.is_i64() || v.is_u64(),
        DataType::Decimal => v.is_number(),
        DataType::Boolean => v.is_boolean(),
        DataType::Date => v.as_str().is_some_and(|s| chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d").is_ok()),
        DataType::Timestamp => v.as_str().is_some_and(|s| DateTime::parse_from_rfc3339(s).is_ok()),
        DataType::Enum { values } => v.as_str().is_some_and(|s| values.iter().any(|x| x == s)),
        DataType::ObjectRef { .. } => v.as_str().is_some_and(|s| Uuid::parse_str(s).is_ok()),
        DataType::Struct { .. } => v.is_object(),
    }
}

/// Validate parameters against the action's declaration (unknown, missing, mistyped).
pub fn check_parameters(a: &ActionType, params: &Map<String, Value>) -> Result<(), AgentError> {
    for k in params.keys() {
        if !a.parameters.iter().any(|p| &p.api_name == k) {
            return Err(AgentError::Invalid(format!("unknown parameter {k}")));
        }
    }
    for p in &a.parameters {
        match params.get(&p.api_name) {
            None | Some(Value::Null) if p.required => return Err(AgentError::Invalid(format!("missing parameter {}", p.api_name))),
            Some(v) if !v.is_null() && !type_ok(&p.data_type, v) => {
                return Err(AgentError::Invalid(format!("parameter {} has the wrong type", p.api_name)));
            }
            _ => {}
        }
    }
    Ok(())
}

/// Object ids referenced by object-reference parameters (to be loaded before planning).
pub fn referenced_objects(
    def: &OntologyDefinition,
    action: &str,
    params: &Map<String, Value>,
) -> Result<BTreeMap<String, (Uuid, String)>, AgentError> {
    let a = act(def, action)?;
    let mut out = BTreeMap::new();
    for p in &a.parameters {
        if let DataType::ObjectRef { object_type } = &p.data_type
            && let Some(s) = params.get(&p.api_name).and_then(Value::as_str)
        {
            let id = Uuid::parse_str(s).map_err(|_| AgentError::Invalid(format!("parameter {} must be an object id", p.api_name)))?;
            out.insert(p.api_name.clone(), (id, object_type.clone()));
        }
    }
    Ok(out)
}

fn criteria_hold(a: &ActionType, params: &Map<String, Value>, actor: &ActorInfo) -> Result<(), AgentError> {
    for c in &a.submission_criteria {
        let all = c.all.iter().all(|cond| match cond {
            Condition::CurrentUserInGroup(g) => actor.groups.contains(g),
            Condition::CurrentUserHasMarking(m) => actor.markings.contains(m),
            Condition::ParameterPresent(p) => params.get(p).is_some_and(|v| !v.is_null()),
        });
        if !all {
            return Err(AgentError::Forbidden(c.message.clone()));
        }
    }
    Ok(())
}

struct Resolver<'a> {
    params: &'a Map<String, Value>,
    objects: &'a BTreeMap<Uuid, ObjectState>,
    refs: BTreeMap<String, (Uuid, String)>,
    actor: &'a ActorInfo,
    now: DateTime<Utc>,
}

impl Resolver<'_> {
    fn value(&self, src: &ValueSource) -> Result<Value, AgentError> {
        Ok(match src {
            ValueSource::FromParameter(p) => self.params.get(p).cloned().unwrap_or(Value::Null),
            ValueSource::FromObjectParameter { parameter, property } => {
                let (id, _) = self.refs.get(parameter).ok_or_else(|| AgentError::Invalid(format!("parameter {parameter} is not set")))?;
                let o = self.objects.get(id).ok_or(AgentError::NotFound)?;
                o.properties.get(property).cloned().unwrap_or(Value::Null)
            }
            ValueSource::Static(v) => v.clone(),
            ValueSource::CurrentUser => Value::String(self.actor.id.clone()),
            ValueSource::CurrentTime => Value::String(self.now.to_rfc3339()),
        })
    }
    fn values(&self, set: &BTreeMap<String, ValueSource>) -> Result<BTreeMap<String, Value>, AgentError> {
        set.iter().map(|(k, v)| Ok((k.clone(), self.value(v)?))).collect()
    }
    /// A link endpoint: an object-reference parameter naming an existing object the session can
    /// see (hidden == missing: `NotFound` BEFORE any type check, so a hidden object never yields a
    /// type-mismatch answer), or an alias created by an earlier rule. Returns the endpoint and its
    /// object type.
    fn obj(&self, name: &str, created: &BTreeMap<String, String>) -> Result<(ObjRef, String), AgentError> {
        if self.refs.contains_key(name) {
            let o = self.existing(name)?;
            return Ok((ObjRef::Existing(o.id), o.object_type.clone()));
        }
        if let Some(t) = created.get(name) {
            return Ok((ObjRef::Created(name.to_string()), t.clone()));
        }
        Err(AgentError::Invalid(format!("rule references {name}, which is neither an object parameter nor an earlier alias")))
    }
    /// An existing object parameter: visible first (absent from `objects` = `NotFound`), then typed.
    fn existing(&self, name: &str) -> Result<&ObjectState, AgentError> {
        let (id, ty) = self.refs.get(name).ok_or_else(|| AgentError::Invalid(format!("{name} is not an object parameter")))?;
        let o = self.objects.get(id).ok_or(AgentError::NotFound)?;
        if &o.object_type != ty {
            return Err(AgentError::Invalid(format!("{name} must be a {ty}")));
        }
        Ok(o)
    }
}

fn validate_props(def: &OntologyDefinition, object_type: &str, props: &BTreeMap<String, Value>) -> Result<(), AgentError> {
    let m: Map<String, Value> = props.iter().filter(|(_, v)| !v.is_null()).map(|(k, v)| (k.clone(), v.clone())).collect();
    let issues = validate_instance(def, object_type, &m);
    if issues.is_empty() {
        Ok(())
    } else {
        Err(AgentError::Invalid(issues.iter().map(|i| format!("{}: {}", i.path, i.message)).collect::<Vec<_>>().join("; ")))
    }
}

/// Plan an action. `objects` must hold every object referenced by an object parameter that the
/// session may see; a missing one is `NotFound` (hidden and missing are the same).
pub fn plan_action(
    def: &OntologyDefinition,
    action: &str,
    params: &Map<String, Value>,
    objects: &BTreeMap<Uuid, ObjectState>,
    actor: &ActorInfo,
    now: DateTime<Utc>,
) -> Result<ActionPlan, AgentError> {
    let a = act(def, action)?;
    check_executable(a)?;
    check_parameters(a, params)?;
    criteria_hold(a, params, actor)?;
    let r = Resolver { params, objects, refs: referenced_objects(def, action, params)?, actor, now };
    let mut created: BTreeMap<String, String> = BTreeMap::new();
    let mut edits = Vec::new();
    for rule in &a.rules {
        match rule {
            ActionRule::CreateObject { alias, object_type, set } => {
                let props = r.values(set)?;
                validate_props(def, object_type, &props)?;
                created.insert(alias.clone(), object_type.clone());
                edits.push(Edit::Create { alias: alias.clone(), object_type: object_type.clone(), properties: props });
            }
            ActionRule::ModifyObject { object, set } => {
                let o = r.existing(object)?;
                edits.push(modify(def, o, r.values(set)?)?);
            }
            ActionRule::CreateOrModifyObject { object, object_type, set } => {
                let vals = r.values(set)?;
                if r.refs.contains_key(object) {
                    let o = r.existing(object)?;
                    edits.push(modify(def, o, vals)?);
                } else {
                    validate_props(def, object_type, &vals)?;
                    created.insert(object.clone(), object_type.clone());
                    edits.push(Edit::Create { alias: object.clone(), object_type: object_type.clone(), properties: vals });
                }
            }
            ActionRule::DeleteObject { object } => {
                let o = r.existing(object)?;
                edits.push(Edit::Delete { object: o.id, object_type: o.object_type.clone(), expected_version: o.version });
            }
            ActionRule::CreateLink { link_type, source, target } => {
                let lt = def.link_type(link_type).ok_or_else(|| AgentError::Invalid(format!("unknown link type {link_type}")))?;
                let (s, st) = r.obj(source, &created)?;
                let (t, tt) = r.obj(target, &created)?;
                endpoint_types(link_type, &lt.source, &lt.target, &st, &tt)?;
                edits.push(Edit::CreateLink { link_type: link_type.clone(), source: s, target: t });
            }
            ActionRule::DeleteLink { link_type, source, target } => {
                let lt = def.link_type(link_type).ok_or_else(|| AgentError::Invalid(format!("unknown link type {link_type}")))?;
                let (s, st) = r.obj(source, &created)?;
                let (t, tt) = r.obj(target, &created)?;
                let (ObjRef::Existing(s), ObjRef::Existing(t)) = (s, t) else {
                    return Err(AgentError::Invalid("delete_link needs existing objects".into()));
                };
                endpoint_types(link_type, &lt.source, &lt.target, &st, &tt)?;
                edits.push(Edit::DeleteLink { link_type: link_type.clone(), source: s, target: t });
            }
            ActionRule::Notify { recipients, template } => {
                edits.push(Edit::Notify { recipients: r.value(recipients)?, template: template.clone() });
            }
            ActionRule::Function { .. } | ActionRule::Webhook { .. } => {
                return Err(AgentError::NotExecutable("rule kind not executable".into()));
            }
        }
    }
    Ok(ActionPlan { action_type: action.to_string(), edits })
}

/// Link endpoint types (checked only after both endpoints resolved as visible).
fn endpoint_types(link_type: &str, want_s: &str, want_t: &str, s: &str, t: &str) -> Result<(), AgentError> {
    if s != want_s || t != want_t {
        return Err(AgentError::Invalid(format!("{link_type} endpoints must be {want_s} -> {want_t}")));
    }
    Ok(())
}

fn modify(def: &OntologyDefinition, o: &ObjectState, set: BTreeMap<String, Value>) -> Result<Edit, AgentError> {
    let mut full = o.properties.clone();
    let mut before = BTreeMap::new();
    for (k, v) in &set {
        before.insert(k.clone(), o.properties.get(k).cloned().unwrap_or(Value::Null));
        full.insert(k.clone(), v.clone());
    }
    validate_props(def, &o.object_type, &full)?;
    Ok(Edit::Modify { object: o.id, object_type: o.object_type.clone(), before, after: set, expected_version: o.version })
}

/// The inverse of an executed plan. `created` maps each created alias to its new object id;
/// `versions` holds each touched or created object's version right after the execution (an
/// object missing from it gets version 0, which never matches, so its compensation is refused).
pub fn compensation(plan: &ActionPlan, created: &BTreeMap<String, Uuid>, versions: &BTreeMap<Uuid, i32>) -> Vec<Compensation> {
    let id = |r: &ObjRef| match r {
        ObjRef::Existing(u) => Some(*u),
        ObjRef::Created(a) => created.get(a).copied(),
    };
    let ver = |u: &Uuid| versions.get(u).copied().unwrap_or(0);
    let mut out: Vec<Compensation> = plan
        .edits
        .iter()
        .filter_map(|e| match e {
            Edit::Create { alias, .. } => created.get(alias).map(|u| Compensation::Retire { object: *u, version: ver(u) }),
            Edit::Modify { object, before, .. } => {
                Some(Compensation::Restore { object: *object, properties: before.clone(), version: ver(object) })
            }
            Edit::Delete { object, .. } => Some(Compensation::Revive { object: *object, version: ver(object), links: vec![] }),
            Edit::CreateLink { link_type, source, target } => {
                Some(Compensation::Unlink { link_type: link_type.clone(), source: id(source)?, target: id(target)?, link: None })
            }
            Edit::DeleteLink { link_type, source, target } => {
                Some(Compensation::Relink { link_type: link_type.clone(), source: *source, target: *target, link: None })
            }
            Edit::Notify { .. } => None,
        })
        .collect();
    // Undo in reverse order.
    out.reverse();
    out
}
