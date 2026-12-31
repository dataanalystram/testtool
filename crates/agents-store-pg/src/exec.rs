//! The governed action-rule executor. One tenant transaction, bound to the AGENT principal,
//! does all of this or none of it:
//!
//! 1. kill switch and session validity (the session subject = agent ∩ purpose ∩ human);
//! 2. a single-use permit for `Execute` on the draft's `ontology_action`, issued only when the
//!    recorded human approval (`approval_ref`, PostgreSQL) covers exactly this agent, draft and
//!    verb, and redeemed in the durable ledger (re-validated against the CURRENT policy);
//! 3. re-planning against the locked current objects: any object whose version moved since the
//!    reviewed diff refuses the execution (the human approved a specific diff);
//! 4. per-edit authorisation of every object write for the session subject;
//! 5. the edits, the notify outbox events, the `agent.action.executed` outbox event, the audit
//!    event (state hashes only, approval reference), the compensation record and the draft
//!    status.
//!
//! A refusal is final for the draft (`failed`, recorded by the caller in a new transaction); a
//! storage error rolls everything back and the job is retried.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axiom_agents::definition::{HumanSnapshot, session};
use axiom_agents::drafts::DraftStatus;
use axiom_agents::executor::{
    ActionPlan, ActorInfo, Compensation, Edit, ObjRef, ObjectState, compensation, plan_action, referenced_objects,
};
use axiom_agents::policy::ONTOLOGY_ACTION;
use axiom_audit::{AuditEvent, Decision as AuditDecision, Outcome, append};
use axiom_authorization::{
    Action, Channel, Classification, Denied, Enforcer, PolicySet, RequestContext, Resource, Subject, Verb, authorize,
};
use axiom_events::{NewEvent, enqueue};
use axiom_ontology::model::{Assertion, OntologyDefinition};
use axiom_ontology::security::{ObjectRecord, SecurityContext};
use axiom_ontology::validate::validate_instance;
use axiom_ontology_store_pg::store::{self as ostore, LinkInput, ObjectInput};
use axiom_tenancy::TenantTx;
use chrono::{DateTime, Utc};
use serde_json::{Map, Value, json};
use sqlx::Row;
use uuid::Uuid;

use crate::StoreError;
use crate::registry::StoredAgent;
use crate::store::{DraftRow, RunRow, touched_from};

/// Why an execution was refused (final for the draft) or failed (retryable).
#[derive(Debug, thiserror::Error)]
pub enum ExecError {
    #[error("refused: {0}")]
    Refused(String),
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// The ontology the executor runs against (the published version).
pub async fn published(tx: &mut TenantTx) -> Result<(i32, OntologyDefinition), StoreError> {
    ostore::published(tx.conn()).await?.ok_or_else(|| StoreError::Invalid("no published ontology".into()))
}

/// Read entity records by id (`lock`: `FOR UPDATE`), WITHOUT any visibility filter: callers
/// must pass every row through [`SecurityContext::can_see`] before using it.
async fn fetch_records(tx: &mut TenantTx, ids: &[Uuid], lock: bool) -> Result<Vec<ObjectRecord>, StoreError> {
    if ids.is_empty() {
        return Ok(vec![]);
    }
    let sql = format!(
        "SELECT e.id, t.api_name, e.classification, e.markings, e.owner_id, e.properties, e.provenance, e.valid_from, e.valid_to,
                e.synthetic, e.version
         FROM axiom.entities e JOIN axiom.object_types t ON t.tenant_id = e.tenant_id AND t.id = e.object_type_id
         WHERE e.id = ANY($1) ORDER BY e.id{}",
        if lock { " FOR UPDATE OF e" } else { "" }
    );
    let rows = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(ids.to_vec()).fetch_all(tx.conn()).await?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let props: Value = r.try_get("properties")?;
        out.push(ObjectRecord {
            id: r.try_get("id")?,
            object_type: r.try_get("api_name")?,
            classification: r.try_get("classification")?,
            markings: r.try_get("markings")?,
            owner: r.try_get("owner_id")?,
            properties: props.as_object().map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect()).unwrap_or_default(),
            provenance: r.try_get("provenance")?,
            valid_from: r.try_get("valid_from")?,
            valid_to: r.try_get("valid_to")?,
            synthetic: r.try_get("synthetic")?,
            version: r.try_get("version")?,
        });
    }
    Ok(out)
}

/// Load the objects an action's object parameters reference (link endpoints included), visible
/// to `sec`, current at `now` (`lock`: `FOR UPDATE`). Hidden and missing objects are simply
/// absent, so the planner answers both with the same `NotFound`.
pub async fn load_objects(
    tx: &mut TenantTx,
    sec: &SecurityContext,
    ids: &[Uuid],
    lock: bool,
) -> Result<(BTreeMap<Uuid, ObjectState>, BTreeMap<Uuid, ObjectRecord>), StoreError> {
    let mut states = BTreeMap::new();
    let mut records = BTreeMap::new();
    for o in fetch_records(tx, ids, lock).await? {
        if !sec.is_current(o.valid_from, o.valid_to, sec.now) || !sec.can_see(&o) {
            continue;
        }
        states.insert(
            o.id,
            ObjectState { id: o.id, object_type: o.object_type.clone(), properties: o.properties.clone(), version: o.version },
        );
        records.insert(o.id, o);
    }
    Ok((states, records))
}

/// The authorization resource of a draft's action.
pub fn action_resource(
    tenant: Uuid,
    draft_id: Option<Uuid>,
    requested_by: &str,
    class: Classification,
    markings: &BTreeSet<String>,
) -> Resource {
    Resource {
        tenant_id: tenant,
        resource_type: ONTOLOGY_ACTION.into(),
        id: draft_id.map(|d| d.to_string()),
        owner: Some(requested_by.to_string()),
        classification: class,
        attributes: BTreeMap::new(),
        fields: BTreeSet::new(),
    }
    .with_markings(markings.iter().cloned())
}

/// A dry run: the plan, its labels and the touched versions. Also checks that the session
/// would be authorised to execute it once a human approves (no approval is implied).
#[derive(Debug, Clone)]
pub struct DryRun {
    pub plan: ActionPlan,
    pub classification: Classification,
    pub markings: BTreeSet<String>,
    pub touched: BTreeMap<Uuid, i32>,
    pub risk_class: &'static str,
}

fn actor(human: &HumanSnapshot) -> ActorInfo {
    ActorInfo { id: human.id.clone(), groups: human.groups.clone(), markings: human.markings.clone() }
}

fn labels(def: &OntologyDefinition, plan: &ActionPlan, records: &BTreeMap<Uuid, ObjectRecord>) -> (Classification, BTreeSet<String>) {
    let mut class = Classification::Internal;
    let mut marks = BTreeSet::new();
    for o in records.values() {
        class = class.max(Classification::parse(&o.classification).unwrap_or(Classification::Restricted));
        marks.extend(o.markings.iter().cloned());
    }
    for e in &plan.edits {
        if let Edit::Create { object_type, .. } = e
            && let Some(t) = def.object_type(object_type)
        {
            class = class.max(Classification::parse(&t.classification).unwrap_or(Classification::Restricted));
            marks.extend(t.markings.iter().cloned());
        }
    }
    (class, marks)
}

fn risk(plan: &ActionPlan, class: Classification) -> &'static str {
    let destructive = plan.edits.iter().any(|e| matches!(e, Edit::Delete { .. } | Edit::DeleteLink { .. }));
    if destructive || class >= Classification::Confidential {
        "high"
    } else if plan.edits.iter().any(|e| !matches!(e, Edit::Notify { .. })) {
        "medium"
    } else {
        "low"
    }
}

/// The `relationship` resource of a link write, labelled with its endpoints' labels.
fn link_resource(tenant: Uuid, class: Classification, markings: impl Iterator<Item = String>) -> Resource {
    Resource {
        tenant_id: tenant,
        resource_type: "relationship".into(),
        id: None,
        owner: None,
        classification: class,
        attributes: BTreeMap::new(),
        fields: BTreeSet::new(),
    }
    .with_markings(markings)
}

fn entity_resource(tenant: Uuid, o: &ObjectRecord, fields: BTreeSet<String>) -> Resource {
    Resource {
        tenant_id: tenant,
        resource_type: "entity".into(),
        id: Some(o.id.to_string()),
        owner: o.owner.clone(),
        classification: Classification::parse(&o.classification).unwrap_or(Classification::Restricted),
        attributes: BTreeMap::new(),
        fields,
    }
    .with_markings(o.markings.iter().cloned())
}

/// Authorise every object write of `plan` for `subject` (pure; same function as everything else).
pub fn authorize_edits(
    policy: &PolicySet,
    subject: &Subject,
    def: &OntologyDefinition,
    plan: &ActionPlan,
    records: &BTreeMap<Uuid, ObjectRecord>,
    ctx: &RequestContext,
) -> Result<(), String> {
    let tenant = subject.tenant_id;
    let entity = |id: Option<Uuid>, owner: Option<String>, class: &str, marks: &[String], fields: BTreeSet<String>| {
        Resource {
            tenant_id: tenant,
            resource_type: "entity".into(),
            id: id.map(|i| i.to_string()),
            owner,
            classification: Classification::parse(class).unwrap_or(Classification::Restricted),
            attributes: BTreeMap::new(),
            fields,
        }
        .with_markings(marks.iter().cloned())
    };
    // A link carries the labels of both endpoints (highest classification, union of markings):
    // writing it needs the same clearance and markings as reading either object.
    let endpoint = |r: &ObjRef| -> Result<(Classification, Vec<String>), String> {
        match r {
            ObjRef::Existing(id) => {
                let o = records.get(id).ok_or("not_found")?;
                Ok((Classification::parse(&o.classification).unwrap_or(Classification::Restricted), o.markings.clone()))
            }
            ObjRef::Created(alias) => {
                let ty = plan
                    .edits
                    .iter()
                    .find_map(|e| match e {
                        Edit::Create { alias: a, object_type, .. } if a == alias => Some(object_type),
                        _ => None,
                    })
                    .ok_or("unknown_alias")?;
                let t = def.object_type(ty).ok_or("unknown_object_type")?;
                Ok((Classification::parse(&t.classification).unwrap_or(Classification::Restricted), t.markings.clone()))
            }
        }
    };
    let link = |s: &ObjRef, t: &ObjRef| -> Result<Resource, String> {
        let (sc, sm) = endpoint(s)?;
        let (tc, tm) = endpoint(t)?;
        Ok(link_resource(tenant, sc.max(tc), sm.into_iter().chain(tm)))
    };
    for e in &plan.edits {
        let (verb, res) = match e {
            Edit::Modify { object, after, .. } => {
                let o = records.get(object).ok_or_else(|| "not_found".to_string())?;
                (Verb::Update, entity(Some(*object), o.owner.clone(), &o.classification, &o.markings, after.keys().cloned().collect()))
            }
            Edit::Delete { object, .. } => {
                let o = records.get(object).ok_or_else(|| "not_found".to_string())?;
                (Verb::Delete, entity(Some(*object), o.owner.clone(), &o.classification, &o.markings, BTreeSet::new()))
            }
            Edit::Create { object_type, properties, .. } => {
                let t = def.object_type(object_type).ok_or_else(|| "unknown_object_type".to_string())?;
                (Verb::Create, entity(None, None, &t.classification, &t.markings, properties.keys().cloned().collect()))
            }
            Edit::CreateLink { source, target, .. } => (Verb::Create, link(source, target)?),
            Edit::DeleteLink { source, target, .. } => (Verb::Delete, link(&ObjRef::Existing(*source), &ObjRef::Existing(*target))?),
            Edit::Notify { .. } => continue,
        };
        let d = authorize(policy, subject, &Action::new(verb, &res.resource_type), &res, ctx);
        if !d.allowed {
            return Err(format!("{}:{}:{:?}", res.resource_type, verb.as_str(), d.reason));
        }
    }
    Ok(())
}

/// Dry-run a proposal for the agent session `subject` acting for `human`.
pub async fn dry_run(
    tx: &mut TenantTx,
    policy: &Arc<PolicySet>,
    subject: &Subject,
    human: &HumanSnapshot,
    action: &str,
    params: &Map<String, Value>,
    now: DateTime<Utc>,
) -> Result<DryRun, StoreError> {
    let (_, def) = published(tx).await?;
    let refs = referenced_objects(&def, action, params)?;
    let ids: Vec<Uuid> = refs.values().map(|(id, _)| *id).collect();
    let sec = SecurityContext { now, ..SecurityContext::new(subject.clone(), policy.clone(), subject.markings()) };
    let (states, records) = load_objects(tx, &sec, &ids, false).await?;
    let plan = plan_action(&def, action, params, &states, &actor(human), now)?;
    let (classification, markings) = labels(&def, &plan, &records);
    // Would the session be allowed once a human approves? (A placeholder reference only satisfies
    // the "approval present" shape check of the pure decision; no permit is issued here.)
    let ctx = RequestContext { now, channel: Channel::Job, approval_ref: Some("pending-human-approval".into()) };
    let res = action_resource(subject.tenant_id, None, &human.id, classification, &markings);
    let d = authorize(policy, subject, &Action::new(Verb::Execute, ONTOLOGY_ACTION), &res, &ctx);
    if !d.allowed {
        return Err(StoreError::Forbidden(format!("ontology_action:execute:{:?}", d.reason)));
    }
    authorize_edits(policy, subject, &def, &plan, &records, &ctx).map_err(StoreError::Forbidden)?;
    let risk_class = risk(&plan, classification);
    Ok(DryRun { touched: plan.touched(), plan, classification, markings, risk_class })
}

/// The executed result recorded on the draft.
#[derive(Debug, Clone)]
pub struct Executed {
    pub created: BTreeMap<String, Uuid>,
    pub compensation: Vec<Compensation>,
    pub policy_ref: String,
}

fn obj_id(r: &ObjRef, created: &BTreeMap<String, Uuid>) -> Result<Uuid, ExecError> {
    match r {
        ObjRef::Existing(u) => Ok(*u),
        ObjRef::Created(a) => created.get(a).copied().ok_or_else(|| ExecError::Refused(format!("alias {a} not created"))),
    }
}

/// Execute an APPROVED draft inside `tx`, which must be bound to the agent principal
/// (`BoundPrincipal::new(agent_id, ActorType::Agent, false)`). The caller locked the draft row
/// (`store::draft(.., true)`) and commits `tx` only on `Ok`.
pub async fn execute(
    tx: &mut TenantTx,
    enforcer: &Enforcer,
    agent: &StoredAgent,
    run: &RunRow,
    draft: &DraftRow,
    now: DateTime<Utc>,
) -> Result<Executed, ExecError> {
    if draft.status != DraftStatus::Approved {
        return Err(ExecError::Refused(format!("draft is {}", draft.status.as_str())));
    }
    if crate::kill::engaged(tx, &agent.def.agent_id).await? {
        return Err(ExecError::Refused("kill switch engaged".into()));
    }
    // Defence in depth: the planner enforces the allowlist; the executor re-checks it.
    if !agent.def.allowed_actions.contains(&draft.action_type) {
        return Err(ExecError::Refused(format!("action type {} is not on the agent's allowlist", draft.action_type)));
    }
    // M0.4: the session's human must still be active in the tenant (disabled / offboarded refuse).
    if axiom_authorization::principals::is_inactive(tx, &run.human.id).await.map_err(StoreError::from)? {
        return Err(ExecError::Refused("the requesting human is disabled or offboarded".into()));
    }
    let tenant = tx.context().tenant_id().as_uuid();
    let subject = session(&agent.def, &agent.action_needs, tenant, run.id, &run.human, run.created_at)
        .subject(now)
        .map_err(|e| ExecError::Refused(e.to_string()))?;
    let class = Classification::parse(&draft.classification).unwrap_or(Classification::Restricted);
    let markings: BTreeSet<String> = draft.markings.iter().cloned().collect();
    let resource = action_resource(tenant, Some(draft.id), &draft.requested_by, class, &markings);
    let action = Action::new(Verb::Execute, ONTOLOGY_ACTION);
    let ctx = RequestContext { now, channel: Channel::Job, approval_ref: draft.approval_ref.clone() };
    let permit = match enforcer.check_durable(&subject, &action, &resource, &ctx, tx).await {
        Ok(p) => p,
        Err(Denied(d)) => return Err(ExecError::Refused(format!("not authorised: {:?}", d.reason))),
    };
    let policy_ref = permit.decision().policy_ref();
    let auth =
        enforcer.redeem_durable(permit, &subject, &action, &resource, &ctx, tx).await.map_err(|e| ExecError::Refused(e.to_string()))?;
    auth.ensure_may_commit().map_err(|e| ExecError::Refused(e.to_string()))?;

    // Re-plan against the locked current state; the reviewed versions must still hold.
    let policy = enforcer.policy_for(tenant);
    let (version, def) = published(tx).await?;
    let params = draft.parameters.as_object().cloned().unwrap_or_default();
    let refs = referenced_objects(&def, &draft.action_type, &params).map_err(|e| ExecError::Refused(e.to_string()))?;
    let ids: Vec<Uuid> = refs.values().map(|(id, _)| *id).collect();
    let sec = SecurityContext { now, ..SecurityContext::new(subject.clone(), policy.clone(), subject.markings()) };
    let (states, records) = load_objects(tx, &sec, &ids, true).await?;
    let plan =
        plan_action(&def, &draft.action_type, &params, &states, &actor(&run.human), now).map_err(|e| ExecError::Refused(e.to_string()))?;
    if plan.touched() != touched_from(&draft.touched) {
        return Err(ExecError::Refused("stale: a target object changed after the draft was reviewed".into()));
    }
    authorize_edits(&policy, &subject, &def, &plan, &records, &ctx).map_err(|e| ExecError::Refused(format!("not authorised: {e}")))?;

    let provenance = json!({"method": "action", "action_type": draft.action_type, "draft_id": draft.id, "agent_id": agent.def.agent_id,
        "approval_ref": draft.approval_ref, "executed_at": now});
    let mut created: BTreeMap<String, Uuid> = BTreeMap::new();
    // Links ended because their object was deleted (re-created by the compensation's Revive).
    let mut closed_links: BTreeMap<Uuid, Vec<Uuid>> = BTreeMap::new();
    // Relationship ids the execution created / ended, by (link type, source, target): recorded in
    // the Unlink / Relink compensation so a rollback acts on exactly that link.
    let mut created_links: BTreeMap<(String, Uuid, Uuid), Uuid> = BTreeMap::new();
    let mut ended_links: BTreeMap<(String, Uuid, Uuid), Uuid> = BTreeMap::new();
    for (i, e) in plan.edits.iter().enumerate() {
        match e {
            Edit::Modify { object, after, expected_version, .. } => {
                let set: Map<String, Value> = after.iter().filter(|(_, v)| !v.is_null()).map(|(k, v)| (k.clone(), v.clone())).collect();
                let unset: Vec<String> = after.iter().filter(|(_, v)| v.is_null()).map(|(k, _)| k.clone()).collect();
                let n = sqlx::query(
                    "UPDATE axiom.entities SET properties = (properties || $2::jsonb) - $3::text[], provenance = $4, version = version + 1,
                            updated_at = now(), ontology_version = $5
                     WHERE id = $1 AND version = $6 AND valid_to IS NULL",
                )
                .bind(object)
                .bind(Value::Object(set))
                .bind(&unset)
                .bind(&provenance)
                .bind(version)
                .bind(expected_version)
                .execute(tx.conn())
                .await
                .map_err(StoreError::from)?
                .rows_affected();
                if n != 1 {
                    return Err(ExecError::Refused("stale: object changed during execution".into()));
                }
            }
            Edit::Create { alias, object_type, properties } => {
                let input = ObjectInput {
                    object_type: object_type.clone(),
                    source_system: "axiom_action".into(),
                    source_object: draft.action_type.clone(),
                    source_id: format!("{}:{alias}", draft.id),
                    properties: properties.iter().filter(|(_, v)| !v.is_null()).map(|(k, v)| (k.clone(), v.clone())).collect(),
                    classification: None,
                    extra_markings: vec![],
                    owner: Some(draft.requested_by.clone()),
                    valid_from: None,
                    valid_to: None,
                    evidence_id: None,
                    synthetic: false,
                };
                let id = ostore::upsert_object(tx.conn(), &def, version, &input).await.map_err(StoreError::from)?;
                created.insert(alias.clone(), id);
            }
            Edit::Delete { object, expected_version, .. } => {
                let n = sqlx::query(
                    "UPDATE axiom.entities SET valid_to = now(), version = version + 1, provenance = $2, updated_at = now()
                     WHERE id = $1 AND version = $3 AND valid_to IS NULL",
                )
                .bind(object)
                .bind(&provenance)
                .bind(expected_version)
                .execute(tx.conn())
                .await
                .map_err(StoreError::from)?
                .rows_affected();
                if n != 1 {
                    return Err(ExecError::Refused("stale: object changed during execution".into()));
                }
                // A deleted object keeps no current links. M0.4: every link it ends must be visible
                // to the session (other endpoint) and authorised (relationship Delete with both
                // endpoints' labels); otherwise nothing is executed, so the compensation record
                // never holds the id of a link the session could not see.
                let rec = records.get(object).ok_or_else(|| ExecError::Refused("not authorised: not_found".into()))?;
                let ended = end_links_of(tx, &sec, &policy, &subject, &ctx, rec)
                    .await?
                    .ok_or_else(|| ExecError::Refused("not authorised: the object has links this session may not end".into()))?;
                closed_links.insert(*object, ended);
            }
            Edit::CreateLink { link_type, source, target } => {
                let l = LinkInput {
                    link_type: link_type.clone(),
                    source: obj_id(source, &created)?,
                    target: obj_id(target, &created)?,
                    assertion: Assertion::Fact,
                    confidence: None,
                    evidence_ids: vec![],
                    rule: Some(format!("action:{}", draft.action_type)),
                    synthetic: false,
                };
                let lid = ostore::link(tx.conn(), &def, &l).await.map_err(|e| match e {
                    axiom_ontology::OntologyError::Cardinality(m) => ExecError::Refused(format!("link refused: {m}")),
                    axiom_ontology::OntologyError::Invalid(_) => ExecError::Refused("link refused: invalid endpoints".into()),
                    other => ExecError::Store(StoreError::from(other)),
                })?;
                created_links.insert((link_type.clone(), l.source, l.target), lid);
            }
            Edit::DeleteLink { link_type, source, target } => {
                let ended: Vec<Uuid> = sqlx::query_scalar(
                    "UPDATE axiom.relationships r SET valid_to = now() FROM axiom.relationship_types rt
                     WHERE rt.tenant_id = r.tenant_id AND rt.id = r.relationship_type_id AND rt.api_name = $1
                       AND r.source_entity_id = $2 AND r.target_entity_id = $3 AND r.valid_to IS NULL RETURNING r.id",
                )
                .bind(link_type)
                .bind(source)
                .bind(target)
                .fetch_all(tx.conn())
                .await
                .map_err(StoreError::from)?;
                // A no-op is not an execution (and must not record a Relink compensation).
                if ended.is_empty() {
                    return Err(ExecError::Refused("link refused: no such current link".into()));
                }
                if let [one] = ended.as_slice() {
                    ended_links.insert((link_type.clone(), *source, *target), *one);
                }
            }
            Edit::Notify { recipients, template } => {
                enqueue(
                    tx,
                    &NewEvent {
                        aggregate_type: "agent_draft".into(),
                        aggregate_id: draft.id,
                        event_type: "agent.action.notify".into(),
                        payload: json!({"draft_id": draft.id, "action_type": draft.action_type, "template": template, "recipients": recipients}),
                        idempotency_key: format!("agent-notify-{}-{i}", draft.id),
                    },
                )
                .await
                .map_err(StoreError::from)?;
            }
        }
    }
    // Versions right after the execution: a later compensation is refused if any object moved since.
    let mut vids: Vec<Uuid> = plan.touched().keys().copied().collect();
    vids.extend(created.values().copied());
    let versions: BTreeMap<Uuid, i32> = sqlx::query_as::<_, (Uuid, i32)>("SELECT id, version FROM axiom.entities WHERE id = ANY($1)")
        .bind(&vids)
        .fetch_all(tx.conn())
        .await
        .map_err(StoreError::from)?
        .into_iter()
        .collect();
    let mut comp = compensation(&plan, &created, &versions);
    for c in comp.iter_mut() {
        match c {
            Compensation::Revive { object, links, .. } => {
                if let Some(l) = closed_links.get(object) {
                    links.clone_from(l);
                }
            }
            Compensation::Unlink { link_type, source, target, link } => {
                *link = created_links.get(&(link_type.clone(), *source, *target)).copied();
            }
            Compensation::Relink { link_type, source, target, link } => {
                *link = ended_links.get(&(link_type.clone(), *source, *target)).copied();
            }
            _ => {}
        }
    }
    enqueue(
        tx,
        &NewEvent {
            aggregate_type: "agent_draft".into(),
            aggregate_id: draft.id,
            event_type: "agent.action.executed".into(),
            payload: json!({"draft_id": draft.id, "run_id": run.id, "agent_id": agent.def.agent_id, "action_type": draft.action_type,
                "edits": plan.edits.len(), "created": created}),
            idempotency_key: format!("agent-exec-{}", draft.id),
        },
    )
    .await
    .map_err(StoreError::from)?;
    let before = json!(
        plan.edits
            .iter()
            .filter_map(|e| match e {
                Edit::Modify { object, before, .. } => Some(json!({"object": object, "before": before})),
                _ => None,
            })
            .collect::<Vec<_>>()
    );
    let ev = AuditEvent::new(ONTOLOGY_ACTION, Some(draft.id.to_string()), "execute", AuditDecision::Allow, Outcome::Success)
        .policy(policy_ref.clone())
        .approval(draft.approval_ref.clone().unwrap_or_default())
        .prev_state(before.to_string().as_bytes())
        .result_state(plan.diff().to_string().as_bytes());
    append(tx, &ev).await.map_err(StoreError::from)?;
    let execution = json!({"created": created, "executed_at": now, "ontology_version": version, "policy_ref": policy_ref});
    let comp_json = serde_json::to_value(&comp).map_err(StoreError::from)?;
    crate::store::finish(tx, draft.id, DraftStatus::Executed, Some(&execution), Some(&comp_json), None).await?;
    Ok(Executed { created, compensation: comp, policy_ref })
}

fn stale(what: &str) -> StoreError {
    StoreError::Conflict(format!("stale: {what} changed after the action was executed; nothing was rolled back"))
}

fn check_props(def: &OntologyDefinition, object_type: &str, props: &BTreeMap<String, Value>) -> Result<(), StoreError> {
    let m: Map<String, Value> = props.iter().filter(|(_, v)| !v.is_null()).map(|(k, v)| (k.clone(), v.clone())).collect();
    let issues = validate_instance(def, object_type, &m);
    if issues.is_empty() {
        Ok(())
    } else {
        Err(StoreError::Conflict(format!(
            "the rollback would violate the current ontology: {}",
            issues.iter().map(|i| format!("{}: {}", i.path, i.message)).collect::<Vec<_>>().join("; ")
        )))
    }
}

/// Apply a draft's compensation record (inverse edits, reverse order) in `tx`, bound to the
/// compensating HUMAN `human`. All or nothing: any refusal returns an error and the caller rolls
/// the transaction back (a partial rollback is never reported as compensated). For every edit:
///
/// * every object (and both endpoints of every link) is loaded through `human`'s security
///   context with its CURRENT classification and markings; one `human` cannot see refuses;
/// * the write is authorised for `human` per edit (entity Update / Create / Delete; relationship
///   Create / Delete labelled with both endpoints' labels), with the current labels;
/// * object writes are version-checked against the version recorded right after the execution
///   (a later edit refuses with `stale`, no lost update); restored or revived values are
///   validated against the CURRENT published ontology and stamped with its version;
/// * every statement must affect exactly the expected rows (a no-op is a refusal).
pub async fn apply_compensation(
    tx: &mut TenantTx,
    policy: &Arc<PolicySet>,
    human: &Subject,
    draft_id: Uuid,
    comps: &[Compensation],
    now: DateTime<Utc>,
) -> Result<(), StoreError> {
    let (ont_version, def) = published(tx).await?;
    let tenant = human.tenant_id;
    let sec = SecurityContext { now, ..SecurityContext::new(human.clone(), policy.clone(), human.markings()) };
    let ctx = RequestContext { now, channel: Channel::Rest, approval_ref: None };
    let provenance = json!({"method": "compensation", "draft_id": draft_id, "by": human.id});

    // Links ended together with a deleted object (to re-create on Revive).
    let link_ids: Vec<Uuid> = comps
        .iter()
        .flat_map(|c| match c {
            Compensation::Revive { links, .. } => links.clone(),
            _ => vec![],
        })
        .collect();
    let mut relinks: BTreeMap<Uuid, (String, Uuid, Uuid)> = BTreeMap::new();
    if !link_ids.is_empty() {
        let rows: Vec<(Uuid, String, Uuid, Uuid)> = sqlx::query_as(
            "SELECT r.id, rt.api_name, r.source_entity_id, r.target_entity_id FROM axiom.relationships r
             JOIN axiom.relationship_types rt ON rt.tenant_id = r.tenant_id AND rt.id = r.relationship_type_id WHERE r.id = ANY($1)",
        )
        .bind(&link_ids)
        .fetch_all(tx.conn())
        .await?;
        relinks = rows.into_iter().map(|(id, lt, s, t)| (id, (lt, s, t))).collect();
    }
    let mut ids: BTreeSet<Uuid> = BTreeSet::new();
    for c in comps {
        match c {
            Compensation::Restore { object, .. } | Compensation::Retire { object, .. } | Compensation::Revive { object, .. } => {
                ids.insert(*object);
            }
            Compensation::Unlink { source, target, .. } | Compensation::Relink { source, target, .. } => {
                ids.insert(*source);
                ids.insert(*target);
            }
        }
    }
    for (_, s, t) in relinks.values() {
        ids.insert(*s);
        ids.insert(*t);
    }
    let idv: Vec<Uuid> = ids.into_iter().collect();
    // Visible to the compensating human (current labels); retired objects are kept (Revive).
    let mut recs: BTreeMap<Uuid, ObjectRecord> =
        fetch_records(tx, &idv, true).await?.into_iter().filter(|o| sec.can_see(o)).map(|o| (o.id, o)).collect();
    let mut live: BTreeMap<Uuid, bool> = recs.iter().map(|(id, o)| (*id, sec.is_current(o.valid_from, o.valid_to, now))).collect();
    // Version each object must have before its next compensating write.
    let mut expect: BTreeMap<Uuid, i32> = BTreeMap::new();

    let allow = |verb: Verb, res: &Resource| -> Result<(), StoreError> {
        let d = authorize(policy, human, &Action::new(verb, &res.resource_type), res, &ctx);
        if d.allowed { Ok(()) } else { Err(StoreError::Forbidden(format!("{}:{}:{:?}", res.resource_type, verb.as_str(), d.reason))) }
    };
    // A target the compensating human cannot see answers like a missing one (404, no oracle).
    let hidden = || StoreError::NotFound;

    for c in comps {
        match c {
            Compensation::Restore { object, properties, version } => {
                let o = recs.get(object).ok_or_else(hidden)?;
                if !live.get(object).copied().unwrap_or(false) {
                    return Err(stale("the object"));
                }
                allow(Verb::Update, &entity_resource(tenant, o, properties.keys().cloned().collect()))?;
                let mut full = o.properties.clone();
                for (k, v) in properties {
                    if v.is_null() {
                        full.remove(k);
                    } else {
                        full.insert(k.clone(), v.clone());
                    }
                }
                check_props(&def, &o.object_type, &full)?;
                let want = expect.get(object).copied().unwrap_or(*version);
                let set: Map<String, Value> =
                    properties.iter().filter(|(_, v)| !v.is_null()).map(|(k, v)| (k.clone(), v.clone())).collect();
                let unset: Vec<String> = properties.iter().filter(|(_, v)| v.is_null()).map(|(k, _)| k.clone()).collect();
                let n = sqlx::query(
                    "UPDATE axiom.entities SET properties = (properties || $2::jsonb) - $3::text[], provenance = $4, version = version + 1,
                            updated_at = now(), ontology_version = $5
                     WHERE id = $1 AND version = $6 AND valid_to IS NULL",
                )
                .bind(object)
                .bind(Value::Object(set))
                .bind(&unset)
                .bind(&provenance)
                .bind(ont_version)
                .bind(want)
                .execute(tx.conn())
                .await?
                .rows_affected();
                if n != 1 {
                    return Err(stale("the object"));
                }
                expect.insert(*object, want + 1);
                if let Some(o) = recs.get_mut(object) {
                    o.properties = full;
                }
            }
            Compensation::Retire { object, version } => {
                let o = recs.get(object).ok_or_else(hidden)?;
                if !live.get(object).copied().unwrap_or(false) {
                    return Err(stale("the object"));
                }
                allow(Verb::Delete, &entity_resource(tenant, o, BTreeSet::new()))?;
                let want = expect.get(object).copied().unwrap_or(*version);
                let n = sqlx::query(
                    "UPDATE axiom.entities SET valid_to = now(), version = version + 1, provenance = $2, updated_at = now()
                     WHERE id = $1 AND version = $3 AND valid_to IS NULL",
                )
                .bind(object)
                .bind(&provenance)
                .bind(want)
                .execute(tx.conn())
                .await?
                .rows_affected();
                if n != 1 {
                    return Err(stale("the object"));
                }
                // A retired object keeps no current links; each one ended must be visible to and
                // authorised for the compensating human (M0.4), or nothing is rolled back.
                let rec = o.clone();
                if end_links_of(tx, &sec, policy, human, &ctx, &rec).await?.is_none() {
                    return Err(StoreError::Forbidden("relationship:delete:the object has links the compensating user may not end".into()));
                }
                expect.insert(*object, want + 1);
                live.insert(*object, false);
            }
            Compensation::Revive { object, version, links } => {
                let o = recs.get(object).ok_or_else(hidden)?;
                if live.get(object).copied().unwrap_or(false) {
                    return Err(stale("the object"));
                }
                allow(Verb::Create, &entity_resource(tenant, o, o.properties.keys().cloned().collect()))?;
                check_props(&def, &o.object_type, &o.properties)?;
                let want = expect.get(object).copied().unwrap_or(*version);
                let n = sqlx::query(
                    "UPDATE axiom.entities SET valid_to = NULL, version = version + 1, provenance = $2, updated_at = now(), ontology_version = $4
                     WHERE id = $1 AND version = $3 AND valid_to IS NOT NULL",
                )
                .bind(object)
                .bind(&provenance)
                .bind(want)
                .bind(ont_version)
                .execute(tx.conn())
                .await?
                .rows_affected();
                if n != 1 {
                    return Err(stale("the object"));
                }
                expect.insert(*object, want + 1);
                live.insert(*object, true);
                for l in links {
                    let (lt, s, t) = relinks.get(l).cloned().ok_or_else(|| stale("a link"))?;
                    relink(tx, &def, &recs, &live, tenant, &allow, draft_id, &lt, s, t).await?;
                }
            }
            Compensation::Unlink { link_type, source, target, link } => {
                let (so, to) = (recs.get(source).ok_or_else(hidden)?, recs.get(target).ok_or_else(hidden)?);
                allow(Verb::Delete, &link_labels(tenant, so, to))?;
                // With a recorded id only that exact link is ended (never one re-created since).
                let n = sqlx::query(
                    "UPDATE axiom.relationships r SET valid_to = now() FROM axiom.relationship_types rt
                     WHERE rt.tenant_id = r.tenant_id AND rt.id = r.relationship_type_id AND rt.api_name = $1
                       AND r.source_entity_id = $2 AND r.target_entity_id = $3 AND r.valid_to IS NULL
                       AND ($4::uuid IS NULL OR r.id = $4)",
                )
                .bind(link_type)
                .bind(source)
                .bind(target)
                .bind(link)
                .execute(tx.conn())
                .await?
                .rows_affected();
                if n == 0 || (link.is_some() && n != 1) {
                    return Err(stale("the link"));
                }
            }
            Compensation::Relink { link_type, source, target, link } => {
                // With a recorded id: that link must still be the ended one with these endpoints
                // and no current link of this type may join them (nothing re-created since).
                if let Some(lid) = link {
                    let ok: bool = sqlx::query_scalar(
                        "SELECT EXISTS (SELECT 1 FROM axiom.relationships r JOIN axiom.relationship_types rt
                                          ON rt.tenant_id = r.tenant_id AND rt.id = r.relationship_type_id
                                        WHERE r.id = $1 AND rt.api_name = $2 AND r.source_entity_id = $3 AND r.target_entity_id = $4
                                          AND r.valid_to IS NOT NULL)
                            AND NOT EXISTS (SELECT 1 FROM axiom.relationships r JOIN axiom.relationship_types rt
                                              ON rt.tenant_id = r.tenant_id AND rt.id = r.relationship_type_id
                                            WHERE rt.api_name = $2 AND r.source_entity_id = $3 AND r.target_entity_id = $4
                                              AND r.valid_to IS NULL)",
                    )
                    .bind(lid)
                    .bind(link_type)
                    .bind(source)
                    .bind(target)
                    .fetch_one(tx.conn())
                    .await?;
                    if !ok {
                        return Err(stale("the link"));
                    }
                }
                relink(tx, &def, &recs, &live, tenant, &allow, draft_id, link_type, *source, *target).await?;
            }
        }
    }
    Ok(())
}

/// End every current link of `object` (it is being deleted or retired). Each link's other endpoint
/// must be visible in `sec` and ending the link must be authorised for `subject` (relationship
/// Delete labelled with both endpoints' labels). When any link fails, NOTHING is ended and
/// `Ok(None)` is returned: the caller refuses without naming the link. Returns the ended ids.
async fn end_links_of(
    tx: &mut TenantTx,
    sec: &SecurityContext,
    policy: &PolicySet,
    subject: &Subject,
    ctx: &RequestContext,
    object: &ObjectRecord,
) -> Result<Option<Vec<Uuid>>, StoreError> {
    let rows: Vec<(Uuid, Uuid, Uuid)> = sqlx::query_as(
        "SELECT id, source_entity_id, target_entity_id FROM axiom.relationships
         WHERE (source_entity_id = $1 OR target_entity_id = $1) AND valid_to IS NULL FOR UPDATE",
    )
    .bind(object.id)
    .fetch_all(tx.conn())
    .await?;
    if rows.is_empty() {
        return Ok(Some(vec![]));
    }
    let others: Vec<Uuid> =
        rows.iter().map(|(_, s, t)| if *s == object.id { *t } else { *s }).collect::<BTreeSet<_>>().into_iter().collect();
    let visible: BTreeMap<Uuid, ObjectRecord> =
        fetch_records(tx, &others, true).await?.into_iter().filter(|o| sec.can_see(o)).map(|o| (o.id, o)).collect();
    for (_, s, t) in &rows {
        let other = if *s == object.id { *t } else { *s };
        let o = if other == object.id {
            object
        } else {
            match visible.get(&other) {
                Some(o) => o,
                None => return Ok(None),
            }
        };
        let res = link_labels(subject.tenant_id, object, o);
        if !authorize(policy, subject, &Action::new(Verb::Delete, &res.resource_type), &res, ctx).allowed {
            return Ok(None);
        }
    }
    let ids: Vec<Uuid> = rows.iter().map(|(id, _, _)| *id).collect();
    let n = sqlx::query("UPDATE axiom.relationships SET valid_to = now() WHERE id = ANY($1) AND valid_to IS NULL")
        .bind(&ids)
        .execute(tx.conn())
        .await?
        .rows_affected();
    if usize::try_from(n).ok() != Some(ids.len()) {
        return Err(StoreError::Conflict("stale: the object's links changed during the operation".into()));
    }
    Ok(Some(ids))
}

fn link_labels(tenant: Uuid, s: &ObjectRecord, t: &ObjectRecord) -> Resource {
    let class = |o: &ObjectRecord| Classification::parse(&o.classification).unwrap_or(Classification::Restricted);
    link_resource(tenant, class(s).max(class(t)), s.markings.iter().chain(t.markings.iter()).cloned())
}

/// Re-create a link for a compensation: both endpoints visible to the human and current,
/// authorised with their labels, and created through the ontology store (link type, endpoint
/// types and cardinality checked against the current ontology).
#[allow(clippy::too_many_arguments)]
async fn relink(
    tx: &mut TenantTx,
    def: &OntologyDefinition,
    recs: &BTreeMap<Uuid, ObjectRecord>,
    live: &BTreeMap<Uuid, bool>,
    tenant: Uuid,
    allow: &(dyn Fn(Verb, &Resource) -> Result<(), StoreError> + Sync),
    draft_id: Uuid,
    link_type: &str,
    source: Uuid,
    target: Uuid,
) -> Result<(), StoreError> {
    // A target the compensating human cannot see answers like a missing one (404, no oracle).
    let hidden = || StoreError::NotFound;
    let (so, to) = (recs.get(&source).ok_or_else(hidden)?, recs.get(&target).ok_or_else(hidden)?);
    if !live.get(&source).copied().unwrap_or(false) || !live.get(&target).copied().unwrap_or(false) {
        return Err(stale("a link endpoint"));
    }
    allow(Verb::Create, &link_labels(tenant, so, to))?;
    let l = LinkInput {
        link_type: link_type.to_string(),
        source,
        target,
        assertion: Assertion::Fact,
        confidence: None,
        evidence_ids: vec![],
        rule: Some(format!("compensation:{draft_id}")),
        synthetic: false,
    };
    ostore::link(tx.conn(), def, &l).await.map_err(|e| match e {
        axiom_ontology::OntologyError::Cardinality(m) => StoreError::Conflict(format!("the rollback cannot re-create a link: {m}")),
        axiom_ontology::OntologyError::Invalid(_) => {
            StoreError::Conflict("the rollback cannot re-create a link under the current ontology".into())
        }
        other => StoreError::from(other),
    })?;
    Ok(())
}
