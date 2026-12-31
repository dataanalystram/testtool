//! Trigger ingestion: from an occurrence (manual start, schedule slot, M1 business event, M4
//! insight, M6 outcome-breach event) to at most one run per workflow.
//!
//! For every occurrence, in this order:
//! 1. re-delivery: a run with the same `(workflow, trigger_key)` exists -> `Duplicate` (nothing
//!    else happens; at-least-once sources are safe);
//! 2. gating for the run's principal (see `axiom_automation::gate`): a hidden or missing object,
//!    or an event whose markings / classification the principal lacks -> `Hidden`. NOTHING is
//!    recorded that names the hidden object (no run, no audit row about it, no counter per
//!    object): a workflow cannot learn about hidden objects from its own history. Gating comes
//!    BEFORE every audited refusal, so audit row counts cannot count hidden events either;
//! 3. kill switch (workflow or tenant-wide) -> `Killed` (audited, no run);
//! 4. owner freshness (attestation age, owner session revocations) -> `OwnerStale` (audited);
//! 5. the workflow condition over the gated scope -> `ConditionFalse` (audited);
//! 6. rate limit (runs per hour, serialised by a per-workflow advisory lock) -> `Throttled`;
//! 7. the run is created (`pending`), its advance job queued, `automation.run.started` emitted.
//!
//! Manual starts from the API use [`start_manual`]: no gating or condition result is computed in
//! the request (both are evaluated by the worker), so the answer is the same whatever hidden data
//! says; whether the starter's view covers the principal's is recorded on the run.
//!
//! Sources that are tables (business events) or the outbox are read with a per-tenant cursor and
//! a settle window (rows younger than [`SETTLE_SECONDS`] wait for the next pass) so a row
//! committed late with an earlier timestamp is not skipped.

use std::collections::BTreeMap;
use std::sync::Arc;

use axiom_agents_store_pg::exec::load_objects;
use axiom_audit::{AuditEvent, Decision as AuditDecision, Outcome, append};
use axiom_authorization::{Classification, Enforcer, PolicySet};
use axiom_automation::definition::{InputType, Trigger};
use axiom_automation::events::{OUTCOME_BREACHED_EVENT_TYPE, RUN_STARTED_EVENT_TYPE};
use axiom_automation::gate::{FieldLabel, Gate, TriggerInput, event_labels, gate};
use axiom_automation::policy::WORKFLOW;
use axiom_automation::runtime::{TriggerOccurrence, schedule_slot, trigger_key};
use axiom_events::{NewEvent, enqueue};
use axiom_intelligence::model::NoModel;
use axiom_ontology::security::SecurityContext;
use axiom_tenancy::TenantTx;
use chrono::{DateTime, Utc};
use serde_json::{Map, Value, json};
use sqlx::Row;
use uuid::Uuid;

use crate::context::{OwnerState, RunContext};
use crate::runs::{self, NewRun};
use crate::{StoreError, definitions, kill, queue};

/// Rows younger than this are left for the next pass (commit-order safety for cursors).
pub const SETTLE_SECONDS: f64 = 2.0;
/// Most source rows one ingestion pass reads.
pub const BATCH: i64 = 500;

/// What happened to one occurrence for one workflow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartOutcome {
    Created(Uuid),
    Duplicate(Uuid),
    Killed,
    Hidden,
    ConditionFalse,
    Throttled,
    /// The owner's attestation is not fresh (expired, missing, or followed by a revocation).
    OwnerStale(OwnerState),
    /// Manual start: the Idempotency-Key was used before with a different body.
    KeyReused(Uuid),
}

/// One trigger occurrence for one workflow.
#[derive(Debug, Clone)]
pub struct Occurrence {
    pub kind: String,
    pub key: String,
    /// References only (ids, the inputs as given, the event type); never object data.
    pub trigger_ref: Value,
    /// Principal recorded as the starter (`trigger:<kind>` for automatic triggers).
    pub started_by: String,
}

fn obj_id(v: &Value) -> Option<Uuid> {
    v.as_str().and_then(|s| Uuid::parse_str(s).ok())
}

/// Rebuild the (ungated) trigger input from a run's references, reading current data. Objects are
/// loaded through `sec`, so a hidden or missing referenced object yields `None` (= hidden).
pub async fn input_from_ref(
    tx: &mut TenantTx,
    ctx: &RunContext,
    sec: &SecurityContext,
    kind: &str,
    r: &Value,
) -> Result<Option<TriggerInput>, StoreError> {
    let mut t =
        TriggerInput { kind: kind.to_string(), event_type: r["event_type"].as_str().map(str::to_string), ..TriggerInput::default() };
    if let Some(id) = r.get("object_id").and_then(obj_id) {
        let (_, recs) = load_objects(tx, sec, &[id], false).await?;
        match recs.get(&id) {
            Some(o) => t.object = Some(o.clone()),
            None => return Ok(None),
        }
    }
    match kind {
        "business_event" => {
            let id = r.get("event_id").and_then(obj_id).ok_or_else(|| StoreError::Corrupt("trigger_ref.event_id".into()))?;
            let row = sqlx::query("SELECT event_type, payload FROM axiom.business_events WHERE id = $1")
                .bind(id)
                .fetch_optional(tx.conn())
                .await?;
            let Some(row) = row else { return Ok(None) };
            let et: String = row.try_get("event_type")?;
            let payload: Value = row.try_get("payload")?;
            t.payload = payload.as_object().cloned().unwrap_or_default();
            t.payload_labels = ctx.ontology.as_ref().map(|d| event_labels(d, &et)).unwrap_or_default();
            t.event_type = Some(et);
        }
        "outcome_breach" => {
            let id = r.get("event_id").and_then(obj_id).ok_or_else(|| StoreError::Corrupt("trigger_ref.event_id".into()))?;
            let payload: Option<Value> =
                sqlx::query_scalar("SELECT payload FROM axiom.outbox_events WHERE id = $1").bind(id).fetch_optional(tx.conn()).await?;
            let Some(payload) = payload else { return Ok(None) };
            t.event_markings = payload["markings"]
                .as_array()
                .map(|a| a.iter().filter_map(|m| m.as_str().map(str::to_string)).collect())
                .unwrap_or_default();
            // An unparseable classification fails closed.
            t.event_classification =
                payload.get("classification").map(|c| c.as_str().and_then(Classification::parse).unwrap_or(Classification::Restricted));
            for f in ["outcome", "status"] {
                if let Some(v) = payload.get(f) {
                    t.payload.insert(f.into(), v.clone());
                    t.payload_labels.insert(f.into(), FieldLabel::default());
                }
            }
        }
        "insight" => {
            t.event_markings =
                r["markings"].as_array().map(|a| a.iter().filter_map(|m| m.as_str().map(str::to_string)).collect()).unwrap_or_default();
            for f in ["insight_id", "category", "severity", "score"] {
                if let Some(v) = r.get(f) {
                    t.payload.insert(f.into(), v.clone());
                    t.payload_labels.insert(f.into(), FieldLabel::default());
                }
            }
        }
        "manual" => {
            let given = r["inputs"].as_object().cloned().unwrap_or_default();
            for inp in &ctx.compiled.def.inputs {
                let Some(v) = given.get(&inp.name) else { continue };
                if inp.input_type == InputType::ObjectRef {
                    let Some(id) = obj_id(v) else { return Ok(None) };
                    let (_, recs) = load_objects(tx, sec, &[id], false).await?;
                    // An object of another type is treated exactly like a missing one.
                    let o = recs.get(&id).filter(|o| Some(&o.object_type) == inp.object_type.as_ref()).cloned();
                    t.input_objects.insert(inp.name.clone(), o);
                } else {
                    t.inputs.insert(inp.name.clone(), v.clone());
                }
            }
        }
        _ => {}
    }
    Ok(Some(t))
}

/// The gated scope of a run (`None` = something it references is hidden or gone now).
pub async fn scope_of(
    tx: &mut TenantTx,
    ctx: &RunContext,
    sec: &SecurityContext,
    kind: &str,
    r: &Value,
) -> Result<Option<Value>, StoreError> {
    let Some(t) = input_from_ref(tx, ctx, sec, kind, r).await? else { return Ok(None) };
    Ok(match gate(sec, ctx.ontology.as_ref(), &t) {
        Gate::Fire(mut s) => {
            s["run"] = json!({"workflow": ctx.version.workflow_id, "version": ctx.version.version});
            Some(s)
        }
        Gate::Hidden => None,
    })
}

async fn audit(
    tx: &mut TenantTx,
    workflow: &str,
    action: &str,
    decision: AuditDecision,
    outcome: Outcome,
    policy: &str,
) -> Result<(), StoreError> {
    let ev = AuditEvent::new(WORKFLOW, Some(workflow.to_string()), action, decision, outcome).policy(policy.to_string());
    append(tx, &ev).await?;
    Ok(())
}

/// Validate manual inputs against the definition (types, required).
pub fn check_inputs(ctx: &RunContext, inputs: &Map<String, Value>) -> Result<(), StoreError> {
    let defs = &ctx.compiled.def.inputs;
    if let Some(k) = inputs.keys().find(|k| !defs.iter().any(|d| &d.name == *k)) {
        return Err(StoreError::Invalid(format!("unknown input {k}")));
    }
    for d in defs {
        match (inputs.get(&d.name), d.input_type) {
            (None, _) if d.required => return Err(StoreError::Invalid(format!("input {} is required", d.name))),
            (None, _) => {}
            (Some(Value::String(s)), InputType::String) if s.len() <= 2000 => {}
            (Some(Value::Number(n)), InputType::Integer) if n.is_i64() => {}
            (Some(Value::Bool(_)), InputType::Boolean) => {}
            (Some(Value::String(s)), InputType::ObjectRef) if Uuid::parse_str(s).is_ok() => {}
            _ => return Err(StoreError::Invalid(format!("input {} has the wrong type", d.name))),
        }
    }
    Ok(())
}

/// Process one occurrence for one workflow (see the module docs for the order of checks).
pub async fn start(
    tx: &mut TenantTx,
    policy: Arc<PolicySet>,
    ctx: &RunContext,
    occ: &Occurrence,
    now: DateTime<Utc>,
) -> Result<StartOutcome, StoreError> {
    let wf = ctx.version.workflow_id.clone();
    let existing: Option<Uuid> = sqlx::query_scalar("SELECT id FROM axiom.automation_runs WHERE workflow_id = $1 AND trigger_key = $2")
        .bind(&wf)
        .bind(&occ.key)
        .fetch_optional(tx.conn())
        .await?;
    if let Some(id) = existing {
        return Ok(StartOutcome::Duplicate(id));
    }
    let tenant = tx.context().tenant_id().as_uuid();
    let sec = ctx.security(tenant, policy, now)?;
    let Some(scope) = scope_of(tx, ctx, &sec, &occ.kind, &occ.trigger_ref).await? else {
        // Deliberately unrecorded (see module docs).
        return Ok(StartOutcome::Hidden);
    };
    if let Some(o) = refused_before_condition(tx, ctx, now).await? {
        return Ok(o);
    }
    if let Some(c) = &ctx.compiled.condition
        && !c.holds(&scope)
    {
        audit(tx, &wf, "trigger_condition_false", AuditDecision::NotApplicable, Outcome::Success, &occ.kind).await?;
        return Ok(StartOutcome::ConditionFalse);
    }
    create(tx, ctx, occ, false, true).await
}

/// Kill switch, then owner freshness (both audited, both independent of the trigger's data).
async fn refused_before_condition(tx: &mut TenantTx, ctx: &RunContext, now: DateTime<Utc>) -> Result<Option<StartOutcome>, StoreError> {
    let wf = ctx.version.workflow_id.clone();
    if kill::engaged(tx, &wf).await? {
        audit(tx, &wf, "trigger_suppressed", AuditDecision::Deny, Outcome::Denied, "automation:kill_switch").await?;
        return Ok(Some(StartOutcome::Killed));
    }
    let st = ctx.owner_state(tx, now).await?;
    if st != OwnerState::Fresh {
        audit(tx, &wf, "trigger_suppressed", AuditDecision::Deny, Outcome::Denied, &format!("automation:{}", st.reason())).await?;
        return Ok(Some(StartOutcome::OwnerStale(st)));
    }
    Ok(None)
}

/// A manual start (API). Checks, in order: re-use of the key (same body -> `Duplicate`, another
/// body -> `KeyReused`), kill switch, owner freshness, rate limit; then the run is created with
/// gating and the condition DEFERRED to the worker. `caller` is the starter's security context:
/// whether their gated view covers the principal's is recorded (`starter_view_covers`) and decides
/// whether they may later see the run's outcome. No answer here depends on hidden data.
pub async fn start_manual(
    tx: &mut TenantTx,
    policy: Arc<PolicySet>,
    ctx: &RunContext,
    occ: &Occurrence,
    caller: &SecurityContext,
    now: DateTime<Utc>,
) -> Result<StartOutcome, StoreError> {
    let wf = ctx.version.workflow_id.clone();
    let existing: Option<(Uuid, Value)> =
        sqlx::query_as("SELECT id, trigger_ref FROM axiom.automation_runs WHERE workflow_id = $1 AND trigger_key = $2")
            .bind(&wf)
            .bind(&occ.key)
            .fetch_optional(tx.conn())
            .await?;
    if let Some((id, r)) = existing {
        return Ok(if r == occ.trigger_ref { StartOutcome::Duplicate(id) } else { StartOutcome::KeyReused(id) });
    }
    if let Some(o) = refused_before_condition(tx, ctx, now).await? {
        return Ok(o);
    }
    let tenant = tx.context().tenant_id().as_uuid();
    let sec = ctx.security(tenant, policy, now)?;
    let principal = scope_of(tx, ctx, &sec, &occ.kind, &occ.trigger_ref).await?;
    let mine = scope_of(tx, ctx, caller, &occ.kind, &occ.trigger_ref).await?;
    let view_covers = match (&mine, &principal) {
        (Some(m), Some(p)) => axiom_automation::gate::covers(m, p),
        _ => false,
    };
    create(tx, ctx, occ, true, view_covers).await
}

/// Rate limit (serialised per workflow) and run creation.
async fn create(
    tx: &mut TenantTx,
    ctx: &RunContext,
    occ: &Occurrence,
    condition_deferred: bool,
    starter_view_covers: bool,
) -> Result<StartOutcome, StoreError> {
    let wf = ctx.version.workflow_id.clone();
    let limits = ctx.compiled.def.limits;
    runs::admission_lock(tx, &format!("rate:{wf}")).await?;
    if runs::created_last_hour(tx, &wf).await? >= i64::from(limits.max_runs_per_hour) {
        audit(tx, &wf, "trigger_throttled", AuditDecision::Deny, Outcome::Denied, "automation:max_runs_per_hour").await?;
        return Ok(StartOutcome::Throttled);
    }
    let correlation = tx.context().correlation_id().to_string();
    let (id, created) = runs::insert(
        tx,
        &NewRun {
            workflow_id: &wf,
            version: ctx.version.version,
            trigger_kind: &occ.kind,
            trigger_key: &occ.key,
            trigger_ref: &occ.trigger_ref,
            started_by: &occ.started_by,
            classification: &ctx.version.classification,
            markings: &ctx.version.markings,
            correlation_id: &correlation,
            condition_deferred,
            starter_view_covers,
        },
    )
    .await?;
    if !created {
        return Ok(StartOutcome::Duplicate(id));
    }
    let attempts = i32::try_from(limits.max_attempts).unwrap_or(5);
    queue::enqueue(tx, id, &format!("advance-{id}"), attempts).await?;
    let ev = AuditEvent::new(crate::worker::RUN_RESOURCE, Some(id.to_string()), "create", AuditDecision::Allow, Outcome::Success)
        .policy(format!("workflow:{wf}@{}", ctx.version.version))
        .result_state(occ.trigger_ref.to_string().as_bytes());
    append(tx, &ev).await?;
    enqueue(
        tx,
        &NewEvent {
            aggregate_type: crate::worker::RUN_RESOURCE.into(),
            aggregate_id: id,
            event_type: RUN_STARTED_EVENT_TYPE.into(),
            payload: json!({"run_id": id, "workflow_id": wf, "version": ctx.version.version, "trigger_kind": occ.kind,
                "classification": ctx.version.classification, "markings": ctx.version.markings}),
            idempotency_key: format!("automation-run-started-{id}"),
        },
    )
    .await?;
    Ok(StartOutcome::Created(id))
}

/// Published workflows whose trigger matches, loaded as run contexts (versions that no longer
/// validate are skipped and audited).
async fn contexts(tx: &mut TenantTx, matches: impl Fn(&Trigger) -> bool) -> Result<Vec<RunContext>, StoreError> {
    let mut out = vec![];
    for v in definitions::all_published(tx).await? {
        if !matches(&v.definition.trigger) {
            continue;
        }
        let wf = v.workflow_id.clone();
        match RunContext::load(tx, v).await {
            Ok(c) => out.push(c),
            Err(StoreError::Database(m)) => return Err(StoreError::Database(m)),
            Err(e) => {
                let msg = e.to_string();
                audit(
                    tx,
                    &wf,
                    "trigger_skipped_invalid",
                    AuditDecision::NotApplicable,
                    Outcome::Failure,
                    &msg.chars().take(180).collect::<String>(),
                )
                .await?;
            }
        }
    }
    Ok(out)
}

/// Totals of one ingestion pass.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ingested {
    pub read: usize,
    pub created: Vec<Uuid>,
    pub duplicates: usize,
    pub suppressed: usize,
}

impl Ingested {
    fn add(&mut self, o: StartOutcome) {
        match o {
            StartOutcome::Created(id) => self.created.push(id),
            StartOutcome::Duplicate(_) => self.duplicates += 1,
            _ => self.suppressed += 1,
        }
    }
}

/// A source cursor: (last timestamp, last id, last sequence number).
type Cursor = (Option<DateTime<Utc>>, Option<Uuid>, Option<i64>);

async fn cursor(tx: &mut TenantTx, source: &str) -> Result<Cursor, StoreError> {
    let r: Option<Cursor> =
        sqlx::query_as("SELECT last_at, last_id, last_seq FROM axiom.automation_trigger_cursors WHERE source = $1 FOR UPDATE")
            .bind(source)
            .fetch_optional(tx.conn())
            .await?;
    Ok(r.unwrap_or((None, None, None)))
}

async fn save_cursor(
    tx: &mut TenantTx,
    source: &str,
    at: Option<DateTime<Utc>>,
    id: Option<Uuid>,
    seq: Option<i64>,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO axiom.automation_trigger_cursors (source, last_at, last_id, last_seq) VALUES ($1, $2, $3, $4)
         ON CONFLICT (tenant_id, source) DO UPDATE SET last_at = $2, last_id = $3, last_seq = $4, updated_at = clock_timestamp()",
    )
    .bind(source)
    .bind(at)
    .bind(id)
    .bind(seq)
    .execute(tx.conn())
    .await?;
    Ok(())
}

/// Read new M1 business events and start matching workflows.
pub async fn ingest_business_events(tx: &mut TenantTx, enforcer: &Enforcer, now: DateTime<Utc>) -> Result<Ingested, StoreError> {
    let (last_at, last_id, _) = cursor(tx, "business_events").await?;
    let rows: Vec<(Uuid, String, Uuid, DateTime<Utc>)> = sqlx::query_as(
        "SELECT id, event_type, subject_entity_id, recorded_at FROM axiom.business_events
         WHERE ($1::timestamptz IS NULL OR (recorded_at, id) > ($1, $2))
           AND recorded_at < clock_timestamp() - make_interval(secs => $3)
         ORDER BY recorded_at, id LIMIT $4",
    )
    .bind(last_at)
    .bind(last_id.unwrap_or(Uuid::nil()))
    .bind(SETTLE_SECONDS)
    .bind(BATCH)
    .fetch_all(tx.conn())
    .await?;
    let mut out = Ingested { read: rows.len(), ..Ingested::default() };
    if rows.is_empty() {
        return Ok(out);
    }
    let ctxs = contexts(tx, |t| matches!(t, Trigger::BusinessEvent { .. })).await?;
    let tenant = tx.context().tenant_id().as_uuid();
    let policy = enforcer.policy_for(tenant);
    let mut by_type: BTreeMap<String, Vec<&RunContext>> = BTreeMap::new();
    for c in &ctxs {
        if let Trigger::BusinessEvent { event_type } = &c.compiled.def.trigger {
            by_type.entry(event_type.clone()).or_default().push(c);
        }
    }
    for (id, et, subject, _) in &rows {
        for c in by_type.get(et).map(Vec::as_slice).unwrap_or_default() {
            let occ = Occurrence {
                kind: "business_event".into(),
                key: trigger_key(&TriggerOccurrence::BusinessEvent { event_id: *id }),
                trigger_ref: json!({"event_id": id, "event_type": et, "object_id": subject}),
                started_by: "trigger:business_event".into(),
            };
            out.add(start(tx, policy.clone(), c, &occ, now).await?);
        }
    }
    let last = &rows[rows.len() - 1];
    save_cursor(tx, "business_events", Some(last.3), Some(last.0), None).await?;
    Ok(out)
}

/// Read new M6 outcome-breach events from the outbox and start matching workflows.
pub async fn ingest_outbox(tx: &mut TenantTx, enforcer: &Enforcer, now: DateTime<Utc>) -> Result<Ingested, StoreError> {
    let (_, _, last_seq) = cursor(tx, "outbox").await?;
    let rows: Vec<(Uuid, i64, Value)> = sqlx::query_as(
        "SELECT id, seq, payload FROM axiom.outbox_events
         WHERE seq > $1 AND created_at < clock_timestamp() - make_interval(secs => $2) AND event_type = $3
         ORDER BY seq LIMIT $4",
    )
    .bind(last_seq.unwrap_or(0))
    .bind(SETTLE_SECONDS)
    .bind(OUTCOME_BREACHED_EVENT_TYPE)
    .bind(BATCH)
    .fetch_all(tx.conn())
    .await?;
    let mut out = Ingested { read: rows.len(), ..Ingested::default() };
    if rows.is_empty() {
        return Ok(out);
    }
    let ctxs = contexts(tx, |t| matches!(t, Trigger::OutcomeBreach { .. })).await?;
    let tenant = tx.context().tenant_id().as_uuid();
    let policy = enforcer.policy_for(tenant);
    for (id, _, payload) in &rows {
        for c in &ctxs {
            let Trigger::OutcomeBreach { outcome } = &c.compiled.def.trigger else { continue };
            if outcome.as_ref().is_some_and(|o| payload["outcome"].as_str() != Some(o.as_str())) {
                continue;
            }
            let mut r = json!({"event_id": id, "event_type": OUTCOME_BREACHED_EVENT_TYPE});
            if let Some(s) = payload.get("subject_entity_id").and_then(obj_id) {
                r["object_id"] = json!(s);
            }
            let occ = Occurrence {
                kind: "outcome_breach".into(),
                key: trigger_key(&TriggerOccurrence::Outbox { event_id: *id }),
                trigger_ref: r,
                started_by: "trigger:outcome_breach".into(),
            };
            out.add(start(tx, policy.clone(), c, &occ, now).await?);
        }
    }
    save_cursor(tx, "outbox", None, None, Some(rows[rows.len() - 1].1)).await?;
    Ok(out)
}

/// Start the current slot of every published schedule workflow (idempotent per slot).
pub async fn tick_schedules(tx: &mut TenantTx, enforcer: &Enforcer, now: DateTime<Utc>) -> Result<Ingested, StoreError> {
    let ctxs = contexts(tx, |t| matches!(t, Trigger::Schedule { .. })).await?;
    let tenant = tx.context().tenant_id().as_uuid();
    let policy = enforcer.policy_for(tenant);
    let mut out = Ingested::default();
    for c in &ctxs {
        let Trigger::Schedule { every_seconds } = &c.compiled.def.trigger else { continue };
        let slot = schedule_slot(now.timestamp(), *every_seconds);
        let occ = Occurrence {
            kind: "schedule".into(),
            key: trigger_key(&TriggerOccurrence::Schedule { slot_unix: slot }),
            trigger_ref: json!({"slot": slot}),
            started_by: "trigger:schedule".into(),
        };
        out.read += 1;
        out.add(start(tx, policy.clone(), c, &occ, now).await?);
    }
    Ok(out)
}

/// Evaluate M4 insights for each published insight workflow (computed for the workflow's own
/// principal, so only insights it may see) and start one run per new insight.
pub async fn poll_insights(tx: &mut TenantTx, enforcer: &Enforcer, now: DateTime<Utc>) -> Result<Ingested, StoreError> {
    let ctxs = contexts(tx, |t| matches!(t, Trigger::Insight { .. })).await?;
    let tenant = tx.context().tenant_id().as_uuid();
    let policy = enforcer.policy_for(tenant);
    let mut out = Ingested::default();
    for c in &ctxs {
        let Trigger::Insight { category, min_severity } = &c.compiled.def.trigger else { continue };
        let sec = c.security(tenant, policy.clone(), now)?;
        let feed = axiom_intelligence_store_pg::service::feed(tx.conn(), &sec, now.date_naive(), &NoModel)
            .await
            .map_err(|e| StoreError::Database(format!("insights: {e}")))?;
        let rank = |s: &str| axiom_automation::definition::SEVERITIES.iter().position(|x| *x == s);
        for i in feed {
            if i.category != category.as_str() {
                continue;
            }
            let v = serde_json::to_value(&i)?;
            let sev = v["severity"].as_str().unwrap_or_default().to_string();
            if let Some(min) = min_severity
                && rank(&sev) < rank(min)
            {
                continue;
            }
            out.read += 1;
            let occ = Occurrence {
                kind: "insight".into(),
                key: trigger_key(&TriggerOccurrence::Insight { insight_id: &i.id }),
                trigger_ref: json!({"insight_id": i.id, "category": i.category, "severity": sev, "score": i.score,
                    "object_id": i.subject.object_id, "markings": i.markings}),
                started_by: "trigger:insight".into(),
            };
            out.add(start(tx, policy.clone(), c, &occ, now).await?);
        }
    }
    Ok(out)
}
