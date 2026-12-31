//! `axiom.workflow/v1` definitions: what triggers a workflow, the restricted conditions it
//! checks, and its steps. A definition is data (JSON or YAML), validated here before it is
//! stored, versioned and certified. Validation guarantees termination (the step graph is
//! acyclic and bounded), that every expression parses, and that action steps name ontology
//! action types the executor agent is allowed to propose.

use std::collections::{BTreeMap, BTreeSet};

use axiom_authorization::{Classification, valid_marking};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::AutomationError;
use crate::expr::{self, Expr};

/// Schema identifier every definition carries.
pub const SCHEMA: &str = "axiom.workflow/v1";
/// Most steps one workflow may have.
pub const MAX_STEPS: usize = 50;
/// Shortest schedule interval (seconds).
pub const MIN_SCHEDULE_SECONDS: u64 = 60;
/// Longest wait / timeout (seconds): 30 days.
pub const MAX_WAIT_SECONDS: u64 = 30 * 24 * 3600;

fn ident(s: &str, min: usize, max: usize, extra: &[u8]) -> bool {
    (min..=max).contains(&s.len())
        && s.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || extra.contains(&b))
}

fn text(s: &str, max: usize) -> bool {
    s.len() <= max && !s.chars().any(|c| c.is_control() && c != '\n')
}

/// What starts a run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Trigger {
    /// A person (or an API client) starts the run with `inputs`.
    Manual,
    /// Every `every_seconds` (aligned to the Unix epoch; one run per slot).
    Schedule { every_seconds: u64 },
    /// An M1 business event of this type (its subject object is the trigger object).
    BusinessEvent { event_type: String },
    /// An M4 insight of this category (its subject object is the trigger object).
    Insight {
        category: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min_severity: Option<String>,
    },
    /// An outcome breach reported through the M6 event interface (`outcomes.outcome_breached`).
    OutcomeBreach {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        outcome: Option<String>,
    },
}

impl Trigger {
    pub fn kind(&self) -> &'static str {
        match self {
            Trigger::Manual => "manual",
            Trigger::Schedule { .. } => "schedule",
            Trigger::BusinessEvent { .. } => "business_event",
            Trigger::Insight { .. } => "insight",
            Trigger::OutcomeBreach { .. } => "outcome_breach",
        }
    }
}

/// Insight severities in increasing order (M4 `Severity`).
pub const SEVERITIES: [&str; 4] = ["low", "medium", "high", "critical"];

/// Kind of a manual input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InputType {
    String,
    Integer,
    Boolean,
    /// An ontology object id; the object must be visible to the run's principal.
    ObjectRef,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputDef {
    pub name: String,
    #[serde(rename = "type")]
    pub input_type: InputType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_type: Option<String>,
    #[serde(default)]
    pub required: bool,
}

/// Who receives an in-app notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Recipient {
    /// The workflow owner.
    Owner,
    /// The person who started a manual run (the owner for automatic triggers).
    Initiator,
}

/// One step. `next` names the following step (default: the next one in the list; `end` stops).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum StepKind {
    /// Propose one ontology action through the M5 governed executor: a draft that a second,
    /// MFA-authenticated human approves before the executor runs it. `parameters` values are
    /// literals or `{"$expr": "<expression>"}`.
    Action {
        action_type: String,
        #[serde(default)]
        parameters: Map<String, Value>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rationale: Option<String>,
        /// How long to wait for approval and execution (default 7 days).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_seconds: Option<u64>,
    },
    /// A human approval gate (MFA; never the owner or the initiator).
    Approval {
        summary: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_seconds: Option<u64>,
    },
    /// Wait a fixed time.
    Wait { seconds: u64 },
    /// In-app notification (no e-mail, SMS or webhook in this milestone).
    Notify { recipients: BTreeSet<Recipient>, message: String },
    /// Go to `then` when the condition holds, else to `else` (each a step name or `end`).
    Branch {
        condition: String,
        then: String,
        #[serde(rename = "else")]
        otherwise: String,
    },
}

impl StepKind {
    pub fn kind(&self) -> &'static str {
        match self {
            StepKind::Action { .. } => "action",
            StepKind::Approval { .. } => "approval",
            StepKind::Wait { .. } => "wait",
            StepKind::Notify { .. } => "notify",
            StepKind::Branch { .. } => "branch",
        }
    }
}

/// Serialized flat (`name`, `kind`, the kind's members, `next`); unknown members are refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Map<String, Value>")]
pub struct Step {
    pub name: String,
    #[serde(flatten)]
    pub kind: StepKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
}

impl TryFrom<Map<String, Value>> for Step {
    type Error = String;

    fn try_from(mut m: Map<String, Value>) -> Result<Self, Self::Error> {
        let name = match m.remove("name") {
            Some(Value::String(s)) => s,
            _ => return Err("a step needs a string `name`".into()),
        };
        let next = match m.remove("next") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => Some(s),
            Some(_) => return Err(format!("step {name}: `next` must be a string")),
        };
        let kind: StepKind = serde_json::from_value(Value::Object(m)).map_err(|e| format!("step {name}: {e}"))?;
        Ok(Step { name, kind, next })
    }
}

/// Runtime limits of one workflow (all bounded).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub max_concurrent_runs: u32,
    pub max_runs_per_hour: u32,
    pub max_attempts: u32,
    pub retry_base_ms: u64,
    pub run_timeout_seconds: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self { max_concurrent_runs: 5, max_runs_per_hour: 60, max_attempts: 5, retry_base_ms: 2000, run_timeout_seconds: 14 * 24 * 3600 }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowDefinition {
    pub schema: String,
    /// `^[a-z][a-z0-9_]{2,63}$`, stable across versions.
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// The M5 agent the workflow executes through: its registry profile is the narrow grant
    /// (allowed action types, classification ceiling, markings ceiling) every run is bound by.
    pub executor_agent: String,
    /// Markings the run may ever hold (intersected with the owner's and the agent's).
    #[serde(default)]
    pub markings_ceiling: BTreeSet<String>,
    /// Classification ceiling of the run.
    pub max_classification: Classification,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub inputs: Vec<InputDef>,
    pub trigger: Trigger,
    /// Checked when the trigger fires (before a run is created). Only visible data is in scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<String>,
    pub steps: Vec<Step>,
}

/// What validation needs to know about the environment.
#[derive(Debug, Clone, Default)]
pub struct ValidationContext {
    /// Action types of the published ontology (api names).
    pub ontology_actions: BTreeSet<String>,
    /// Business event types of the published ontology.
    pub event_types: BTreeSet<String>,
    /// Object types of the published ontology.
    pub object_types: BTreeSet<String>,
    /// The executor agent's allowed action types, when it is registered (`None` = unknown agent).
    pub agent_actions: Option<BTreeSet<String>>,
}

/// One validation problem (JSON pointer + message).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Issue {
    pub pointer: String,
    pub message: String,
}

fn issue(v: &mut Vec<Issue>, pointer: impl Into<String>, message: impl Into<String>) {
    v.push(Issue { pointer: pointer.into(), message: message.into() });
}

/// `{"$expr": "..."}` -> the expression source.
pub fn expr_of(v: &Value) -> Option<&str> {
    let o = v.as_object()?;
    if o.len() != 1 {
        return None;
    }
    o.get("$expr")?.as_str()
}

/// The parsed, validated form used by the runtime.
#[derive(Debug, Clone)]
pub struct Compiled {
    pub def: WorkflowDefinition,
    pub condition: Option<Expr>,
    /// Branch conditions by step name.
    pub branches: BTreeMap<String, Expr>,
    /// Parameter expressions by (step, parameter).
    pub params: BTreeMap<(String, String), Expr>,
    /// Step index by name.
    pub index: BTreeMap<String, usize>,
}

impl WorkflowDefinition {
    /// Parse JSON or YAML (`axiom.workflow/v1`); unknown members are refused.
    pub fn parse(src: &str) -> Result<Self, AutomationError> {
        if src.len() > 200_000 {
            return Err(AutomationError::Invalid("definition larger than 200000 bytes".into()));
        }
        let t = src.trim_start();
        if t.starts_with('{') {
            serde_json::from_str(src).map_err(|e| AutomationError::Invalid(format!("invalid JSON definition: {e}")))
        } else {
            serde_norway::from_str(src).map_err(|e| AutomationError::Invalid(format!("invalid YAML definition: {e}")))
        }
    }

    /// The step a step continues with (`None` = end of the run).
    pub fn successor(&self, i: usize) -> Option<String> {
        let s = self.steps.get(i)?;
        match &s.next {
            Some(n) if n == "end" => None,
            Some(n) => Some(n.clone()),
            None => self.steps.get(i + 1).map(|n| n.name.clone()),
        }
    }

    /// Every action type the definition can propose.
    pub fn action_types(&self) -> BTreeSet<String> {
        self.steps
            .iter()
            .filter_map(|s| match &s.kind {
                StepKind::Action { action_type, .. } => Some(action_type.clone()),
                _ => None,
            })
            .collect()
    }

    /// Validate and compile. All problems are reported at once.
    pub fn compile(&self, cx: &ValidationContext) -> Result<Compiled, Vec<Issue>> {
        let mut is = Vec::new();
        if self.schema != SCHEMA {
            issue(&mut is, "/schema", format!("must be {SCHEMA}"));
        }
        if !ident(&self.id, 3, 64, b"") {
            issue(&mut is, "/id", "must match ^[a-z][a-z0-9_]{2,63}$");
        }
        if self.name.trim().is_empty() || !text(&self.name, 200) || self.name.contains('\n') {
            issue(&mut is, "/name", "1..=200 bytes on one line");
        }
        if !text(&self.description, 8000) {
            issue(&mut is, "/description", "at most 8000 bytes, no control characters");
        }
        if !ident(&self.executor_agent, 3, 64, b"-") {
            issue(&mut is, "/executor_agent", "must be an agent id");
        }
        if self.markings_ceiling.iter().any(|m| !valid_marking(m)) {
            issue(&mut is, "/markings_ceiling", "invalid marking label");
        }
        let l = self.limits;
        if !(1..=100).contains(&l.max_concurrent_runs) {
            issue(&mut is, "/limits/max_concurrent_runs", "1..=100");
        }
        if !(1..=10_000).contains(&l.max_runs_per_hour) {
            issue(&mut is, "/limits/max_runs_per_hour", "1..=10000");
        }
        if !(1..=20).contains(&l.max_attempts) {
            issue(&mut is, "/limits/max_attempts", "1..=20");
        }
        if !(10..=600_000).contains(&l.retry_base_ms) {
            issue(&mut is, "/limits/retry_base_ms", "10..=600000");
        }
        if !(60..=MAX_WAIT_SECONDS).contains(&l.run_timeout_seconds) {
            issue(&mut is, "/limits/run_timeout_seconds", format!("60..={MAX_WAIT_SECONDS}"));
        }
        // Inputs.
        let mut input_names = BTreeSet::new();
        for (i, inp) in self.inputs.iter().enumerate() {
            let p = format!("/inputs/{i}");
            if !ident(&inp.name, 1, 64, b"") || !input_names.insert(inp.name.clone()) {
                issue(&mut is, format!("{p}/name"), "unique name matching ^[a-z][a-z0-9_]{0,63}$");
            }
            match (inp.input_type, &inp.object_type) {
                (InputType::ObjectRef, Some(t)) if cx.object_types.is_empty() || cx.object_types.contains(t) => {}
                (InputType::ObjectRef, _) => issue(&mut is, format!("{p}/object_type"), "object_ref inputs name a published object type"),
                (_, Some(_)) => issue(&mut is, format!("{p}/object_type"), "only object_ref inputs carry an object_type"),
                _ => {}
            }
        }
        if self.inputs.len() > 20 {
            issue(&mut is, "/inputs", "at most 20 inputs");
        }
        if !self.inputs.is_empty() && self.trigger != Trigger::Manual {
            issue(&mut is, "/inputs", "inputs are only for manual triggers");
        }
        // Trigger.
        match &self.trigger {
            Trigger::Manual => {}
            Trigger::Schedule { every_seconds } => {
                if *every_seconds < MIN_SCHEDULE_SECONDS || *every_seconds > MAX_WAIT_SECONDS {
                    issue(&mut is, "/trigger/every_seconds", format!("{MIN_SCHEDULE_SECONDS}..={MAX_WAIT_SECONDS}"));
                }
            }
            Trigger::BusinessEvent { event_type } => {
                if !ident(event_type, 1, 63, b"") || (!cx.event_types.is_empty() && !cx.event_types.contains(event_type)) {
                    issue(&mut is, "/trigger/event_type", "must be a business event type of the published ontology");
                }
            }
            Trigger::Insight { category, min_severity } => {
                if !ident(category, 2, 64, b"") {
                    issue(&mut is, "/trigger/category", "must be an insight category");
                }
                if min_severity.as_deref().is_some_and(|s| !SEVERITIES.contains(&s)) {
                    issue(&mut is, "/trigger/min_severity", "low | medium | high | critical");
                }
            }
            Trigger::OutcomeBreach { outcome } => {
                if outcome.as_deref().is_some_and(|o| !ident(o, 1, 128, b"")) {
                    issue(&mut is, "/trigger/outcome", "must be an outcome name");
                }
            }
        }
        let mut compiled_cond = None;
        if let Some(c) = &self.condition {
            match expr::parse(c) {
                Ok(e) => compiled_cond = Some(e),
                Err(e) => issue(&mut is, "/condition", e.to_string()),
            }
        }
        // Steps.
        if self.steps.is_empty() || self.steps.len() > MAX_STEPS {
            issue(&mut is, "/steps", format!("1..={MAX_STEPS} steps"));
        }
        let mut index = BTreeMap::new();
        for (i, s) in self.steps.iter().enumerate() {
            if !ident(&s.name, 1, 64, b"") || s.name == "end" || index.insert(s.name.clone(), i).is_some() {
                issue(&mut is, format!("/steps/{i}/name"), "unique name matching ^[a-z][a-z0-9_]{0,63}$ (not 'end')");
            }
        }
        let target_ok = |t: &str| t == "end" || index.contains_key(t);
        let mut branches = BTreeMap::new();
        let mut params = BTreeMap::new();
        for (i, s) in self.steps.iter().enumerate() {
            let p = format!("/steps/{i}");
            if let Some(n) = &s.next
                && !target_ok(n)
            {
                issue(&mut is, format!("{p}/next"), "must name a step or 'end'");
            }
            let timeout_ok = |t: &Option<u64>| t.is_none_or(|t| (1..=MAX_WAIT_SECONDS).contains(&t));
            match &s.kind {
                StepKind::Action { action_type, parameters, rationale, timeout_seconds } => {
                    if !ident(action_type, 1, 63, b"") {
                        issue(&mut is, format!("{p}/action_type"), "must be an action type api name");
                    } else {
                        if !cx.ontology_actions.contains(action_type) {
                            issue(&mut is, format!("{p}/action_type"), "not an action type of the published ontology");
                        }
                        match &cx.agent_actions {
                            None => issue(&mut is, "/executor_agent", "no such registered agent"),
                            Some(a) if !a.contains(action_type) => {
                                issue(&mut is, format!("{p}/action_type"), "not on the executor agent's allowlist")
                            }
                            _ => {}
                        }
                    }
                    if parameters.len() > 50 {
                        issue(&mut is, format!("{p}/parameters"), "at most 50 parameters");
                    }
                    for (k, v) in parameters {
                        if !ident(k, 1, 64, b"") {
                            issue(&mut is, format!("{p}/parameters/{k}"), "parameter names are api names");
                        }
                        if let Some(src) = expr_of(v) {
                            match expr::parse(src) {
                                Ok(e) => {
                                    params.insert((s.name.clone(), k.clone()), e);
                                }
                                Err(e) => issue(&mut is, format!("{p}/parameters/{k}"), e.to_string()),
                            }
                        } else if v.as_object().is_some_and(|o| o.keys().any(|k| k.starts_with('$'))) {
                            issue(&mut is, format!("{p}/parameters/{k}"), "the only operator is {\"$expr\": \"...\"}");
                        }
                    }
                    if rationale.as_deref().is_some_and(|r| r.trim().is_empty() || !text(r, 2000)) {
                        issue(&mut is, format!("{p}/rationale"), "1..=2000 bytes");
                    }
                    if !timeout_ok(timeout_seconds) {
                        issue(&mut is, format!("{p}/timeout_seconds"), format!("1..={MAX_WAIT_SECONDS}"));
                    }
                }
                StepKind::Approval { summary, timeout_seconds } => {
                    if summary.trim().is_empty() || !text(summary, 2000) {
                        issue(&mut is, format!("{p}/summary"), "1..=2000 bytes");
                    }
                    if !timeout_ok(timeout_seconds) {
                        issue(&mut is, format!("{p}/timeout_seconds"), format!("1..={MAX_WAIT_SECONDS}"));
                    }
                }
                StepKind::Wait { seconds } => {
                    if *seconds > MAX_WAIT_SECONDS {
                        issue(&mut is, format!("{p}/seconds"), format!("0..={MAX_WAIT_SECONDS}"));
                    }
                }
                StepKind::Notify { recipients, message } => {
                    if recipients.is_empty() {
                        issue(&mut is, format!("{p}/recipients"), "at least one recipient (owner | initiator)");
                    }
                    if message.trim().is_empty() || !text(message, 2000) {
                        issue(&mut is, format!("{p}/message"), "1..=2000 bytes");
                    }
                }
                StepKind::Branch { condition, then, otherwise } => {
                    match expr::parse(condition) {
                        Ok(e) => {
                            branches.insert(s.name.clone(), e);
                        }
                        Err(e) => issue(&mut is, format!("{p}/condition"), e.to_string()),
                    }
                    if !target_ok(then) {
                        issue(&mut is, format!("{p}/then"), "must name a step or 'end'");
                    }
                    if !target_ok(otherwise) {
                        issue(&mut is, format!("{p}/else"), "must name a step or 'end'");
                    }
                    if s.next.is_some() {
                        issue(&mut is, format!("{p}/next"), "a branch continues with then/else, not next");
                    }
                }
            }
        }
        // Expression paths: steps.<name> must name a step; inputs.<name> an input.
        let mut all: Vec<(&str, &Expr)> = Vec::new();
        if let Some(e) = &compiled_cond {
            all.push(("/condition", e));
        }
        for e in branches.values() {
            all.push(("/steps", e));
        }
        for e in params.values() {
            all.push(("/steps", e));
        }
        for (ptr, e) in all {
            for path in e.paths() {
                match path.first().map(String::as_str) {
                    Some("steps") if path.get(1).is_none_or(|n| !index.contains_key(n)) => {
                        issue(&mut is, ptr, format!("{} does not name a step", path.join(".")))
                    }
                    Some("inputs") if path.get(1).is_none_or(|n| !input_names.contains(n)) => {
                        issue(&mut is, ptr, format!("{} does not name an input", path.join(".")))
                    }
                    _ => {}
                }
            }
        }
        if ptr_has_cycle(self, &index) {
            issue(&mut is, "/steps", "the step graph has a cycle (workflows must terminate)");
        }
        if is.is_empty() {
            Ok(Compiled { def: self.clone(), condition: compiled_cond, branches, params, index })
        } else {
            Err(is)
        }
    }
}

/// Edges of the step graph (successor, then/else).
pub fn edges(def: &WorkflowDefinition, index: &BTreeMap<String, usize>) -> Vec<Vec<usize>> {
    def.steps
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let names: Vec<String> = match &s.kind {
                StepKind::Branch { then, otherwise, .. } => vec![then.clone(), otherwise.clone()],
                _ => def.successor(i).into_iter().collect(),
            };
            names.iter().filter_map(|n| index.get(n).copied()).collect()
        })
        .collect()
}

fn ptr_has_cycle(def: &WorkflowDefinition, index: &BTreeMap<String, usize>) -> bool {
    let g = edges(def, index);
    // 0 = unvisited, 1 = on stack, 2 = done (iterative DFS).
    let mut state = vec![0u8; g.len()];
    for start in 0..g.len() {
        if state[start] != 0 {
            continue;
        }
        let mut stack = vec![(start, 0usize)];
        state[start] = 1;
        while let Some((n, k)) = stack.pop() {
            if let Some(&m) = g[n].get(k) {
                stack.push((n, k + 1));
                match state[m] {
                    1 => return true,
                    0 => {
                        state[m] = 1;
                        stack.push((m, 0));
                    }
                    _ => {}
                }
            } else {
                state[n] = 2;
            }
        }
    }
    false
}
