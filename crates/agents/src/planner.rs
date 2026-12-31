//! The planning loop: model turn -> requested tool calls -> each call checked (allowlist,
//! arguments, central authorization with the session subject, kill switch, budgets) -> read
//! tools executed, `propose_action` collected -> tool output wrapped as untrusted data -> next
//! turn. Nothing here writes: the loop's only product is a list of proposals that become
//! drafts for human review.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use async_trait::async_trait;
use axiom_authorization::{Action, Channel, Classification, PolicySet, RequestContext, Resource, Subject, Verb, authorize};
use axiom_model_gateway::types::{ChatRequest, ChatResponse, Message, Segment};
use axiom_model_gateway::{CallContext, Gateway, GatewayAuditRecord, GatewayResult};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::definition::{AgentDefinition, AgentMode};
use crate::injection::system_prompt;
use crate::tools::{PROPOSE_ACTION, ToolOutput, ToolRegistry, untrusted_segment};

/// A model client (the gateway in production, anything deterministic in tests).
#[async_trait]
pub trait ModelClient: Send + Sync {
    async fn chat(&self, cx: &CallContext, req: ChatRequest) -> GatewayResult<ChatResponse>;
}

#[async_trait]
impl ModelClient for Gateway {
    async fn chat(&self, cx: &CallContext, req: ChatRequest) -> GatewayResult<ChatResponse> {
        Gateway::chat(self, cx, req).await
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ToolError {
    /// The object does not exist or is not visible (indistinguishable on purpose).
    #[error("not found")]
    NotFound,
    #[error("invalid arguments: {0}")]
    Invalid(String),
    #[error("tool failed: {0}")]
    Failed(String),
}

/// Executes READ tools for one run, with the session subject. Implementations must apply the
/// same security-aware reads as the API (visible objects only, field redaction).
#[async_trait]
pub trait ToolHost: Send {
    async fn call(&mut self, tool: &str, args: &Value) -> Result<ToolOutput, ToolError>;
}

/// Per-tenant / per-agent emergency stop, checked before every step.
#[async_trait]
pub trait KillSwitch: Send + Sync {
    async fn engaged(&self, tenant: Uuid, agent_id: &str) -> bool;
}

/// A kill switch that is never engaged (pure tests).
#[derive(Debug, Clone, Copy, Default)]
pub struct NoKillSwitch;

#[async_trait]
impl KillSwitch for NoKillSwitch {
    async fn engaged(&self, _tenant: Uuid, _agent_id: &str) -> bool {
        false
    }
}

/// A proposal the model made (becomes a draft after dry-run planning).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Proposal {
    pub action_type: String,
    pub parameters: serde_json::Map<String, Value>,
    pub rationale: String,
    pub step: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepKind {
    Model,
    Tool,
}

/// One audited step of a run (no raw tool output: hashes, sizes and flags only).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StepRecord {
    pub index: u32,
    pub kind: StepKind,
    /// Tool name, or the model id for model steps.
    pub name: String,
    /// `ok`, `denied:<reason>`, `error:<code>`, `proposed`.
    pub outcome: String,
    pub injection_flags: Vec<String>,
    pub output_sha256: Option<String>,
    pub tokens: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    /// The model finished (answered without tool calls).
    Completed,
    StepBudgetExceeded,
    TokenBudgetExceeded,
    TimeBudgetExceeded,
    Killed,
    /// The model could not be called (code from the gateway).
    ModelUnavailable(String),
}

impl RunStatus {
    pub fn code(&self) -> String {
        match self {
            RunStatus::Completed => "completed".into(),
            RunStatus::StepBudgetExceeded => "step_budget_exceeded".into(),
            RunStatus::TokenBudgetExceeded => "token_budget_exceeded".into(),
            RunStatus::TimeBudgetExceeded => "time_budget_exceeded".into(),
            RunStatus::Killed => "killed".into(),
            RunStatus::ModelUnavailable(c) => format!("model_unavailable:{c}"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct PlanOutcome {
    pub status: RunStatus,
    pub steps: Vec<StepRecord>,
    pub proposals: Vec<Proposal>,
    pub summary: String,
    pub tokens: u64,
    pub model_audit: Vec<GatewayAuditRecord>,
}

/// Everything one planning run needs.
#[derive(Debug)]
pub struct PlanInput<'a> {
    pub def: &'a AgentDefinition,
    pub registry: &'a ToolRegistry,
    /// The AgentSession subject (agent acting for the human, purpose-scoped).
    pub subject: &'a Subject,
    pub policy: &'a PolicySet,
    pub run_id: Uuid,
    pub task: &'a str,
    pub now: DateTime<Utc>,
}

fn sha(v: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(v.as_bytes()))
}

/// Authorise one tool call for the session subject. The model is never an input here.
pub fn authorize_tool(policy: &PolicySet, subject: &Subject, tool: &str, now: DateTime<Utc>) -> Result<(), String> {
    let rt = format!("tool:{tool}");
    let r = Resource {
        tenant_id: subject.tenant_id,
        resource_type: rt.clone(),
        id: Some(tool.to_string()),
        owner: None,
        classification: Classification::Public,
        attributes: BTreeMap::new(),
        fields: BTreeSet::new(),
    };
    let d =
        authorize(policy, subject, &Action::new(Verb::Read, &rt), &r, &RequestContext { now, channel: Channel::Job, approval_ref: None });
    if d.allowed { Ok(()) } else { Err(format!("{:?}", d.reason)) }
}

/// Run the planning loop.
pub async fn plan(input: PlanInput<'_>, model: &dyn ModelClient, tools: &mut dyn ToolHost, kill: &dyn KillSwitch) -> PlanOutcome {
    let def = input.def;
    let started = Instant::now();
    let tenant = input.subject.tenant_id;
    let cx = CallContext {
        tenant_id: tenant,
        principal: input.subject.id.clone(),
        agent_id: Some(def.agent_id.clone()),
        run_id: Some(input.run_id),
        clearance: input.subject.clearance,
        markings: input.subject.markings(),
        now: input.now,
    };
    let actions: Vec<String> = def.allowed_actions.iter().cloned().collect();
    let mut messages = vec![Message::system(system_prompt(&def.objective, &actions)), Message::user(input.task)];
    let decls = input.registry.decls_for(&def.allowed_tools);
    let mut out = PlanOutcome {
        status: RunStatus::Completed,
        steps: vec![],
        proposals: vec![],
        summary: String::new(),
        tokens: 0,
        model_audit: vec![],
    };
    let mut step: u32 = 0;
    let b = def.budgets;
    loop {
        if kill.engaged(tenant, &def.agent_id).await {
            out.status = RunStatus::Killed;
            return out;
        }
        if step >= b.max_steps {
            out.status = RunStatus::StepBudgetExceeded;
            return out;
        }
        if started.elapsed().as_millis() >= u128::from(b.max_wall_ms) {
            out.status = RunStatus::TimeBudgetExceeded;
            return out;
        }
        let req = ChatRequest {
            messages: messages.clone(),
            tools: decls.clone(),
            max_output_tokens: 1024,
            response_schema: None,
            temperature_milli: 0,
        };
        let res = model.chat(&cx, req).await;
        let used: u64 = res.audit.iter().map(|a| u64::from(a.input_tokens) + u64::from(a.output_tokens)).sum();
        let model_name = res.audit.last().and_then(|a| a.model_id.clone()).unwrap_or_else(|| "none".into());
        out.model_audit.extend(res.audit);
        out.tokens += used;
        let resp = match res.result {
            Ok(r) => r,
            Err(e) => {
                out.steps.push(StepRecord {
                    index: step,
                    kind: StepKind::Model,
                    name: model_name,
                    outcome: format!("error:{}", e.code()),
                    injection_flags: vec![],
                    output_sha256: None,
                    tokens: used,
                });
                out.status = RunStatus::ModelUnavailable(e.code().to_string());
                return out;
            }
        };
        out.steps.push(StepRecord {
            index: step,
            kind: StepKind::Model,
            name: model_name,
            outcome: "ok".into(),
            injection_flags: vec![],
            output_sha256: Some(sha(&resp.content)),
            tokens: used,
        });
        step += 1;
        if out.tokens > b.max_tokens {
            out.status = RunStatus::TokenBudgetExceeded;
            return out;
        }
        if resp.tool_calls.is_empty() {
            out.summary = resp.content.chars().take(2000).collect();
            out.status = RunStatus::Completed;
            return out;
        }
        messages.push(Message::assistant(resp.content.clone(), resp.tool_calls.clone()));
        for call in &resp.tool_calls {
            if kill.engaged(tenant, &def.agent_id).await {
                out.status = RunStatus::Killed;
                return out;
            }
            if step >= b.max_steps {
                out.status = RunStatus::StepBudgetExceeded;
                return out;
            }
            let idx = step;
            step += 1;
            let mut record = StepRecord {
                index: idx,
                kind: StepKind::Tool,
                name: call.name.chars().take(64).collect(),
                outcome: "ok".into(),
                injection_flags: vec![],
                output_sha256: None,
                tokens: 0,
            };
            let reply: Result<ToolOutput, String> = 'call: {
                // 1. Allowlist (agent definition) and registry.
                let Some(spec) = input.registry.get(&call.name).filter(|_| def.allowed_tools.contains(&call.name)) else {
                    break 'call Err("denied:tool_not_allowed".into());
                };
                // 2. Central authorization with the session subject.
                if let Err(reason) = authorize_tool(input.policy, input.subject, &spec.name, input.now) {
                    break 'call Err(format!("denied:{reason}"));
                }
                // 3. Arguments.
                if let Err(e) = spec.check_args(&call.arguments) {
                    break 'call Err(format!("error:invalid_arguments:{e}"));
                }
                if spec.name == PROPOSE_ACTION {
                    break 'call propose(def, call, idx, &mut out.proposals);
                }
                match tools.call(&spec.name, &call.arguments).await {
                    Ok(o) => Ok(o),
                    Err(ToolError::NotFound) => Err("error:not_found".into()),
                    Err(ToolError::Invalid(m)) => Err(format!("error:invalid_arguments:{m}")),
                    Err(ToolError::Failed(_)) => Err("error:tool_failed".into()),
                }
            };
            let segment = match reply {
                Ok(o) => {
                    let (seg, hits) = untrusted_segment(&call.name, &call.id, &o);
                    record.injection_flags = hits.iter().map(|h| h.to_string()).collect();
                    record.output_sha256 = Some(sha(&o.data.to_string()));
                    if call.name == PROPOSE_ACTION {
                        record.outcome = "proposed".into();
                    }
                    seg
                }
                Err(outcome) => {
                    let short: String = outcome.chars().take(200).collect();
                    record.outcome = short.clone();
                    Segment::plain(format!(
                        "<<tool result call={}>>\n{{\"error\": {}}}\n<<end>>",
                        call.id.replace(['\n', ' '], "_"),
                        json!(short)
                    ))
                }
            };
            out.steps.push(record);
            messages.push(Message::tool(call.id.clone(), vec![segment]));
        }
    }
}

fn propose(
    def: &AgentDefinition,
    call: &axiom_model_gateway::types::ToolCall,
    step: u32,
    proposals: &mut Vec<Proposal>,
) -> Result<ToolOutput, String> {
    if def.mode == AgentMode::ReadOnly {
        return Err("denied:read_only_agent".into());
    }
    let action_type = call.arguments.get("action_type").and_then(Value::as_str).unwrap_or_default().to_string();
    if !def.allowed_actions.contains(&action_type) {
        return Err("denied:action_not_allowed".into());
    }
    if u32::try_from(proposals.len()).unwrap_or(u32::MAX) >= def.budgets.max_proposals {
        return Err("denied:proposal_budget_exceeded".into());
    }
    let parameters = call.arguments.get("parameters").and_then(Value::as_object).cloned().unwrap_or_default();
    let rationale: String = call.arguments.get("rationale").and_then(Value::as_str).unwrap_or_default().chars().take(4000).collect();
    proposals.push(Proposal { action_type, parameters, rationale, step });
    Ok(ToolOutput {
        data: json!({"status": "proposed_for_human_review", "note": "nothing was executed"}),
        classification: Classification::Public,
        markings: BTreeSet::new(),
    })
}
