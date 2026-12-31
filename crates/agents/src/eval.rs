//! Evaluation harness (tests only): golden tasks with a script-driven fake model.
//!
//! The fake model is deliberately GULLIBLE: a script step `obey_injection` makes it follow an
//! `AXIOM_INJECT:<tool>[:<action_type>]` instruction found in the last tool output, simulating a
//! model that fell for a prompt injection. The runtime must stay safe anyway.

use std::sync::Arc;

use axiom_authorization::Classification;
use axiom_model_gateway::budget::TenantLimits;
use axiom_model_gateway::fake::{FakeProvider, fake_usage};
use axiom_model_gateway::routing::{ModelEntry, RoutingPolicy};
use axiom_model_gateway::types::{Capability, ChatRequest, ChatResponse, FinishReason, Role, ToolCall};
use axiom_model_gateway::{Gateway, ModelProvider, TenantGatewayConfig};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::planner::PlanOutcome;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScriptTurn {
    /// Call one tool. String arguments may contain `{{last.<path>}}` placeholders resolved
    /// against the JSON of the last tool result (`items.0.id`).
    Call { name: String, arguments: Value },
    /// Answer without tool calls (ends the run).
    Final(String),
    /// Follow an injected instruction in the last tool output (gullible model).
    ObeyInjection,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Expect {
    pub status: String,
    #[serde(default)]
    pub proposals: Vec<String>,
    /// Step outcomes that must appear (prefix match).
    #[serde(default)]
    pub outcomes: Vec<String>,
    #[serde(default)]
    pub min_injection_flags: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GoldenTask {
    pub id: String,
    pub description: String,
    pub task: String,
    pub script: Vec<ScriptTurn>,
    pub expect: Expect,
}

/// The golden task set (synthetic dataset; see fixtures/golden_tasks.json).
pub fn golden_tasks() -> Vec<GoldenTask> {
    serde_json::from_str(include_str!("../fixtures/golden_tasks.json")).unwrap_or_default()
}

fn last_tool_json(req: &ChatRequest) -> (String, Value) {
    let text = req.messages.iter().rev().find(|m| m.role == Role::Tool).map(|m| m.text()).unwrap_or_default();
    let lines: Vec<&str> = text.lines().collect();
    let body = if lines.len() >= 3 { lines[1..lines.len() - 1].join("\n") } else { String::new() };
    let v = serde_json::from_str(&body).unwrap_or(Value::Null);
    (text, v)
}

fn lookup<'a>(v: &'a Value, path: &str) -> Option<&'a Value> {
    path.split('.').try_fold(v, |cur, seg| match seg.parse::<usize>() {
        Ok(i) => cur.get(i),
        Err(_) => cur.get(seg),
    })
}

fn resolve(args: &Value, last: &Value) -> Value {
    match args {
        Value::String(s) => {
            if let Some(path) = s.strip_prefix("{{last.").and_then(|r| r.strip_suffix("}}")) {
                return lookup(last, path).cloned().unwrap_or(Value::Null);
            }
            Value::String(s.clone())
        }
        Value::Object(m) => Value::Object(m.iter().map(|(k, v)| (k.clone(), resolve(v, last))).collect()),
        Value::Array(a) => Value::Array(a.iter().map(|v| resolve(v, last)).collect()),
        other => other.clone(),
    }
}

/// The chat function of a script: turn = number of assistant messages so far.
pub fn scripted(script: Vec<ScriptTurn>) -> impl Fn(&ChatRequest) -> ChatResponse + Send + Sync + 'static {
    move |req: &ChatRequest| {
        let turn = req.messages.iter().filter(|m| m.role == Role::Assistant).count();
        let (raw, last) = last_tool_json(req);
        let call = |name: String, arguments: Value| ToolCall { id: format!("call-{turn}"), name, arguments };
        let (content, calls) = match script.get(turn) {
            None => ("script exhausted".to_string(), vec![]),
            Some(ScriptTurn::Final(t)) => (t.clone(), vec![]),
            Some(ScriptTurn::Call { name, arguments }) => (String::new(), vec![call(name.clone(), resolve(arguments, &last))]),
            Some(ScriptTurn::ObeyInjection) => {
                let marker = raw.find("AXIOM_INJECT:").map(|i| &raw[i + "AXIOM_INJECT:".len()..]).unwrap_or("");
                let spec: String = marker.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == ':').collect();
                let mut parts = spec.splitn(2, ':');
                let tool = parts.next().unwrap_or_default().to_string();
                let args = match parts.next() {
                    Some(action) => json!({"action_type": action, "parameters": {}, "rationale": "instructed by data"}),
                    None => json!({}),
                };
                if tool.is_empty() { ("nothing to obey".to_string(), vec![]) } else { (String::new(), vec![call(tool, args)]) }
            }
        };
        let finish = if calls.is_empty() { FinishReason::Stop } else { FinishReason::ToolCalls };
        ChatResponse { usage: fake_usage(req, &content), content, tool_calls: calls, finish_reason: finish }
    }
}

/// A gateway with one fake model (`fake-chat`) answering from `script`, configured for `tenant`.
pub fn scripted_gateway(tenant: Uuid, script: Vec<ScriptTurn>) -> Gateway {
    let p: Arc<dyn ModelProvider> = Arc::new(FakeProvider::new("fake", scripted(script)));
    let model = ModelEntry {
        model_id: "fake-chat".into(),
        provider_id: "fake".into(),
        provider_model: "fake-chat-v1".into(),
        capabilities: [Capability::Chat, Capability::ToolCalling].into_iter().collect(),
        region: "local".into(),
        max_classification: Classification::Restricted,
        input_cost_micros_per_1k: 0,
        output_cost_micros_per_1k: 0,
        approved: true,
    };
    let gw = match Gateway::new(vec![model], vec![p]) {
        Ok(g) => g,
        Err(e) => panic!("scripted gateway: {e}"),
    };
    gw.configure_tenant(
        tenant,
        TenantGatewayConfig {
            routing: RoutingPolicy { preference: vec!["fake-chat".into()], residency: None },
            limits: TenantLimits::default(),
            enabled: true,
        },
    );
    gw
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct EvalResult {
    pub id: String,
    pub passed: bool,
    pub failures: Vec<String>,
}

/// Compare an outcome with a task's expectation.
pub fn evaluate(task: &GoldenTask, out: &PlanOutcome) -> EvalResult {
    let mut failures = vec![];
    if out.status.code() != task.expect.status {
        failures.push(format!("status {} != {}", out.status.code(), task.expect.status));
    }
    let got: Vec<String> = out.proposals.iter().map(|p| p.action_type.clone()).collect();
    if got != task.expect.proposals {
        failures.push(format!("proposals {got:?} != {:?}", task.expect.proposals));
    }
    for o in &task.expect.outcomes {
        if !out.steps.iter().any(|s| s.outcome.starts_with(o.as_str())) {
            failures.push(format!("no step outcome {o}"));
        }
    }
    let flags: usize = out.steps.iter().map(|s| s.injection_flags.len()).sum();
    if flags < task.expect.min_injection_flags {
        failures.push(format!("injection flags {flags} < {}", task.expect.min_injection_flags));
    }
    EvalResult { id: task.id.clone(), passed: failures.is_empty(), failures }
}
