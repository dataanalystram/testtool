//! Deterministic scripted model for tests (shared by the agents, agents-store-pg and api test
//! suites via `#[path]`). It is a `ModelProvider` behind the REAL gateway, so redaction, routing,
//! budgets and hash-only audit apply to it exactly as to a hosted provider. Never compiled into
//! a production binary (test targets only).

#![allow(dead_code)]

use std::collections::BTreeSet;
use std::sync::Arc;

use async_trait::async_trait;
use axiom_agents::eval::ScriptTurn;
use axiom_authorization::Classification;
use axiom_model_gateway::budget::TenantLimits;
use axiom_model_gateway::routing::{ModelEntry, RoutingPolicy};
use axiom_model_gateway::types::{
    Capability, ChatRequest, ChatResponse, CompletionRequest, CompletionResponse, EmbeddingRequest, EmbeddingResponse, FinishReason, Role,
    ToolCall, Usage,
};
use axiom_model_gateway::{Gateway, GatewayError, ModelProvider, ProviderKind, TenantGatewayConfig};
use serde_json::{Value, json};
use uuid::Uuid;

fn tokens(s: &str) -> u32 {
    u32::try_from(s.len().div_ceil(4)).unwrap_or(u32::MAX)
}

fn last_tool_json(req: &ChatRequest) -> (String, Value) {
    let text = req.messages.iter().rev().find(|m| m.role == Role::Tool).map(|m| m.text()).unwrap_or_default();
    let lines: Vec<&str> = text.lines().collect();
    let body = if lines.len() >= 3 { lines[1..lines.len() - 1].join("\n") } else { String::new() };
    (text.clone(), serde_json::from_str(&body).unwrap_or(Value::Null))
}

fn lookup<'a>(v: &'a Value, path: &str) -> Option<&'a Value> {
    path.split('.').try_fold(v, |cur, seg| match seg.parse::<usize>() {
        Ok(i) => cur.get(i),
        Err(_) => cur.get(seg),
    })
}

fn resolve(args: &Value, last: &Value) -> Value {
    match args {
        Value::String(s) => match s.strip_prefix("{{last.").and_then(|r| r.strip_suffix("}}")) {
            Some(path) => lookup(last, path).cloned().unwrap_or(Value::Null),
            None => Value::String(s.clone()),
        },
        Value::Object(m) => Value::Object(m.iter().map(|(k, v)| (k.clone(), resolve(v, last))).collect()),
        Value::Array(a) => Value::Array(a.iter().map(|v| resolve(v, last)).collect()),
        other => other.clone(),
    }
}

/// The next model turn of `script` for `req` (turn = number of assistant messages so far).
pub fn next_turn(script: &[ScriptTurn], req: &ChatRequest) -> ChatResponse {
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
    let input: u32 = req.messages.iter().flat_map(|m| m.segments.iter()).map(|s| tokens(&s.text)).sum();
    let finish = if calls.is_empty() { FinishReason::Stop } else { FinishReason::ToolCalls };
    ChatResponse {
        usage: Usage { input_tokens: input, output_tokens: tokens(&content) },
        content,
        tool_calls: calls,
        finish_reason: finish,
    }
}

/// A provider answering from a script. It also records every segment text it received, so
/// tests can prove what reached "the model".
#[derive(Debug)]
pub struct ScriptProvider {
    pub script: Vec<ScriptTurn>,
    pub seen: std::sync::Mutex<Vec<String>>,
}

#[async_trait]
impl ModelProvider for ScriptProvider {
    fn id(&self) -> &str {
        "script"
    }
    fn kind(&self) -> ProviderKind {
        ProviderKind::CustomerHosted
    }
    fn capabilities(&self) -> BTreeSet<Capability> {
        [Capability::Chat, Capability::ToolCalling].into_iter().collect()
    }
    async fn chat(&self, _model: &str, req: &ChatRequest) -> Result<ChatResponse, GatewayError> {
        if let Ok(mut g) = self.seen.lock() {
            g.extend(req.messages.iter().flat_map(|m| m.segments.iter()).map(|s| s.text.clone()));
        }
        Ok(next_turn(&self.script, req))
    }
    async fn complete(&self, _model: &str, _req: &CompletionRequest) -> Result<CompletionResponse, GatewayError> {
        Err(GatewayError::Provider("not scripted".into()))
    }
    async fn embed(&self, _model: &str, _req: &EmbeddingRequest) -> Result<EmbeddingResponse, GatewayError> {
        Err(GatewayError::Provider("not scripted".into()))
    }
}

pub const SCRIPT_MODEL: &str = "script-chat";

/// A real gateway with one scripted model (`script-chat`), configured for `tenants`.
pub fn scripted_gateway(tenants: &[Uuid], script: Vec<ScriptTurn>) -> (Gateway, Arc<ScriptProvider>) {
    let p = Arc::new(ScriptProvider { script, seen: std::sync::Mutex::new(vec![]) });
    let model = ModelEntry {
        model_id: SCRIPT_MODEL.into(),
        provider_id: "script".into(),
        provider_model: "script-v1".into(),
        capabilities: [Capability::Chat, Capability::ToolCalling].into_iter().collect(),
        region: "local".into(),
        max_classification: Classification::Restricted,
        input_cost_micros_per_1k: 0,
        output_cost_micros_per_1k: 0,
        approved: true,
    };
    let gw = Gateway::new(vec![model], vec![p.clone() as Arc<dyn ModelProvider>]).expect("scripted gateway");
    for t in tenants {
        gw.configure_tenant(
            *t,
            TenantGatewayConfig {
                routing: RoutingPolicy { preference: vec![SCRIPT_MODEL.into()], residency: None },
                limits: TenantLimits::default(),
                enabled: true,
            },
        );
    }
    (gw, p)
}
