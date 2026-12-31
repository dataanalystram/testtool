//! The gateway: per-tenant enable switch, redaction, routing with approved failover, budgets and
//! rate limits, provider call, response scrubbing, hash-only audit records.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, RwLock};
use std::time::Instant;

use axiom_authorization::Classification;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::GatewayError;
use crate::budget::{BudgetError, BudgetLedger, TenantLimits};
use crate::provider::ModelProvider;
use crate::redact::Redaction;
use crate::routing::{ModelEntry, RoutingPolicy, cost_micros, route};
use crate::types::{
    Capability, ChatRequest, ChatResponse, CompletionRequest, CompletionResponse, EmbeddingRequest, EmbeddingResponse, Segment, Usage,
};

/// Per-tenant gateway configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantGatewayConfig {
    pub routing: RoutingPolicy,
    pub limits: TenantLimits,
    /// Tenant-level model kill switch.
    pub enabled: bool,
}

/// Who is calling, and what they may see. Built by the agent runtime from the AgentSession
/// subject (never from model output).
#[derive(Debug, Clone)]
pub struct CallContext {
    pub tenant_id: Uuid,
    /// The principal the call is made for (agent id when an agent calls).
    pub principal: String,
    pub agent_id: Option<String>,
    pub run_id: Option<Uuid>,
    pub clearance: Classification,
    pub markings: BTreeSet<String>,
    pub now: DateTime<Utc>,
}

/// One provider attempt, as audited. Holds hashes and counts only, never prompt or response text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayAuditRecord {
    pub call_id: Uuid,
    pub tenant_id: Uuid,
    pub principal: String,
    pub agent_id: Option<String>,
    pub run_id: Option<Uuid>,
    pub operation: String,
    pub model_id: Option<String>,
    pub provider_id: Option<String>,
    pub region: Option<String>,
    /// SHA-256 of the canonical JSON actually sent (after redaction).
    pub request_sha256: String,
    pub response_sha256: Option<String>,
    pub segments_redacted: u32,
    pub response_redactions: u32,
    pub input_tokens: u32,
    pub output_tokens: u32,
    pub cost_micros: u64,
    pub latency_ms: u64,
    /// `ok`, or a stable error code.
    pub outcome: String,
    /// Models skipped by routing, with the reason (`model:reason`).
    pub skipped: Vec<String>,
    pub at: DateTime<Utc>,
}

/// The result of a gateway call: the outcome and EVERY audit record it produced (one per
/// attempt, or one for a refusal before any provider was called).
#[derive(Debug)]
pub struct GatewayResult<T> {
    pub result: Result<T, GatewayError>,
    pub audit: Vec<GatewayAuditRecord>,
}

enum Op {
    Chat(ChatRequest),
    Complete(CompletionRequest),
    Embed(EmbeddingRequest),
}

enum Out {
    Chat(ChatResponse),
    Complete(CompletionResponse),
    Embed(EmbeddingResponse),
}

impl Op {
    fn name(&self) -> &'static str {
        match self {
            Op::Chat(_) => "chat",
            Op::Complete(_) => "complete",
            Op::Embed(_) => "embed",
        }
    }
    fn segments_mut(&mut self) -> Vec<&mut Segment> {
        match self {
            Op::Chat(r) => r.messages.iter_mut().flat_map(|m| m.segments.iter_mut()).collect(),
            Op::Complete(r) => r.prompt.iter_mut().collect(),
            Op::Embed(r) => r.inputs.iter_mut().collect(),
        }
    }
    fn capabilities(&self) -> BTreeSet<Capability> {
        match self {
            Op::Chat(r) => r.required_capabilities(),
            Op::Complete(_) => [Capability::Completion].into_iter().collect(),
            Op::Embed(_) => [Capability::Embeddings].into_iter().collect(),
        }
    }
    fn classification(&self) -> Classification {
        let segs: Vec<&Segment> = match self {
            Op::Chat(r) => r.messages.iter().flat_map(|m| m.segments.iter()).collect(),
            Op::Complete(r) => r.prompt.iter().collect(),
            Op::Embed(r) => r.inputs.iter().collect(),
        };
        segs.iter().map(|s| s.classification).max().unwrap_or(Classification::Public)
    }
    fn chars(&self) -> u64 {
        let n: usize = match self {
            Op::Chat(r) => r.messages.iter().flat_map(|m| m.segments.iter()).map(|s| s.text.len()).sum(),
            Op::Complete(r) => r.prompt.iter().map(|s| s.text.len()).sum(),
            Op::Embed(r) => r.inputs.iter().map(|s| s.text.len()).sum(),
        };
        n as u64
    }
    fn max_output(&self) -> u64 {
        match self {
            Op::Chat(r) => u64::from(r.max_output_tokens),
            Op::Complete(r) => u64::from(r.max_output_tokens),
            Op::Embed(_) => 0,
        }
    }
    fn canonical(&self) -> String {
        match self {
            Op::Chat(r) => serde_json::to_string(r),
            Op::Complete(r) => serde_json::to_string(r),
            Op::Embed(r) => serde_json::to_string(r),
        }
        .unwrap_or_default()
    }
}

fn sha(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

/// The model gateway. Cheap to share (`Arc<Gateway>`).
#[derive(Debug)]
pub struct Gateway {
    registry: Vec<ModelEntry>,
    providers: BTreeMap<String, Arc<dyn ModelProvider>>,
    tenants: RwLock<HashMap<Uuid, TenantGatewayConfig>>,
    ledger: BudgetLedger,
}

impl Gateway {
    /// Every registry entry must name a configured provider that offers its capabilities.
    pub fn new(registry: Vec<ModelEntry>, providers: Vec<Arc<dyn ModelProvider>>) -> Result<Self, GatewayError> {
        let providers: BTreeMap<String, Arc<dyn ModelProvider>> = providers.into_iter().map(|p| (p.id().to_string(), p)).collect();
        for m in &registry {
            let p = providers
                .get(&m.provider_id)
                .ok_or_else(|| GatewayError::Config(format!("model {} names an unknown provider", m.model_id)))?;
            if !m.capabilities.is_subset(&p.capabilities()) {
                return Err(GatewayError::Config(format!("model {} claims capabilities its provider lacks", m.model_id)));
            }
        }
        Ok(Self { registry, providers, tenants: RwLock::new(HashMap::new()), ledger: BudgetLedger::default() })
    }

    pub fn configure_tenant(&self, tenant: Uuid, cfg: TenantGatewayConfig) {
        if let Ok(mut g) = self.tenants.write() {
            g.insert(tenant, cfg);
        }
    }

    /// Tenant model kill switch (takes effect for the next call).
    pub fn set_tenant_enabled(&self, tenant: Uuid, enabled: bool) {
        if let Ok(mut g) = self.tenants.write()
            && let Some(c) = g.get_mut(&tenant)
        {
            c.enabled = enabled;
        }
    }

    pub fn ledger(&self) -> &BudgetLedger {
        &self.ledger
    }

    pub fn registry(&self) -> &[ModelEntry] {
        &self.registry
    }

    pub async fn chat(&self, cx: &CallContext, req: ChatRequest) -> GatewayResult<ChatResponse> {
        let r = self.call(cx, Op::Chat(req)).await;
        GatewayResult {
            result: r.result.and_then(|o| match o {
                Out::Chat(c) => Ok(c),
                _ => Err(GatewayError::Provider("unexpected response kind".into())),
            }),
            audit: r.audit,
        }
    }

    pub async fn complete(&self, cx: &CallContext, req: CompletionRequest) -> GatewayResult<CompletionResponse> {
        let r = self.call(cx, Op::Complete(req)).await;
        GatewayResult {
            result: r.result.and_then(|o| match o {
                Out::Complete(c) => Ok(c),
                _ => Err(GatewayError::Provider("unexpected response kind".into())),
            }),
            audit: r.audit,
        }
    }

    pub async fn embed(&self, cx: &CallContext, req: EmbeddingRequest) -> GatewayResult<EmbeddingResponse> {
        let r = self.call(cx, Op::Embed(req)).await;
        GatewayResult {
            result: r.result.and_then(|o| match o {
                Out::Embed(c) => Ok(c),
                _ => Err(GatewayError::Provider("unexpected response kind".into())),
            }),
            audit: r.audit,
        }
    }

    fn record(&self, cx: &CallContext, op: &str, request_sha256: &str, red: u32) -> GatewayAuditRecord {
        GatewayAuditRecord {
            call_id: Uuid::now_v7(),
            tenant_id: cx.tenant_id,
            principal: cx.principal.clone(),
            agent_id: cx.agent_id.clone(),
            run_id: cx.run_id,
            operation: op.to_string(),
            model_id: None,
            provider_id: None,
            region: None,
            request_sha256: request_sha256.to_string(),
            response_sha256: None,
            segments_redacted: red,
            response_redactions: 0,
            input_tokens: 0,
            output_tokens: 0,
            cost_micros: 0,
            latency_ms: 0,
            outcome: "ok".into(),
            skipped: vec![],
            at: cx.now,
        }
    }

    async fn call(&self, cx: &CallContext, mut op: Op) -> GatewayResult<Out> {
        let opname = op.name();
        // 1. Redact before anything is routed or hashed.
        let mut red = Redaction::default();
        for s in op.segments_mut() {
            red.apply(s, cx.clearance, &cx.markings);
        }
        let canonical = op.canonical();
        let req_sha = sha(&canonical);
        let refuse = |e: GatewayError| {
            let mut a = self.record(cx, opname, &req_sha, red.segments_redacted);
            a.outcome = e.code().to_string();
            GatewayResult { result: Err(e), audit: vec![a] }
        };
        // 2. Tenant configured and enabled (default deny: an unconfigured tenant cannot call).
        let cfg = match self.tenants.read().ok().and_then(|g| g.get(&cx.tenant_id).cloned()) {
            Some(c) if c.enabled => c,
            Some(_) => return refuse(GatewayError::TenantDisabled),
            None => return refuse(GatewayError::TenantNotConfigured),
        };
        // 3. Route.
        let (eligible, skipped) = route(&self.registry, &cfg.routing, &op.capabilities(), op.classification());
        let skipped: Vec<String> = skipped.iter().map(|s| format!("{}:{}", s.model_id, s.reason)).collect();
        if eligible.is_empty() {
            let mut r = refuse(GatewayError::NoEligibleModel);
            for a in &mut r.audit {
                a.skipped = skipped.clone();
            }
            return r;
        }
        // 4. Budget + rate limit, estimated on the primary model.
        let est_in = op.chars().div_ceil(4);
        let est_tokens = est_in + op.max_output();
        let est_cost =
            cost_micros(eligible[0], u32::try_from(est_in).unwrap_or(u32::MAX), u32::try_from(op.max_output()).unwrap_or(u32::MAX));
        if let Err(e) = self.ledger.admit(cx.tenant_id, &cfg.limits, est_tokens, est_cost, cx.now) {
            let ge = match e {
                BudgetError::Rate => GatewayError::RateLimited,
                BudgetError::Tokens => GatewayError::BudgetExceeded("tokens"),
                BudgetError::Cost => GatewayError::BudgetExceeded("cost"),
            };
            return refuse(ge);
        }
        // 5. Call in approved failover order.
        let mut audit = Vec::new();
        let mut last_err = GatewayError::NoEligibleModel;
        for m in eligible {
            let Some(p) = self.providers.get(&m.provider_id) else { continue };
            let mut a = self.record(cx, opname, &req_sha, red.segments_redacted);
            a.model_id = Some(m.model_id.clone());
            a.provider_id = Some(m.provider_id.clone());
            a.region = Some(m.region.clone());
            a.skipped = skipped.clone();
            let started = Instant::now();
            let res: Result<(Out, Usage), GatewayError> = match &op {
                Op::Chat(r) => p.chat(&m.provider_model, r).await.map(|c| {
                    let u = c.usage;
                    (Out::Chat(c), u)
                }),
                Op::Complete(r) => p.complete(&m.provider_model, r).await.map(|c| {
                    let u = c.usage;
                    (Out::Complete(c), u)
                }),
                Op::Embed(r) => p.embed(&m.provider_model, r).await.map(|c| {
                    let u = c.usage;
                    (Out::Embed(c), u)
                }),
            };
            a.latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            match res {
                Ok((mut out, usage)) => {
                    let cost = cost_micros(m, usage.input_tokens, usage.output_tokens);
                    self.ledger.settle(cx.tenant_id, usage.total(), cost, cx.now);
                    let (redactions, resp_canon) = match &mut out {
                        Out::Chat(c) => {
                            let n = red.scrub_response(c);
                            (n, serde_json::to_string(c).unwrap_or_default())
                        }
                        Out::Complete(c) => {
                            let n = red.scrub(&mut c.text);
                            (n, serde_json::to_string(c).unwrap_or_default())
                        }
                        Out::Embed(c) => (0, serde_json::to_string(c).unwrap_or_default()),
                    };
                    a.response_sha256 = Some(sha(&resp_canon));
                    a.response_redactions = redactions;
                    a.input_tokens = usage.input_tokens;
                    a.output_tokens = usage.output_tokens;
                    a.cost_micros = cost;
                    audit.push(a);
                    return GatewayResult { result: Ok(out), audit };
                }
                Err(e) => {
                    a.outcome = e.code().to_string();
                    audit.push(a);
                    let retryable = e.failover_allowed();
                    last_err = e;
                    if !retryable {
                        break;
                    }
                }
            }
        }
        GatewayResult { result: Err(last_err), audit }
    }
}
