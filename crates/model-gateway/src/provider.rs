//! The provider trait and the provider adapters.
//!
//! Adapters for hosted vendors are COMPILE-TIME STUBS in this milestone: they carry the
//! configuration a real adapter needs (endpoint, region, the NAME of a customer-owned credential
//! in the secret manager - never the credential itself) and report their capabilities, but every
//! call returns [`GatewayError::ProviderDisabled`]. No vendor endpoint is hard-coded: the endpoint
//! is customer configuration. Live adapters are a later, separately reviewed change (network
//! egress, credential handling and vendor terms need their own review). CI never calls a real
//! provider; tests use the deterministic fake (`fake` module, feature `test-impls`).

use std::collections::BTreeSet;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::GatewayError;
use crate::types::{
    Capability, ChatRequest, ChatResponse, CompletionRequest, CompletionResponse, EmbeddingRequest, EmbeddingResponse,
};

/// Which family of API an adapter speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    OpenAi,
    Anthropic,
    GoogleGemini,
    AzureAi,
    AwsBedrock,
    /// Any endpoint implementing the OpenAI-compatible chat API (vLLM, llama.cpp server, ...).
    OpenAiCompatible,
    /// A model served inside the customer's own network.
    CustomerHosted,
    /// Deterministic test double (never constructible without `test-impls`).
    Fake,
}

impl ProviderKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ProviderKind::OpenAi => "openai",
            ProviderKind::Anthropic => "anthropic",
            ProviderKind::GoogleGemini => "google_gemini",
            ProviderKind::AzureAi => "azure_ai",
            ProviderKind::AwsBedrock => "aws_bedrock",
            ProviderKind::OpenAiCompatible => "openai_compatible",
            ProviderKind::CustomerHosted => "customer_hosted",
            ProviderKind::Fake => "fake",
        }
    }
}

/// A model provider. Implementations must be stateless with respect to tenants: every call
/// carries everything it needs, and the gateway has already routed, budgeted and redacted it.
#[async_trait]
pub trait ModelProvider: Send + Sync + std::fmt::Debug {
    /// Stable id of this configured provider instance (e.g. `eu-hosted-chat`).
    fn id(&self) -> &str;
    fn kind(&self) -> ProviderKind;
    fn capabilities(&self) -> BTreeSet<Capability>;
    async fn chat(&self, model: &str, req: &ChatRequest) -> Result<ChatResponse, GatewayError>;
    async fn complete(&self, model: &str, req: &CompletionRequest) -> Result<CompletionResponse, GatewayError>;
    async fn embed(&self, model: &str, req: &EmbeddingRequest) -> Result<EmbeddingResponse, GatewayError>;
}

/// Configuration of a hosted adapter. `credential_ref` is the NAME of a secret the deployment's
/// secret manager resolves at call time; this struct never holds key material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterConfig {
    pub id: String,
    pub kind: ProviderKind,
    /// Customer-configured base URL (no vendor endpoint is compiled in).
    pub endpoint: Option<String>,
    /// Region the endpoint processes data in (data residency).
    pub region: String,
    pub credential_ref: Option<String>,
    pub capabilities: BTreeSet<Capability>,
}

/// A hosted-provider adapter stub: configuration + capability discovery, no network calls.
#[derive(Debug, Clone)]
pub struct StubAdapter {
    cfg: AdapterConfig,
}

impl StubAdapter {
    /// Fails for the fake kind (that one is only available through `fake::FakeProvider`).
    pub fn new(cfg: AdapterConfig) -> Result<Self, GatewayError> {
        if cfg.kind == ProviderKind::Fake {
            return Err(GatewayError::Config("the fake provider is not a hosted adapter".into()));
        }
        if cfg.id.is_empty() || cfg.id.len() > 64 || !cfg.id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
            return Err(GatewayError::Config("provider id must be 1..=64 of [a-z0-9-]".into()));
        }
        if let Some(c) = &cfg.credential_ref
            && (c.len() > 256 || c.contains(char::is_whitespace))
        {
            return Err(GatewayError::Config("credential_ref must be a secret NAME, not key material".into()));
        }
        Ok(Self { cfg })
    }
    pub fn config(&self) -> &AdapterConfig {
        &self.cfg
    }
}

#[async_trait]
impl ModelProvider for StubAdapter {
    fn id(&self) -> &str {
        &self.cfg.id
    }
    fn kind(&self) -> ProviderKind {
        self.cfg.kind
    }
    fn capabilities(&self) -> BTreeSet<Capability> {
        self.cfg.capabilities.clone()
    }
    async fn chat(&self, _model: &str, _req: &ChatRequest) -> Result<ChatResponse, GatewayError> {
        Err(GatewayError::ProviderDisabled(self.cfg.kind.as_str()))
    }
    async fn complete(&self, _model: &str, _req: &CompletionRequest) -> Result<CompletionResponse, GatewayError> {
        Err(GatewayError::ProviderDisabled(self.cfg.kind.as_str()))
    }
    async fn embed(&self, _model: &str, _req: &EmbeddingRequest) -> Result<EmbeddingResponse, GatewayError> {
        Err(GatewayError::ProviderDisabled(self.cfg.kind.as_str()))
    }
}
