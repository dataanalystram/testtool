//! Deterministic fake provider (tests only; feature `test-impls`). It never touches the network.
//! Behaviour is a pure function of the request, so the same request always yields the same
//! response; usage is computed as ceil(bytes / 4) so budgets behave like a real provider's.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use async_trait::async_trait;
use sha2::{Digest, Sha256};

use crate::GatewayError;
use crate::provider::{ModelProvider, ProviderKind};
use crate::types::{
    Capability, ChatRequest, ChatResponse, CompletionRequest, CompletionResponse, EmbeddingRequest, EmbeddingResponse, FinishReason, Usage,
};

type ChatFn = Arc<dyn Fn(&ChatRequest) -> ChatResponse + Send + Sync>;

pub struct FakeProvider {
    id: String,
    chat_fn: ChatFn,
    fail_first: AtomicU32,
    calls: AtomicU32,
}

impl std::fmt::Debug for FakeProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FakeProvider").field("id", &self.id).finish()
    }
}

/// Token estimate used by the fake (ceil(bytes / 4)).
pub fn fake_tokens(text: &str) -> u32 {
    u32::try_from(text.len().div_ceil(4)).unwrap_or(u32::MAX)
}

/// Usage of a request + reply as the fake reports it.
pub fn fake_usage(req: &ChatRequest, reply: &str) -> Usage {
    let input: u32 = req.messages.iter().flat_map(|m| m.segments.iter()).map(|s| fake_tokens(&s.text)).sum();
    Usage { input_tokens: input, output_tokens: fake_tokens(reply) }
}

impl FakeProvider {
    /// A fake whose chat answer is computed by `f` (must be a pure function of the request).
    pub fn new(id: &str, f: impl Fn(&ChatRequest) -> ChatResponse + Send + Sync + 'static) -> Self {
        Self { id: id.to_string(), chat_fn: Arc::new(f), fail_first: AtomicU32::new(0), calls: AtomicU32::new(0) }
    }
    /// Answers with the text of the last message, prefixed `echo:`.
    pub fn echo(id: &str) -> Self {
        Self::new(id, |req| {
            let last = req.messages.last().map(|m| m.text()).unwrap_or_default();
            let content = format!("echo:{last}");
            ChatResponse { usage: fake_usage(req, &content), content, tool_calls: vec![], finish_reason: FinishReason::Stop }
        })
    }
    /// The first `n` calls fail with [`GatewayError::Unavailable`] (failover tests).
    pub fn failing_first(self, n: u32) -> Self {
        self.fail_first.store(n, Ordering::SeqCst);
        self
    }
    pub fn calls(&self) -> u32 {
        self.calls.load(Ordering::SeqCst)
    }
    fn tick(&self) -> Result<(), GatewayError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let left = self.fail_first.load(Ordering::SeqCst);
        if left > 0 {
            self.fail_first.store(left - 1, Ordering::SeqCst);
            return Err(GatewayError::Unavailable(format!("fake {} unavailable", self.id)));
        }
        Ok(())
    }
}

#[async_trait]
impl ModelProvider for FakeProvider {
    fn id(&self) -> &str {
        &self.id
    }
    fn kind(&self) -> ProviderKind {
        ProviderKind::Fake
    }
    fn capabilities(&self) -> BTreeSet<Capability> {
        [Capability::Chat, Capability::Completion, Capability::Embeddings, Capability::ToolCalling, Capability::StructuredOutput]
            .into_iter()
            .collect()
    }
    async fn chat(&self, _model: &str, req: &ChatRequest) -> Result<ChatResponse, GatewayError> {
        self.tick()?;
        Ok((self.chat_fn)(req))
    }
    async fn complete(&self, _model: &str, req: &CompletionRequest) -> Result<CompletionResponse, GatewayError> {
        self.tick()?;
        let prompt: String = req.prompt.iter().map(|s| s.text.as_str()).collect::<Vec<_>>().join("\n");
        let text = format!("completion:{}", hex::encode(&Sha256::digest(prompt.as_bytes())[..8]));
        Ok(CompletionResponse { usage: Usage { input_tokens: fake_tokens(&prompt), output_tokens: fake_tokens(&text) }, text })
    }
    async fn embed(&self, _model: &str, req: &EmbeddingRequest) -> Result<EmbeddingResponse, GatewayError> {
        self.tick()?;
        let vectors = req
            .inputs
            .iter()
            .map(|s| Sha256::digest(s.text.as_bytes()).iter().take(8).map(|b| f32::from(*b) / 255.0).collect())
            .collect();
        let input_tokens = req.inputs.iter().map(|s| fake_tokens(&s.text)).sum();
        Ok(EmbeddingResponse { vectors, usage: Usage { input_tokens, output_tokens: 0 } })
    }
}
