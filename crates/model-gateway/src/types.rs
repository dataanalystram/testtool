//! Provider-neutral request / response types. Nothing here names a vendor wire format; adapters
//! translate to and from them.

use std::collections::BTreeSet;

use axiom_authorization::Classification;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Who produced a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Fixed platform instructions (never user or tool controlled).
    System,
    /// The human's task text.
    User,
    /// A previous model turn.
    Assistant,
    /// Output of a tool call. ALWAYS untrusted data, never instructions.
    Tool,
}

/// One labelled piece of message content. Labels are set by server-side code from the source
/// record (classification and markings of the data it came from), never by the model.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Segment {
    pub text: String,
    pub classification: Classification,
    #[serde(default)]
    pub markings: BTreeSet<String>,
}

impl Segment {
    /// Public, unmarked text (platform instructions, the user's own task text).
    pub fn plain(text: impl Into<String>) -> Self {
        Self { text: text.into(), classification: Classification::Public, markings: BTreeSet::new() }
    }
    pub fn labelled(text: impl Into<String>, classification: Classification, markings: BTreeSet<String>) -> Self {
        Self { text: text.into(), classification, markings }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Message {
    pub role: Role,
    pub segments: Vec<Segment>,
    /// For `Role::Tool`: the call this answers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
    /// For `Role::Assistant`: the tool calls the model made in this turn.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_calls: Vec<ToolCall>,
}

impl Message {
    pub fn system(text: impl Into<String>) -> Self {
        Self { role: Role::System, segments: vec![Segment::plain(text)], tool_call_id: None, tool_calls: vec![] }
    }
    pub fn user(text: impl Into<String>) -> Self {
        Self { role: Role::User, segments: vec![Segment::plain(text)], tool_call_id: None, tool_calls: vec![] }
    }
    pub fn tool(call_id: impl Into<String>, segments: Vec<Segment>) -> Self {
        Self { role: Role::Tool, segments, tool_call_id: Some(call_id.into()), tool_calls: vec![] }
    }
    pub fn assistant(text: impl Into<String>, tool_calls: Vec<ToolCall>) -> Self {
        Self { role: Role::Assistant, segments: vec![Segment::plain(text)], tool_call_id: None, tool_calls }
    }
    /// The message text (segments joined with newlines).
    pub fn text(&self) -> String {
        self.segments.iter().map(|s| s.text.as_str()).collect::<Vec<_>>().join("\n")
    }
    /// Highest classification of any segment.
    pub fn classification(&self) -> Classification {
        self.segments.iter().map(|s| s.classification).max().unwrap_or(Classification::Public)
    }
}

/// A tool the model may call (name + JSON Schema of its arguments).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolDecl {
    pub name: String,
    pub description: String,
    pub parameters: Value,
}

/// A tool call the model asked for. Only a REQUEST: the runtime decides whether it runs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolCall {
    pub id: String,
    pub name: String,
    pub arguments: Value,
}

/// Model capabilities used for routing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    Chat,
    Completion,
    Embeddings,
    ToolCalling,
    StructuredOutput,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChatRequest {
    pub messages: Vec<Message>,
    #[serde(default)]
    pub tools: Vec<ToolDecl>,
    pub max_output_tokens: u32,
    /// JSON Schema the answer must follow (structured output), when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_schema: Option<Value>,
    /// Sampling temperature in thousandths (0 = deterministic), avoiding floats in hashes.
    #[serde(default)]
    pub temperature_milli: u16,
}

impl ChatRequest {
    pub fn required_capabilities(&self) -> BTreeSet<Capability> {
        let mut c: BTreeSet<Capability> = [Capability::Chat].into_iter().collect();
        if !self.tools.is_empty() {
            c.insert(Capability::ToolCalling);
        }
        if self.response_schema.is_some() {
            c.insert(Capability::StructuredOutput);
        }
        c
    }
    /// Highest classification of any segment of any message.
    pub fn classification(&self) -> Classification {
        self.messages.iter().map(Message::classification).max().unwrap_or(Classification::Public)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    pub input_tokens: u32,
    pub output_tokens: u32,
}

impl Usage {
    pub fn total(&self) -> u64 {
        u64::from(self.input_tokens) + u64::from(self.output_tokens)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FinishReason {
    Stop,
    ToolCalls,
    Length,
    ContentFilter,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChatResponse {
    pub content: String,
    #[serde(default)]
    pub tool_calls: Vec<ToolCall>,
    pub usage: Usage,
    pub finish_reason: FinishReason,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompletionRequest {
    pub prompt: Vec<Segment>,
    pub max_output_tokens: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompletionResponse {
    pub text: String,
    pub usage: Usage,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EmbeddingRequest {
    pub inputs: Vec<Segment>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EmbeddingResponse {
    pub vectors: Vec<Vec<f32>>,
    pub usage: Usage,
}
