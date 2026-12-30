//! Agent tool contracts (M5). An agent may call a tool only when `axiom-authorization` allows
//! (`verb`, `tool:<name>`) for the agent AND for the human it acts for, within the agent's
//! registry profile. The model is never an input to that decision (ADR-004).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::authz::{AuthzAction, Classification, Verb};

/// What a tool can do, coarsest first. Anything above `read` is mutating.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ToolCapability {
    /// Reads data the caller may see.
    Read,
    /// Proposes a change for human approval; changes nothing itself.
    Propose,
    /// Changes data inside Axiom.
    Write,
    /// Acts on an external system (connector write-back, workflow step).
    Execute,
    /// Administrative change (policy, configuration).
    Admin,
}

impl ToolCapability {
    pub fn is_mutating(self) -> bool {
        self != ToolCapability::Read
    }
}

/// A tool exposed to agents (MCP or internal).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct AgentTool {
    /// `^[a-z][a-z0-9_]*$`; the authorization resource type is `tool:<name>`.
    pub name: String,
    /// Semver of the tool contract.
    pub version: String,
    pub description: String,
    pub capability: ToolCapability,
    /// Verb checked against `tool:<name>`.
    pub verb: Verb,
    /// Highest classification of data the tool may return or touch.
    pub max_classification: Classification,
    /// Mutating tools default to requiring a recorded human approval.
    #[serde(default)]
    pub requires_approval: bool,
    /// JSON Schema of the input.
    pub input_schema: serde_json::Value,
    /// JSON Schema of the output.
    pub output_schema: serde_json::Value,
}

impl AgentTool {
    /// Resource type the authorization engine checks for this tool.
    pub fn authz_resource_type(&self) -> String {
        format!("tool:{}", self.name)
    }

    pub fn authz_action(&self) -> AuthzAction {
        AuthzAction { verb: self.verb, resource_type: self.authz_resource_type() }
    }
}
