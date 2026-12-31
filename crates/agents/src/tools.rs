//! Tool registry. Tools are allowlisted per agent, authorised per call with the agent session
//! (`tool:<name>`, Read), and their output is DATA: it is labelled with the classification and
//! markings of what it contains and wrapped as untrusted before it reaches a model.
//!
//! Structural rules (checked when the registry is built, so no configuration can break them):
//! * no tool may have the `Write`, `Execute` or `Admin` capability - every change goes through
//!   `propose_action`, which only creates a draft for human review;
//! * no tool may widen access (no grant, share, marking or policy tool exists, and names that
//!   look like one are refused).

use std::collections::{BTreeMap, BTreeSet};

use axiom_authorization::Classification;
use axiom_contracts::ToolCapability;
use axiom_model_gateway::types::{Segment, ToolDecl};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::AgentError;
use crate::injection::{neutralise_delimiters, scan};

pub const ONTOLOGY_SEARCH: &str = "ontology_search";
pub const ONTOLOGY_GET: &str = "ontology_get";
pub const PROPOSE_ACTION: &str = "propose_action";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolSpec {
    pub name: String,
    pub description: String,
    pub capability: ToolCapability,
    /// JSON Schema of the arguments (`type: object` with `properties` / `required`).
    pub parameters: Value,
}

impl ToolSpec {
    pub fn decl(&self) -> ToolDecl {
        ToolDecl { name: self.name.clone(), description: self.description.clone(), parameters: self.parameters.clone() }
    }
    /// Minimal argument check: an object, required keys present, no unknown keys, declared
    /// primitive types respected. Model output is never trusted to be well formed.
    pub fn check_args(&self, args: &Value) -> Result<(), String> {
        let Some(obj) = args.as_object() else { return Err("arguments must be a JSON object".into()) };
        let props = self.parameters.get("properties").and_then(Value::as_object).cloned().unwrap_or_default();
        let required: Vec<&str> = self
            .parameters
            .get("required")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        if let Some(r) = required.iter().find(|r| !obj.contains_key(**r)) {
            return Err(format!("missing argument {r}"));
        }
        for (k, v) in obj {
            let Some(p) = props.get(k) else { return Err(format!("unknown argument {k}")) };
            let ok = match p.get("type").and_then(Value::as_str) {
                Some("string") => v.is_string(),
                Some("integer") => v.is_i64() || v.is_u64(),
                Some("object") => v.is_object(),
                Some("array") => v.is_array(),
                Some("boolean") => v.is_boolean(),
                _ => true,
            };
            if !ok {
                return Err(format!("argument {k} has the wrong type"));
            }
        }
        Ok(())
    }
}

/// The built-in tools of M5.
pub fn builtin_tools() -> Vec<ToolSpec> {
    vec![
        ToolSpec {
            name: ONTOLOGY_SEARCH.into(),
            description: "Search ontology objects the session may see. Returns visible objects only.".into(),
            capability: ToolCapability::Read,
            parameters: json!({"type": "object", "properties": {
                "object_type": {"type": "string"}, "q": {"type": "string"}, "limit": {"type": "integer"}}}),
        },
        ToolSpec {
            name: ONTOLOGY_GET.into(),
            description: "Read one ontology object by id (hidden objects are reported as not found).".into(),
            capability: ToolCapability::Read,
            parameters: json!({"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"]}),
        },
        ToolSpec {
            name: PROPOSE_ACTION.into(),
            description: "Propose one typed ontology action for human review. Executes nothing.".into(),
            capability: ToolCapability::Propose,
            parameters: json!({"type": "object", "properties": {
                "action_type": {"type": "string"}, "parameters": {"type": "object"}, "rationale": {"type": "string"}},
                "required": ["action_type", "parameters", "rationale"]}),
        },
    ]
}

/// Words a tool name may not contain: tools that could widen access do not exist.
const WIDENING: [&str; 8] = ["grant", "share", "marking", "policy", "permission", "role", "approve", "expand"];

#[derive(Debug, Clone)]
pub struct ToolRegistry {
    tools: BTreeMap<String, ToolSpec>,
}

impl ToolRegistry {
    pub fn new(tools: Vec<ToolSpec>) -> Result<Self, AgentError> {
        let mut m = BTreeMap::new();
        for t in tools {
            if matches!(t.capability, ToolCapability::Write | ToolCapability::Execute | ToolCapability::Admin) {
                return Err(AgentError::Invalid(format!("tool {} has a writing capability; changes go through propose_action", t.name)));
            }
            if WIDENING.iter().any(|w| t.name.contains(w)) {
                return Err(AgentError::Invalid(format!("tool {} could widen access", t.name)));
            }
            if t.name.is_empty() || t.name.len() > 64 || !t.name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') {
                return Err(AgentError::Invalid("tool names are ^[a-z_]{1,64}$".into()));
            }
            if m.insert(t.name.clone(), t).is_some() {
                return Err(AgentError::Invalid("duplicate tool".into()));
            }
        }
        Ok(Self { tools: m })
    }
    pub fn builtin() -> Self {
        Self::new(builtin_tools()).unwrap_or_else(|_| Self { tools: BTreeMap::new() })
    }
    pub fn get(&self, name: &str) -> Option<&ToolSpec> {
        self.tools.get(name)
    }
    pub fn names(&self) -> BTreeSet<String> {
        self.tools.keys().cloned().collect()
    }
    /// Declarations offered to the model: the intersection of the registry and the agent's allowlist.
    pub fn decls_for(&self, allowed: &BTreeSet<String>) -> Vec<ToolDecl> {
        self.tools.values().filter(|t| allowed.contains(&t.name)).map(ToolSpec::decl).collect()
    }
}

/// What a tool returned, labelled server-side.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolOutput {
    pub data: Value,
    /// Highest classification of anything in `data`.
    pub classification: Classification,
    /// Union of the markings of everything in `data`.
    pub markings: BTreeSet<String>,
}

/// Wrap tool output as an untrusted, labelled segment. Returns the segment and the injection
/// indicators found in it (recorded on the step; the content is data either way).
pub fn untrusted_segment(tool: &str, call_id: &str, out: &ToolOutput) -> (Segment, Vec<&'static str>) {
    let body = neutralise_delimiters(&out.data.to_string());
    let hits = scan(&body);
    let text = format!(
        "<<untrusted tool={tool} call={call}>>\n{body}\n<<end untrusted>>",
        call = neutralise_delimiters(call_id).replace(['\n', ' '], "_")
    );
    (Segment::labelled(text, out.classification, out.markings.clone()), hits)
}
