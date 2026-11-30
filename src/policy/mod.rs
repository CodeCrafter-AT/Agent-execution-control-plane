pub mod engine;
pub mod path_guard;

use crate::config::ResourceProfileSpec;
use crate::domain::AgentId;
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::PathBuf;

pub use engine::PolicyEngine;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PolicyVerdict {
    Allow,
    Deny,
}

#[derive(Debug, Clone, Serialize)]
pub struct PolicyCheckRecord {
    pub check: &'static str,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PolicyExplanation {
    pub verdict: PolicyVerdict,
    pub rule_id: String,
    pub code: &'static str,
    pub reason: String,
    pub checks: Vec<PolicyCheckRecord>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApprovedMount {
    pub workspace_id: String,
    pub host_path: PathBuf,
    pub container_path: String,
    pub read_only: bool,
}

/// Concrete, policy-approved execution plan handed to the Execution Manager.
#[derive(Debug, Clone, Serialize)]
pub struct ApprovedExecutionPlan {
    pub agent_id: AgentId,
    pub rule_id: String,
    pub image: String,
    pub executable: String,
    pub args: Vec<String>,
    pub working_dir: String,
    #[serde(skip_serializing)]
    pub env: BTreeMap<String, String>,
    pub env_keys: Vec<String>,
    pub mounts: Vec<ApprovedMount>,
    pub network_enabled: bool,
    pub limits: ResourceProfileSpec,
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PolicyDecision {
    pub verdict: PolicyVerdict,
    pub explanation: PolicyExplanation,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan: Option<ApprovedExecutionPlan>,
}
