use crate::auth::AgentIdentity;
use crate::config::ResourceProfileSpec;
use crate::control_plane::ControlPlaneService;
use crate::domain::{
    ControlPlaneError, ExecutionId, ExecutionRequest, ExecutionState, RequestedMount,
    RequestedResourceProfile,
};
use crate::policy::PolicyVerdict;
use axum::http::request::Parts;
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, Extensions, Implementation, ServerCapabilities, ServerConfig};
use rmcp::{ErrorData as McpError, ServerHandler, tool, tool_handler, tool_router};
use schemars::JsonSchema;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::sync::Arc;
use uuid::Uuid;

#[derive(Clone)]
pub enum McpAuthMode {
    /// Authenticates each request from Axum-validated `http::request::Parts` extensions.
    HttpRequestParts,
    /// Pre-authenticated identity for local `stdio` subprocess mode.
    Fixed(AgentIdentity),
}

#[derive(Clone)]
pub struct ControlPlaneMcpServer {
    service: Arc<ControlPlaneService>,
    auth_mode: McpAuthMode,
    tool_router: ToolRouter<Self>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct McpResourceSpecInput {
    pub cpu_millicores: u32,
    pub memory_mb: u64,
    pub pids_limit: u32,
    pub tmpfs_mb: u64,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct McpMountInput {
    #[serde(default)]
    pub host_path: Option<String>,
    pub container_path: String,
    #[serde(default)]
    pub read_write: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct McpExecuteInput {
    /// Absolute POSIX path of the executable inside the sandbox (no shell wrapping).
    pub executable: String,
    /// Structured argument list passed directly to the executable.
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub working_dir: Option<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Optional profile ("default" | "max") or explicit resource limits object.
    #[serde(default)]
    pub resource_profile: Option<serde_json::Value>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub requested_permissions: Vec<String>,
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default)]
    pub network_requested: bool,
    #[serde(default)]
    pub mounts: Vec<McpMountInput>,
    #[serde(default)]
    pub approval_id: Option<String>,
    /// Wait for completion (default true) or return immediately after scheduling.
    #[serde(default = "default_wait_true")]
    pub wait: bool,
}

const fn default_wait_true() -> bool {
    true
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct McpValidatePolicyInput {
    pub executable: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub working_dir: Option<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub resource_profile: Option<serde_json::Value>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub requested_permissions: Vec<String>,
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default)]
    pub network_requested: bool,
    #[serde(default)]
    pub mounts: Vec<McpMountInput>,
    #[serde(default)]
    pub approval_id: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct McpExecutionIdInput {
    pub execution_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct McpListHistoryInput {
    #[serde(default = "default_history_limit")]
    pub limit: usize,
}

const fn default_history_limit() -> usize {
    25
}

impl ControlPlaneMcpServer {
    pub fn new(service: Arc<ControlPlaneService>, auth_mode: McpAuthMode) -> Self {
        Self {
            service,
            auth_mode,
            tool_router: Self::tool_router(),
        }
    }

    fn resolve_identity(&self, extensions: &Extensions) -> Result<AgentIdentity, McpError> {
        match &self.auth_mode {
            McpAuthMode::Fixed(identity) => Ok(identity.clone()),
            McpAuthMode::HttpRequestParts => {
                let parts = extensions.get::<Parts>().ok_or_else(|| {
                    McpError::invalid_request(
                        "missing HTTP request context for authentication",
                        None,
                    )
                })?;
                parts
                    .extensions
                    .get::<AgentIdentity>()
                    .cloned()
                    .ok_or_else(|| McpError::invalid_request("unauthenticated MCP request", None))
            }
        }
    }

    fn extract_request_id(extensions: &Extensions) -> Uuid {
        extensions
            .get::<Parts>()
            .and_then(|p| p.headers.get("x-request-id"))
            .and_then(|v| v.to_str().ok())
            .and_then(|s| Uuid::parse_str(s).ok())
            .unwrap_or_else(Uuid::new_v4)
    }
}

#[tool_router]
impl ControlPlaneMcpServer {
    #[tool(
        name = "execute_command",
        description = "Execute a policy-approved command inside an isolated sandbox container."
    )]
    async fn execute_command(
        &self,
        extensions: Extensions,
        Parameters(input): Parameters<McpExecuteInput>,
    ) -> Result<CallToolResult, McpError> {
        let identity = self.resolve_identity(&extensions)?;
        let request_id = Self::extract_request_id(&extensions);
        let wait = input.wait;
        let raw_req = build_execution_request(
            input.executable,
            input.args,
            input.working_dir,
            input.env,
            input.resource_profile,
            input.timeout_ms,
            input.requested_permissions,
            input.image,
            input.network_requested,
            input.mounts,
            input.approval_id,
        )?;

        let record = self
            .service
            .submit_execution(request_id, &identity, raw_req, wait)
            .await
            .map_err(map_cp_error)?;

        let val = serde_json::to_value(&record)
            .map_err(|e| McpError::internal_error(e.to_string(), None))?;

        match record.state {
            ExecutionState::Rejected | ExecutionState::CleanupFailed => {
                Ok(CallToolResult::structured_error(val))
            }
            _ => Ok(CallToolResult::structured(val)),
        }
    }

    #[tool(
        name = "inspect_execution",
        description = "Inspect the lifecycle state, policy verdict, output, and cleanup status of an execution."
    )]
    async fn inspect_execution(
        &self,
        extensions: Extensions,
        Parameters(input): Parameters<McpExecutionIdInput>,
    ) -> Result<CallToolResult, McpError> {
        let identity = self.resolve_identity(&extensions)?;
        let uuid = Uuid::parse_str(&input.execution_id)
            .map_err(|_| McpError::invalid_params("invalid execution_id UUID", None))?;
        let record = self
            .service
            .inspect_execution(&identity, ExecutionId(uuid))
            .await
            .map_err(map_cp_error)?;
        let val = serde_json::to_value(&record)
            .map_err(|e| McpError::internal_error(e.to_string(), None))?;
        Ok(CallToolResult::structured(val))
    }

    #[tool(
        name = "cancel_execution",
        description = "Cancel an in-flight sandbox execution owned by the authenticated agent."
    )]
    async fn cancel_execution(
        &self,
        extensions: Extensions,
        Parameters(input): Parameters<McpExecutionIdInput>,
    ) -> Result<CallToolResult, McpError> {
        let identity = self.resolve_identity(&extensions)?;
        let uuid = Uuid::parse_str(&input.execution_id)
            .map_err(|_| McpError::invalid_params("invalid execution_id UUID", None))?;
        let record = self
            .service
            .cancel_execution(&identity, ExecutionId(uuid))
            .await
            .map_err(map_cp_error)?;
        let val = serde_json::to_value(&record)
            .map_err(|e| McpError::internal_error(e.to_string(), None))?;
        Ok(CallToolResult::structured(val))
    }

    #[tool(
        name = "list_execution_history",
        description = "List recent execution records belonging to the authenticated agent."
    )]
    async fn list_execution_history(
        &self,
        extensions: Extensions,
        Parameters(input): Parameters<McpListHistoryInput>,
    ) -> Result<CallToolResult, McpError> {
        let identity = self.resolve_identity(&extensions)?;
        let executions = self.service.list_executions(&identity, input.limit).await;
        let val = serde_json::json!({ "executions": executions });
        Ok(CallToolResult::structured(val))
    }

    #[tool(
        name = "validate_policy",
        description = "Validate an execution request and evaluate default-deny policy without running a sandbox."
    )]
    async fn validate_policy(
        &self,
        extensions: Extensions,
        Parameters(input): Parameters<McpValidatePolicyInput>,
    ) -> Result<CallToolResult, McpError> {
        let identity = self.resolve_identity(&extensions)?;
        let request_id = Self::extract_request_id(&extensions);
        let raw_req = build_execution_request(
            input.executable,
            input.args,
            input.working_dir,
            input.env,
            input.resource_profile,
            input.timeout_ms,
            input.requested_permissions,
            input.image,
            input.network_requested,
            input.mounts,
            input.approval_id,
        )?;

        let validated = self
            .service
            .validate_request(request_id, &identity, raw_req)
            .map_err(map_cp_error)?;
        let decision = self.service.evaluate_policy(&identity, &validated);
        let val = serde_json::to_value(&decision)
            .map_err(|e| McpError::internal_error(e.to_string(), None))?;

        if decision.verdict == PolicyVerdict::Deny {
            Ok(CallToolResult::structured_error(val))
        } else {
            Ok(CallToolResult::structured(val))
        }
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for ControlPlaneMcpServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new(
                env!("CARGO_PKG_NAME"),
                env!("CARGO_PKG_VERSION"),
            ))
            .with_instructions(
                "Policy-enforced AI agent execution control plane. Every tool enforces agent authentication, structural validation, and default-deny policy.",
            )
    }
}

#[allow(clippy::too_many_arguments)]
fn build_execution_request(
    executable: String,
    args: Vec<String>,
    working_dir: Option<String>,
    env: BTreeMap<String, String>,
    resource_profile: Option<serde_json::Value>,
    timeout_ms: Option<u64>,
    requested_permissions: Vec<String>,
    image: Option<String>,
    network_requested: bool,
    mounts: Vec<McpMountInput>,
    approval_id: Option<String>,
) -> Result<ExecutionRequest, McpError> {
    let parsed_profile = match resource_profile {
        None => None,
        Some(val) => {
            if let Ok(spec) = serde_json::from_value::<McpResourceSpecInput>(val.clone()) {
                Some(RequestedResourceProfile::Custom(ResourceProfileSpec {
                    cpu_millicores: spec.cpu_millicores,
                    memory_mb: spec.memory_mb,
                    pids_limit: spec.pids_limit,
                    tmpfs_mb: spec.tmpfs_mb,
                }))
            } else {
                let tier = serde_json::from_value(val).map_err(|e| {
                    McpError::invalid_params(format!("invalid resource_profile: {e}"), None)
                })?;
                Some(RequestedResourceProfile::Named(tier))
            }
        }
    };

    Ok(ExecutionRequest {
        executable,
        args,
        working_dir,
        env,
        resource_profile: parsed_profile,
        timeout_ms,
        requested_permissions,
        image,
        network_requested,
        mounts: mounts
            .into_iter()
            .map(|m| RequestedMount {
                host_path: m.host_path,
                container_path: m.container_path,
                read_write: m.read_write,
            })
            .collect(),
        approval_id,
    })
}

fn map_cp_error(err: ControlPlaneError) -> McpError {
    match err {
        ControlPlaneError::Unauthorized(msg) => McpError::invalid_request(msg, None),
        ControlPlaneError::Forbidden(msg) => McpError::invalid_request(msg, None),
        ControlPlaneError::Validation { message, .. } => McpError::invalid_params(message, None),
        ControlPlaneError::PayloadTooLarge(msg) => McpError::invalid_params(msg, None),
        ControlPlaneError::NotFound(msg) => McpError::invalid_params(msg, None),
        ControlPlaneError::NotImplemented(msg) => McpError::internal_error(msg, None),
        ControlPlaneError::Internal(msg) => McpError::internal_error(msg, None),
    }
}
