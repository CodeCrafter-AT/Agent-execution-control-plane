use crate::auth::AgentIdentity;
use crate::config::{ProfileTier, ResourceLimitsConfig, ResourceProfileSpec};
use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use thiserror::Error;
use uuid::Uuid;

/// Environment variables blocked unconditionally during request validation to prevent
/// dynamic-linker or shell-startup injection inside sandboxed workloads.
const BLOCKED_ENV_VARS: &[&str] = &[
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "BASH_ENV",
    "ENV",
    "CDPATH",
    "IFS",
];

/// Default working directory used when the caller omits `working_dir`.
const DEFAULT_WORKING_DIR: &str = "/workspace";

/// Strongly typed execution identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ExecutionId(pub Uuid);

impl ExecutionId {
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }
}

impl Default for ExecutionId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for ExecutionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Validated agent identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AgentId(String);

impl AgentId {
    pub fn new(raw: impl Into<String>) -> Result<Self, String> {
        let s = raw.into();
        if s.is_empty() || s.len() > 64 {
            return Err("agent_id must be between 1 and 64 characters".to_string());
        }
        if !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err("agent_id contains invalid characters".to_string());
        }
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AgentId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Execution lifecycle states matching the control-plane state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ExecutionState {
    Received,
    Validating,
    Authorized,
    Starting,
    Running,
    Completed,
    Rejected,
    Failed,
    TimedOut,
    Cancelled,
    CleanupFailed,
}

/// Caller-requested resource profile.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(untagged)]
pub enum RequestedResourceProfile {
    Named(ProfileTier),
    Custom(ResourceProfileSpec),
}

/// Caller-requested filesystem mount inside an authorized workspace.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RequestedMount {
    #[serde(default)]
    pub host_path: Option<String>,
    pub container_path: String,
    #[serde(default)]
    pub read_write: bool,
}

/// Untrusted execution request payload submitted over HTTP or MCP.
/// Rejects unknown fields to prevent silent parameter smuggling.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionRequest {
    pub executable: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub working_dir: Option<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub resource_profile: Option<RequestedResourceProfile>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub requested_permissions: Vec<String>,
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default)]
    pub network_requested: bool,
    #[serde(default)]
    pub mounts: Vec<RequestedMount>,
    #[serde(default)]
    pub approval_id: Option<String>,
}

/// Structurally validated, normalized execution request ready for policy evaluation.
#[derive(Debug, Clone, Serialize)]
pub struct ValidatedExecutionRequest {
    pub request_id: Uuid,
    pub agent_id: AgentId,
    pub executable: String,
    pub args: Vec<String>,
    pub working_dir: String,
    pub env_keys: Vec<String>,
    #[serde(skip_serializing)]
    pub env: BTreeMap<String, String>,
    pub effective_limits: ResourceProfileSpec,
    pub effective_timeout_ms: u64,
    pub requested_permissions: Vec<String>,
    pub image: Option<String>,
    pub network_requested: bool,
    pub requested_mounts: Vec<RequestedMount>,
    #[serde(skip_serializing)]
    pub approval_id: Option<String>,
    pub received_at: DateTime<Utc>,
}

/// Structured validation failure context.
#[derive(Debug, Clone, Serialize)]
pub struct ValidationFailure {
    pub field: &'static str,
    pub code: &'static str,
    pub message: String,
}

/// Control-plane error domain mapped cleanly to HTTP responses without leaking internals.
#[derive(Debug, Error)]
pub enum ControlPlaneError {
    #[error("authentication required: {0}")]
    Unauthorized(&'static str),
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("request validation failed on '{field}': {message}")]
    Validation {
        field: &'static str,
        code: &'static str,
        message: String,
    },
    #[error("request payload exceeds maximum allowed size")]
    PayloadTooLarge(&'static str),
    #[error("resource not found: {0}")]
    NotFound(String),
    #[error("capability not implemented: {0}")]
    NotImplemented(&'static str),
    #[error("internal control-plane error")]
    Internal(&'static str),
}

impl ControlPlaneError {
    pub fn validation(field: &'static str, code: &'static str, message: impl Into<String>) -> Self {
        Self::Validation {
            field,
            code,
            message: message.into(),
        }
    }
}

#[derive(Serialize)]
struct ErrorEnvelope<'a> {
    error: ErrorBody<'a>,
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    code: &'a str,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    field: Option<&'a str>,
}

impl IntoResponse for ControlPlaneError {
    fn into_response(self) -> Response {
        let (status, code, field, message) = match &self {
            Self::Unauthorized(msg) => (
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                None,
                (*msg).to_string(),
            ),
            Self::Forbidden(msg) => (StatusCode::FORBIDDEN, "forbidden", None, msg.clone()),
            Self::Validation {
                field,
                code,
                message,
            } => (
                StatusCode::BAD_REQUEST,
                *code,
                Some(*field),
                message.clone(),
            ),
            Self::PayloadTooLarge(msg) => (
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload_too_large",
                Some("body"),
                (*msg).to_string(),
            ),
            Self::NotFound(msg) => (StatusCode::NOT_FOUND, "not_found", None, msg.clone()),
            Self::NotImplemented(msg) => (
                StatusCode::NOT_IMPLEMENTED,
                "not_implemented",
                None,
                (*msg).to_string(),
            ),
            Self::Internal(msg) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                None,
                (*msg).to_string(),
            ),
        };

        let body = ErrorEnvelope {
            error: ErrorBody {
                code,
                message,
                field,
            },
        };
        (status, Json(body)).into_response()
    }
}

impl ExecutionRequest {
    /// Validate and normalize an untrusted `ExecutionRequest` against configured limits
    /// and the authenticated agent's profile ceiling.
    pub fn validate(
        self,
        request_id: Uuid,
        agent: &AgentIdentity,
        limits: &ResourceLimitsConfig,
    ) -> Result<ValidatedExecutionRequest, ControlPlaneError> {
        let executable = validate_posix_abs_path(&self.executable, "executable", 512)?;

        if self.args.len() > limits.max_args {
            return Err(ControlPlaneError::validation(
                "args",
                "too_many_args",
                format!(
                    "argument count {} exceeds limit {}",
                    self.args.len(),
                    limits.max_args
                ),
            ));
        }

        let mut normalized_args = Vec::with_capacity(self.args.len());
        for arg in self.args {
            if arg.len() > limits.max_arg_bytes {
                return Err(ControlPlaneError::validation(
                    "args",
                    "arg_too_large",
                    format!("argument exceeds maximum {} bytes", limits.max_arg_bytes),
                ));
            }
            if arg.bytes().any(|b| b == 0) {
                return Err(ControlPlaneError::validation(
                    "args",
                    "null_byte_in_arg",
                    "argument must not contain NUL bytes",
                ));
            }
            normalized_args.push(arg);
        }

        let working_dir = match self.working_dir {
            Some(dir) => validate_posix_abs_path(&dir, "working_dir", 1024)?,
            None => DEFAULT_WORKING_DIR.to_string(),
        };

        if self.env.len() > limits.max_env_vars {
            return Err(ControlPlaneError::validation(
                "env",
                "too_many_env_vars",
                format!(
                    "env count {} exceeds limit {}",
                    self.env.len(),
                    limits.max_env_vars
                ),
            ));
        }

        let mut validated_env = BTreeMap::new();
        for (key, value) in self.env {
            validate_env_key(&key)?;
            if value.len() > limits.max_env_value_bytes {
                return Err(ControlPlaneError::validation(
                    "env",
                    "env_value_too_large",
                    format!(
                        "env value for '{key}' exceeds maximum {} bytes",
                        limits.max_env_value_bytes
                    ),
                ));
            }
            if value.bytes().any(|b| b == 0) {
                return Err(ControlPlaneError::validation(
                    "env",
                    "null_byte_in_env",
                    format!("env value for '{key}' must not contain NUL bytes"),
                ));
            }
            validated_env.insert(key, value);
        }

        let effective_timeout_ms = match self.timeout_ms {
            Some(0) => {
                return Err(ControlPlaneError::validation(
                    "timeout_ms",
                    "invalid_timeout",
                    "timeout_ms must be greater than 0",
                ));
            }
            Some(ms) if ms > limits.max_timeout_ms => {
                return Err(ControlPlaneError::validation(
                    "timeout_ms",
                    "timeout_exceeds_limit",
                    format!(
                        "requested timeout_ms ({ms}) exceeds maximum allowed ({})",
                        limits.max_timeout_ms
                    ),
                ));
            }
            Some(ms) => ms,
            None => limits.default_timeout_ms,
        };

        let effective_limits = resolve_resource_limits(self.resource_profile, agent, limits)?;

        let mut permissions_dedup = BTreeSet::new();
        for perm in self.requested_permissions {
            if perm.is_empty()
                || perm.len() > 64
                || !perm.bytes().all(|b| {
                    b.is_ascii_lowercase()
                        || b.is_ascii_digit()
                        || b == b'_'
                        || b == b'-'
                        || b == b':'
                })
            {
                return Err(ControlPlaneError::validation(
                    "requested_permissions",
                    "invalid_permission_name",
                    format!("invalid permission identifier '{perm}'"),
                ));
            }
            permissions_dedup.insert(perm);
        }

        let env_keys = validated_env.keys().cloned().collect();

        if self.mounts.len() > 8 {
            return Err(ControlPlaneError::validation(
                "mounts",
                "too_many_mounts",
                "requested mount count exceeds maximum of 8",
            ));
        }
        for mount in &self.mounts {
            validate_posix_abs_path(&mount.container_path, "mounts.container_path", 1024)?;
            if let Some(hp) = &mount.host_path
                && (hp.is_empty()
                    || hp.len() > 1024
                    || hp.bytes().any(|b| b == 0 || b.is_ascii_control()))
            {
                return Err(ControlPlaneError::validation(
                    "mounts.host_path",
                    "invalid_host_path",
                    "mount host_path is empty, too long, or contains control characters",
                ));
            }
        }

        if let Some(img) = &self.image
            && (img.is_empty()
                || img.len() > 256
                || img.bytes().any(|b| b == 0 || b.is_ascii_whitespace()))
        {
            return Err(ControlPlaneError::validation(
                "image",
                "invalid_image_ref",
                "image reference must be non-empty and contain no whitespace or NUL bytes",
            ));
        }

        Ok(ValidatedExecutionRequest {
            request_id,
            agent_id: agent.id.clone(),
            executable,
            args: normalized_args,
            working_dir,
            env_keys,
            env: validated_env,
            effective_limits,
            effective_timeout_ms,
            requested_permissions: permissions_dedup.into_iter().collect(),
            image: self.image,
            network_requested: self.network_requested,
            requested_mounts: self.mounts,
            approval_id: self.approval_id,
            received_at: Utc::now(),
        })
    }
}

fn resolve_resource_limits(
    requested: Option<RequestedResourceProfile>,
    agent: &AgentIdentity,
    limits: &ResourceLimitsConfig,
) -> Result<ResourceProfileSpec, ControlPlaneError> {
    let agent_ceiling = match agent.max_profile {
        ProfileTier::Default => limits.default_profile,
        ProfileTier::Max => limits.max_profile,
    };

    match requested {
        None | Some(RequestedResourceProfile::Named(ProfileTier::Default)) => {
            Ok(limits.default_profile)
        }
        Some(RequestedResourceProfile::Named(ProfileTier::Max)) => {
            if !limits.max_profile.fits_within(&agent_ceiling) {
                return Err(ControlPlaneError::Forbidden(format!(
                    "agent '{}' is capped at '{:?}' resource profile",
                    agent.id, agent.max_profile
                )));
            }
            Ok(limits.max_profile)
        }
        Some(RequestedResourceProfile::Custom(custom)) => {
            if custom.cpu_millicores == 0
                || custom.memory_mb == 0
                || custom.pids_limit == 0
                || custom.tmpfs_mb == 0
            {
                return Err(ControlPlaneError::validation(
                    "resource_profile",
                    "invalid_resource_profile",
                    "all custom resource_profile fields must be > 0",
                ));
            }
            if !custom.fits_within(&limits.max_profile) {
                return Err(ControlPlaneError::validation(
                    "resource_profile",
                    "resource_limit_exceeded",
                    "requested resource_profile exceeds control-plane maximum limits",
                ));
            }
            if !custom.fits_within(&agent_ceiling) {
                return Err(ControlPlaneError::Forbidden(format!(
                    "requested resource_profile exceeds agent '{}' ceiling",
                    agent.id
                )));
            }
            Ok(custom)
        }
    }
}

fn validate_posix_abs_path(
    raw: &str,
    field: &'static str,
    max_len: usize,
) -> Result<String, ControlPlaneError> {
    if raw.is_empty() || raw.len() > max_len {
        return Err(ControlPlaneError::validation(
            field,
            "invalid_path_length",
            format!("{field} must be between 1 and {max_len} bytes"),
        ));
    }
    if raw.bytes().any(|b| b == 0 || b.is_ascii_control()) {
        return Err(ControlPlaneError::validation(
            field,
            "control_char_in_path",
            format!("{field} must not contain NUL or control characters"),
        ));
    }
    if !raw.starts_with('/') {
        return Err(ControlPlaneError::validation(
            field,
            "relative_path_disallowed",
            format!("{field} must be an absolute path starting with '/'"),
        ));
    }

    let mut normalized_parts = Vec::new();
    for segment in raw.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            return Err(ControlPlaneError::validation(
                field,
                "path_traversal_disallowed",
                format!("{field} must not contain '..' traversal segments"),
            ));
        }
        normalized_parts.push(segment);
    }

    if normalized_parts.is_empty() {
        return Err(ControlPlaneError::validation(
            field,
            "root_path_disallowed",
            format!("{field} cannot resolve to '/'"),
        ));
    }

    Ok(format!("/{}", normalized_parts.join("/")))
}

fn validate_env_key(key: &str) -> Result<(), ControlPlaneError> {
    if key.is_empty() || key.len() > 128 {
        return Err(ControlPlaneError::validation(
            "env",
            "invalid_env_key",
            "environment variable names must be 1..=128 characters",
        ));
    }
    let mut bytes = key.bytes();
    let first = bytes.next().unwrap_or_default();
    if !(first.is_ascii_alphabetic() || first == b'_')
        || !bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(ControlPlaneError::validation(
            "env",
            "invalid_env_key",
            format!("invalid environment variable name '{key}'"),
        ));
    }
    let upper = key.to_ascii_uppercase();
    if BLOCKED_ENV_VARS.contains(&upper.as_str()) {
        return Err(ControlPlaneError::validation(
            "env",
            "blocked_env_key",
            format!("environment variable '{key}' is blocked by control-plane security rules"),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ResourceProfileSpec;

    fn test_limits() -> ResourceLimitsConfig {
        ResourceLimitsConfig {
            default_timeout_ms: 5000,
            max_timeout_ms: 30000,
            max_args: 4,
            max_arg_bytes: 64,
            max_env_vars: 4,
            max_env_value_bytes: 64,
            max_output_bytes: 4096,
            max_concurrent_executions: 2,
            default_profile: ResourceProfileSpec {
                cpu_millicores: 500,
                memory_mb: 256,
                pids_limit: 32,
                tmpfs_mb: 32,
            },
            max_profile: ResourceProfileSpec {
                cpu_millicores: 2000,
                memory_mb: 1024,
                pids_limit: 128,
                tmpfs_mb: 128,
            },
        }
    }

    fn test_agent(max_profile: ProfileTier) -> AgentIdentity {
        AgentIdentity {
            id: AgentId::new("agent-test").unwrap(),
            display_name: "Test".to_string(),
            max_profile,
            allowed_permissions: vec!["read_workspace".to_string()],
        }
    }

    #[test]
    fn validates_and_normalizes_valid_request() {
        let req = ExecutionRequest {
            executable: "/usr//bin/./ls".to_string(),
            args: vec!["-la".to_string()],
            working_dir: Some("/workspace/sub/".to_string()),
            env: BTreeMap::from([("LANG".to_string(), "C.UTF-8".to_string())]),
            resource_profile: None,
            timeout_ms: Some(2500),
            requested_permissions: vec!["read_workspace".to_string(), "read_workspace".to_string()],
            image: None,
            network_requested: false,
            mounts: vec![],
            approval_id: None,
        };

        let validated = req
            .validate(
                Uuid::new_v4(),
                &test_agent(ProfileTier::Default),
                &test_limits(),
            )
            .expect("valid request");
        assert_eq!(validated.executable, "/usr/bin/ls");
        assert_eq!(validated.working_dir, "/workspace/sub");
        assert_eq!(validated.effective_timeout_ms, 2500);
        assert_eq!(validated.requested_permissions, vec!["read_workspace"]);
    }

    #[test]
    fn rejects_relative_executable_and_traversal() {
        let rel = ExecutionRequest {
            executable: "bin/sh".to_string(),
            args: vec![],
            working_dir: None,
            env: BTreeMap::new(),
            resource_profile: None,
            timeout_ms: None,
            requested_permissions: vec![],
            image: None,
            network_requested: false,
            mounts: vec![],
            approval_id: None,
        };
        assert!(
            rel.validate(
                Uuid::new_v4(),
                &test_agent(ProfileTier::Default),
                &test_limits()
            )
            .is_err()
        );

        let trav = ExecutionRequest {
            executable: "/usr/bin/ls".to_string(),
            args: vec![],
            working_dir: Some("/workspace/../etc".to_string()),
            env: BTreeMap::new(),
            resource_profile: None,
            timeout_ms: None,
            requested_permissions: vec![],
            image: None,
            network_requested: false,
            mounts: vec![],
            approval_id: None,
        };
        assert!(
            trav.validate(
                Uuid::new_v4(),
                &test_agent(ProfileTier::Default),
                &test_limits()
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_blocked_env_vars_and_limit_escalation() {
        let ld = ExecutionRequest {
            executable: "/usr/bin/env".to_string(),
            args: vec![],
            working_dir: None,
            env: BTreeMap::from([("ld_preload".to_string(), "/tmp/evil.so".to_string())]),
            resource_profile: None,
            timeout_ms: None,
            requested_permissions: vec![],
            image: None,
            network_requested: false,
            mounts: vec![],
            approval_id: None,
        };
        assert!(
            ld.validate(
                Uuid::new_v4(),
                &test_agent(ProfileTier::Default),
                &test_limits()
            )
            .is_err()
        );

        let timeout_escalate = ExecutionRequest {
            executable: "/usr/bin/ls".to_string(),
            args: vec![],
            working_dir: None,
            env: BTreeMap::new(),
            resource_profile: None,
            timeout_ms: Some(999_999),
            requested_permissions: vec![],
            image: None,
            network_requested: false,
            mounts: vec![],
            approval_id: None,
        };
        assert!(
            timeout_escalate
                .validate(
                    Uuid::new_v4(),
                    &test_agent(ProfileTier::Max),
                    &test_limits()
                )
                .is_err()
        );

        let profile_escalate = ExecutionRequest {
            executable: "/usr/bin/ls".to_string(),
            args: vec![],
            working_dir: None,
            env: BTreeMap::new(),
            resource_profile: Some(RequestedResourceProfile::Named(ProfileTier::Max)),
            timeout_ms: None,
            requested_permissions: vec![],
            image: None,
            network_requested: false,
            mounts: vec![],
            approval_id: None,
        };
        let err = profile_escalate
            .validate(
                Uuid::new_v4(),
                &test_agent(ProfileTier::Default),
                &test_limits(),
            )
            .unwrap_err();
        assert!(matches!(err, ControlPlaneError::Forbidden(_)));
    }
}
