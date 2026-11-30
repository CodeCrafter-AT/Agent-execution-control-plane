use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use thiserror::Error;

/// Maximum allowed HTTP request body size configurable (10 MiB).
const HARD_MAX_BODY_BYTES: usize = 10 * 1024 * 1024;
/// Maximum configurable server request timeout (5 minutes).
const HARD_MAX_REQUEST_TIMEOUT_SECS: u64 = 300;
/// Maximum configurable execution deadline (1 hour).
const HARD_MAX_EXECUTION_TIMEOUT_MS: u64 = 3_600_000;

/// Startup configuration errors. Configuration fails closed when any critical
/// security parameter or limit invariant is invalid.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read configuration file {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse TOML configuration: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("invalid environment override {var}: {reason}")]
    InvalidEnvOverride { var: &'static str, reason: String },
    #[error("configuration validation failed: {0}")]
    Validation(String),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlPlaneConfig {
    pub server: ServerConfig,
    pub logging: LoggingConfig,
    pub limits: ResourceLimitsConfig,
    pub policy: PolicyConfig,
    #[serde(default)]
    pub runtime: RuntimeConfig,
    #[serde(default)]
    pub audit: AuditConfig,
    pub agents: Vec<AgentConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditConfig {
    #[serde(default = "default_audit_db_url")]
    pub database_url: String,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            database_url: default_audit_db_url(),
        }
    }
}

fn default_audit_db_url() -> String {
    "sqlite::memory:".to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum RuntimeKind {
    Docker,
    #[default]
    Unavailable,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeConfig {
    #[serde(default)]
    pub kind: RuntimeKind,
    #[serde(default = "default_docker_socket")]
    pub docker_socket: String,
    #[serde(default = "default_seccomp_path")]
    pub seccomp_profile_path: PathBuf,
    #[serde(default = "default_container_user")]
    pub container_user: String,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            kind: RuntimeKind::Unavailable,
            docker_socket: default_docker_socket(),
            seccomp_profile_path: default_seccomp_path(),
            container_user: default_container_user(),
        }
    }
}

fn default_docker_socket() -> String {
    "unix:///var/run/docker.sock".to_string()
}

fn default_seccomp_path() -> PathBuf {
    PathBuf::from("config/seccomp-default.json")
}

fn default_container_user() -> String {
    "65532:65532".to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkModePolicy {
    None,
    Restricted,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    pub default_network: NetworkModePolicy,
    pub default_image: String,
    pub allowed_images: Vec<String>,
    #[serde(default)]
    pub denied_executables: Vec<String>,
    #[serde(default)]
    pub workspaces: Vec<WorkspaceRuleConfig>,
    #[serde(default)]
    pub rules: Vec<ExecutableRuleConfig>,
    #[serde(default)]
    pub approved_approval_ids: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceRuleConfig {
    pub id: String,
    pub host_root: PathBuf,
    pub container_mount: String,
    #[serde(default = "default_true")]
    pub read_only: bool,
    #[serde(default)]
    pub allowed_agents: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutableRuleConfig {
    pub id: String,
    pub executable: String,
    #[serde(default)]
    pub allowed_agents: Vec<String>,
    #[serde(default)]
    pub required_permissions: Vec<String>,
    #[serde(default)]
    pub allow_no_args: bool,
    #[serde(default)]
    pub allowed_arg_patterns: Vec<String>,
    #[serde(default)]
    pub denied_arg_patterns: Vec<String>,
    #[serde(default)]
    pub allowed_env_keys: Vec<String>,
    #[serde(default)]
    pub allow_network: bool,
    #[serde(default)]
    pub require_approval: bool,
    #[serde(default)]
    pub max_profile: Option<ProfileTier>,
}

const fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    pub bind_address: SocketAddr,
    pub max_request_body_bytes: usize,
    pub request_timeout_secs: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    Json,
    Pretty,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoggingConfig {
    pub level: String,
    pub format: LogFormat,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceLimitsConfig {
    pub default_timeout_ms: u64,
    pub max_timeout_ms: u64,
    pub max_args: usize,
    pub max_arg_bytes: usize,
    pub max_env_vars: usize,
    pub max_env_value_bytes: usize,
    pub max_output_bytes: usize,
    pub max_concurrent_executions: usize,
    pub default_profile: ResourceProfileSpec,
    pub max_profile: ResourceProfileSpec,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceProfileSpec {
    pub cpu_millicores: u32,
    pub memory_mb: u64,
    pub pids_limit: u32,
    pub tmpfs_mb: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ProfileTier {
    Default,
    Max,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    pub id: String,
    pub display_name: String,
    pub token_sha256: String,
    pub enabled: bool,
    pub max_profile: ProfileTier,
    #[serde(default)]
    pub allowed_permissions: Vec<String>,
}

impl fmt::Debug for AgentConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentConfig")
            .field("id", &self.id)
            .field("display_name", &self.display_name)
            .field("token_sha256", &"[REDACTED]")
            .field("enabled", &self.enabled)
            .field("max_profile", &self.max_profile)
            .field("allowed_permissions", &self.allowed_permissions)
            .finish()
    }
}

impl ControlPlaneConfig {
    /// Load configuration from a TOML file, apply documented environment overrides,
    /// and enforce fail-closed validation.
    pub fn load_from_path(path: &Path) -> Result<Self, ConfigError> {
        let raw = fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.display().to_string(),
            source,
        })?;
        let mut config: Self = toml::from_str(&raw)?;
        config.apply_env_overrides()?;
        config.validate()?;
        Ok(config)
    }

    /// Parse configuration from an in-memory TOML string and validate it.
    pub fn from_toml_str(raw: &str) -> Result<Self, ConfigError> {
        let config: Self = toml::from_str(raw)?;
        config.validate()?;
        Ok(config)
    }

    fn apply_env_overrides(&mut self) -> Result<(), ConfigError> {
        if let Ok(addr) = std::env::var("AECP_BIND_ADDR") {
            let trimmed = addr.trim();
            if !trimmed.is_empty() {
                self.server.bind_address =
                    trimmed
                        .parse::<SocketAddr>()
                        .map_err(|e| ConfigError::InvalidEnvOverride {
                            var: "AECP_BIND_ADDR",
                            reason: e.to_string(),
                        })?;
            }
        }

        if let Ok(level) = std::env::var("AECP_LOG_LEVEL") {
            let trimmed = level.trim();
            if !trimmed.is_empty() {
                self.logging.level = trimmed.to_string();
            }
        }

        if let Ok(format) = std::env::var("AECP_LOG_FORMAT") {
            self.logging.format = match format.trim().to_ascii_lowercase().as_str() {
                "json" => LogFormat::Json,
                "pretty" => LogFormat::Pretty,
                "" => self.logging.format,
                other => {
                    return Err(ConfigError::InvalidEnvOverride {
                        var: "AECP_LOG_FORMAT",
                        reason: format!("expected 'json' or 'pretty', got '{other}'"),
                    });
                }
            };
        }

        Ok(())
    }

    /// Validate all security and operational invariants before accepting traffic.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if !(1024..=HARD_MAX_BODY_BYTES).contains(&self.server.max_request_body_bytes) {
            return Err(ConfigError::Validation(format!(
                "server.max_request_body_bytes must be within 1024..={HARD_MAX_BODY_BYTES}"
            )));
        }
        if !(1..=HARD_MAX_REQUEST_TIMEOUT_SECS).contains(&self.server.request_timeout_secs) {
            return Err(ConfigError::Validation(format!(
                "server.request_timeout_secs must be within 1..={HARD_MAX_REQUEST_TIMEOUT_SECS}"
            )));
        }

        let valid_levels = ["trace", "debug", "info", "warn", "error"];
        if !valid_levels.contains(&self.logging.level.to_ascii_lowercase().as_str()) {
            return Err(ConfigError::Validation(format!(
                "logging.level '{}' must be one of {:?}",
                self.logging.level, valid_levels
            )));
        }

        self.limits.validate()?;
        self.policy.validate()?;
        self.runtime.validate()?;
        if !self.audit.database_url.starts_with("sqlite:") {
            return Err(ConfigError::Validation(
                "audit.database_url must start with 'sqlite:'".to_string(),
            ));
        }

        if self.agents.is_empty() {
            return Err(ConfigError::Validation(
                "at least one agent entry must be configured".to_string(),
            ));
        }

        let mut seen_ids = HashSet::with_capacity(self.agents.len());
        for agent in &self.agents {
            validate_identifier(&agent.id, "agents.id")?;
            if !seen_ids.insert(agent.id.as_str()) {
                return Err(ConfigError::Validation(format!(
                    "duplicate agent id '{}'",
                    agent.id
                )));
            }
            if agent.display_name.trim().is_empty() {
                return Err(ConfigError::Validation(format!(
                    "agent '{}' display_name must not be empty",
                    agent.id
                )));
            }
            decode_sha256_hex(&agent.token_sha256).map_err(|reason| {
                ConfigError::Validation(format!(
                    "agent '{}' has invalid token_sha256: {reason}",
                    agent.id
                ))
            })?;
            for perm in &agent.allowed_permissions {
                validate_permission_name(perm)?;
            }
        }

        Ok(())
    }
}

impl RuntimeConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if self.kind == RuntimeKind::Docker {
            if self.docker_socket.trim().is_empty() {
                return Err(ConfigError::Validation(
                    "runtime.docker_socket must not be empty when kind = 'docker'".to_string(),
                ));
            }
            let user = self.container_user.trim();
            if user.is_empty()
                || user == "root"
                || user == "0"
                || user.starts_with("0:")
                || user.starts_with("root:")
            {
                return Err(ConfigError::Validation(
                    "runtime.container_user must be a non-root UID:GID (e.g. '65532:65532')"
                        .to_string(),
                ));
            }
            if self.seccomp_profile_path.as_os_str().is_empty() {
                return Err(ConfigError::Validation(
                    "runtime.seccomp_profile_path must not be empty".to_string(),
                ));
            }
        }
        Ok(())
    }
}

impl PolicyConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if self.allowed_images.is_empty() {
            return Err(ConfigError::Validation(
                "policy.allowed_images must contain at least one approved image".to_string(),
            ));
        }
        for image in &self.allowed_images {
            validate_image_ref(image)?;
        }
        if !self.allowed_images.contains(&self.default_image) {
            return Err(ConfigError::Validation(format!(
                "policy.default_image '{}' must appear in policy.allowed_images",
                self.default_image
            )));
        }

        for exe in &self.denied_executables {
            validate_abs_posix_str(exe, "policy.denied_executables")?;
        }

        let mut workspace_ids = HashSet::new();
        for ws in &self.workspaces {
            validate_identifier(&ws.id, "policy.workspaces.id")?;
            if !workspace_ids.insert(ws.id.as_str()) {
                return Err(ConfigError::Validation(format!(
                    "duplicate workspace id '{}'",
                    ws.id
                )));
            }
            validate_host_root_config(&ws.host_root, &ws.id)?;
            validate_abs_posix_str(&ws.container_mount, "policy.workspaces.container_mount")?;
            for agent_id in &ws.allowed_agents {
                validate_identifier(agent_id, "policy.workspaces.allowed_agents")?;
            }
        }

        let mut rule_ids = HashSet::new();
        for rule in &self.rules {
            validate_identifier(&rule.id, "policy.rules.id")?;
            if !rule_ids.insert(rule.id.as_str()) {
                return Err(ConfigError::Validation(format!(
                    "duplicate policy rule id '{}'",
                    rule.id
                )));
            }
            validate_abs_posix_str(&rule.executable, "policy.rules.executable")?;
            for agent_id in &rule.allowed_agents {
                validate_identifier(agent_id, "policy.rules.allowed_agents")?;
            }
            for perm in &rule.required_permissions {
                validate_permission_name(perm)?;
            }
            for pat in &rule.allowed_arg_patterns {
                Regex::new(pat).map_err(|e| {
                    ConfigError::Validation(format!(
                        "policy rule '{}' invalid allowed_arg_patterns regex '{}': {e}",
                        rule.id, pat
                    ))
                })?;
            }
            for pat in &rule.denied_arg_patterns {
                Regex::new(pat).map_err(|e| {
                    ConfigError::Validation(format!(
                        "policy rule '{}' invalid denied_arg_patterns regex '{}': {e}",
                        rule.id, pat
                    ))
                })?;
            }
        }

        Ok(())
    }
}

fn validate_image_ref(image: &str) -> Result<(), ConfigError> {
    if image.is_empty()
        || image.len() > 256
        || image.bytes().any(|b| b.is_ascii_whitespace() || b == 0)
    {
        return Err(ConfigError::Validation(format!(
            "invalid container image reference '{image}'"
        )));
    }
    Ok(())
}

fn validate_abs_posix_str(path: &str, field: &str) -> Result<(), ConfigError> {
    if !path.starts_with('/') || path == "/" || path.contains('\0') {
        return Err(ConfigError::Validation(format!(
            "{field} entry '{path}' must be a non-root absolute POSIX path"
        )));
    }
    if path.split('/').any(|seg| seg == "..") {
        return Err(ConfigError::Validation(format!(
            "{field} entry '{path}' must not contain '..'"
        )));
    }
    Ok(())
}

fn validate_host_root_config(path: &Path, ws_id: &str) -> Result<(), ConfigError> {
    if !path.is_absolute() {
        return Err(ConfigError::Validation(format!(
            "workspace '{ws_id}' host_root '{}' must be absolute",
            path.display()
        )));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(ConfigError::Validation(format!(
            "workspace '{ws_id}' host_root '{}' must not contain '..'",
            path.display()
        )));
    }
    let s = path.to_string_lossy();
    let forbidden_exact = [
        "/", "/etc", "/proc", "/sys", "/dev", "/root", "/var/run", "/run",
    ];
    if forbidden_exact.contains(&s.as_ref()) {
        return Err(ConfigError::Validation(format!(
            "workspace '{ws_id}' host_root '{s}' targets a forbidden system directory"
        )));
    }
    Ok(())
}

impl ResourceLimitsConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if self.default_timeout_ms == 0 || self.max_timeout_ms == 0 {
            return Err(ConfigError::Validation(
                "execution timeouts must be greater than 0".to_string(),
            ));
        }
        if self.default_timeout_ms > self.max_timeout_ms {
            return Err(ConfigError::Validation(
                "limits.default_timeout_ms cannot exceed limits.max_timeout_ms".to_string(),
            ));
        }
        if self.max_timeout_ms > HARD_MAX_EXECUTION_TIMEOUT_MS {
            return Err(ConfigError::Validation(format!(
                "limits.max_timeout_ms cannot exceed {HARD_MAX_EXECUTION_TIMEOUT_MS}"
            )));
        }
        if self.max_args == 0
            || self.max_arg_bytes == 0
            || self.max_env_value_bytes == 0
            || self.max_output_bytes == 0
            || self.max_concurrent_executions == 0
        {
            return Err(ConfigError::Validation(
                "limits bounds (max_args, max_arg_bytes, max_env_value_bytes, max_output_bytes, max_concurrent_executions) must be > 0".to_string(),
            ));
        }

        self.default_profile.validate_non_zero("default_profile")?;
        self.max_profile.validate_non_zero("max_profile")?;

        if !self.default_profile.fits_within(&self.max_profile) {
            return Err(ConfigError::Validation(
                "limits.default_profile must not exceed limits.max_profile on any dimension"
                    .to_string(),
            ));
        }

        Ok(())
    }
}

impl ResourceProfileSpec {
    fn validate_non_zero(&self, name: &str) -> Result<(), ConfigError> {
        if self.cpu_millicores == 0
            || self.memory_mb == 0
            || self.pids_limit == 0
            || self.tmpfs_mb == 0
        {
            return Err(ConfigError::Validation(format!(
                "limits.{name} values (cpu_millicores, memory_mb, pids_limit, tmpfs_mb) must be > 0"
            )));
        }
        Ok(())
    }

    /// Returns true if every resource dimension is <= `ceiling`.
    pub fn fits_within(&self, ceiling: &Self) -> bool {
        self.cpu_millicores <= ceiling.cpu_millicores
            && self.memory_mb <= ceiling.memory_mb
            && self.pids_limit <= ceiling.pids_limit
            && self.tmpfs_mb <= ceiling.tmpfs_mb
    }
}

/// Validate an identifier (`[a-zA-Z0-9_-]`, 1..=64 chars).
pub fn validate_identifier(value: &str, field: &str) -> Result<(), ConfigError> {
    if value.is_empty() || value.len() > 64 {
        return Err(ConfigError::Validation(format!(
            "{field} must be between 1 and 64 characters"
        )));
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(ConfigError::Validation(format!(
            "{field} '{}' contains invalid characters (allowed: [a-zA-Z0-9_-])",
            value
        )));
    }
    Ok(())
}

/// Validate a permission token (`[a-z0-9_:-]`, 1..=64 chars).
pub fn validate_permission_name(value: &str) -> Result<(), ConfigError> {
    if value.is_empty() || value.len() > 64 {
        return Err(ConfigError::Validation(
            "permission names must be between 1 and 64 characters".to_string(),
        ));
    }
    if !value.bytes().all(|b| {
        b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-' || b == b':'
    }) {
        return Err(ConfigError::Validation(format!(
            "permission '{}' contains invalid characters (allowed: [a-z0-9_:-])",
            value
        )));
    }
    Ok(())
}

/// Decode a 64-character hexadecimal SHA-256 digest without an external crate.
pub fn decode_sha256_hex(input: &str) -> Result<[u8; 32], String> {
    let trimmed = input.trim();
    if trimmed.len() != 64 {
        return Err(format!("expected 64 hex chars, got {}", trimmed.len()));
    }
    let bytes = trimmed.as_bytes();
    let mut out = [0u8; 32];
    for (i, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(pair[0]).ok_or_else(|| "non-hex character".to_string())?;
        let lo = hex_nibble(pair[1]).ok_or_else(|| "non-hex character".to_string())?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_toml() -> &'static str {
        r#"
[server]
bind_address = "127.0.0.1:8080"
max_request_body_bytes = 65536
request_timeout_secs = 30

[logging]
level = "info"
format = "json"

[limits]
default_timeout_ms = 5000
max_timeout_ms = 30000
max_args = 32
max_arg_bytes = 1024
max_env_vars = 16
max_env_value_bytes = 1024
max_output_bytes = 65536
max_concurrent_executions = 4

[limits.default_profile]
cpu_millicores = 500
memory_mb = 256
pids_limit = 64
tmpfs_mb = 64

[limits.max_profile]
cpu_millicores = 1000
memory_mb = 512
pids_limit = 128
tmpfs_mb = 128

[policy]
default_network = "none"
default_image = "alpine:3.20"
allowed_images = ["alpine:3.20"]
denied_executables = ["/bin/sh"]

[[policy.rules]]
id = "allow-ls"
executable = "/bin/ls"
allowed_agents = ["agent-1"]
required_permissions = ["read_workspace"]
allow_no_args = true
allowed_arg_patterns = ["^-[la]{1,2}$"]

[[agents]]
id = "agent-1"
display_name = "Test Agent"
token_sha256 = "de2fc8bd2135fa7fb9864ed43492cb535055d0c3caab92ecefcf9fcbc20cd0a1"
enabled = true
max_profile = "default"
allowed_permissions = ["read_workspace"]
"#
    }

    #[test]
    fn loads_valid_config() {
        let cfg = ControlPlaneConfig::from_toml_str(valid_toml()).expect("valid config");
        assert_eq!(cfg.agents.len(), 1);
        assert_eq!(cfg.limits.max_timeout_ms, 30000);
    }

    #[test]
    fn rejects_default_profile_exceeding_max_profile() {
        let bad = valid_toml().replace("memory_mb = 256", "memory_mb = 2048");
        let err = ControlPlaneConfig::from_toml_str(&bad).unwrap_err();
        assert!(err.to_string().contains("default_profile"));
    }

    #[test]
    fn rejects_invalid_token_hash() {
        let bad = valid_toml().replace(
            "de2fc8bd2135fa7fb9864ed43492cb535055d0c3caab92ecefcf9fcbc20cd0a1",
            "not-a-sha256",
        );
        let err = ControlPlaneConfig::from_toml_str(&bad).unwrap_err();
        assert!(err.to_string().contains("token_sha256"));
    }

    #[test]
    fn rejects_duplicate_agent_ids() {
        let mut bad = valid_toml().to_string();
        bad.push_str(
            r#"
[[agents]]
id = "agent-1"
display_name = "Duplicate"
token_sha256 = "de2fc8bd2135fa7fb9864ed43492cb535055d0c3caab92ecefcf9fcbc20cd0a1"
enabled = true
max_profile = "default"
"#,
        );
        let err = ControlPlaneConfig::from_toml_str(&bad).unwrap_err();
        assert!(err.to_string().contains("duplicate agent id"));
    }

    #[test]
    fn rejects_unknown_toml_fields() {
        let bad = format!("{}\nunknown_top_level = true\n", valid_toml());
        assert!(ControlPlaneConfig::from_toml_str(&bad).is_err());
    }
}
