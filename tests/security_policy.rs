use agent_execution_control_plane::auth::AgentIdentity;
use agent_execution_control_plane::config::{
    ControlPlaneConfig, ProfileTier, ResourceLimitsConfig, ResourceProfileSpec,
};
use agent_execution_control_plane::domain::{AgentId, ExecutionRequest, RequestedMount};
use agent_execution_control_plane::policy::{PolicyEngine, PolicyVerdict};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use uuid::Uuid;

fn build_policy_fixture(workspace_root: &Path) -> (ControlPlaneConfig, PolicyEngine) {
    let ws_str = workspace_root.to_string_lossy();
    let toml = format!(
        r#"
[server]
bind_address = "127.0.0.1:0"
max_request_body_bytes = 65536
request_timeout_secs = 30

[logging]
level = "warn"
format = "json"

[limits]
default_timeout_ms = 5000
max_timeout_ms = 30000
max_args = 16
max_arg_bytes = 512
max_env_vars = 8
max_env_value_bytes = 512
max_output_bytes = 65536
max_concurrent_executions = 4

[limits.default_profile]
cpu_millicores = 500
memory_mb = 256
pids_limit = 32
tmpfs_mb = 32

[limits.max_profile]
cpu_millicores = 2000
memory_mb = 1024
pids_limit = 128
tmpfs_mb = 128

[policy]
default_network = "none"
default_image = "alpine:3.20"
allowed_images = ["alpine:3.20"]
denied_executables = ["/bin/sh", "/bin/bash", "/usr/bin/curl"]
approved_approval_ids = ["apr-approved-123"]

[[policy.workspaces]]
id = "ws-ro"
host_root = "{ws_str}"
container_mount = "/workspace"
read_only = true
allowed_agents = ["agent-reader", "agent-admin"]

[[policy.rules]]
id = "allow-cat-ro"
executable = "/bin/cat"
allowed_agents = ["agent-reader", "agent-admin"]
required_permissions = ["read_workspace"]
allow_no_args = false
allowed_arg_patterns = ["^/workspace(/[a-zA-Z0-9._-]+)+$"]
denied_arg_patterns = ["\\.\\.", "^-"]
allowed_env_keys = ["LANG"]
allow_network = false
require_approval = false
max_profile = "default"

[[policy.rules]]
id = "allow-sensitive-tool-with-approval"
executable = "/usr/bin/stat"
allowed_agents = ["agent-admin"]
required_permissions = ["read_workspace", "elevated_inspect"]
allow_no_args = false
allowed_arg_patterns = ["^/workspace(/[a-zA-Z0-9._-]+)+$"]
denied_arg_patterns = []
allowed_env_keys = []
allow_network = false
require_approval = true
max_profile = "max"

[[agents]]
id = "agent-reader"
display_name = "Reader"
token_sha256 = "de2fc8bd2135fa7fb9864ed43492cb535055d0c3caab92ecefcf9fcbc20cd0a1"
enabled = true
max_profile = "default"
allowed_permissions = ["read_workspace"]

[[agents]]
id = "agent-admin"
display_name = "Admin"
token_sha256 = "de2fc8bd2135fa7fb9864ed43492cb535055d0c3caab92ecefcf9fcbc20cd0a1"
enabled = true
max_profile = "max"
allowed_permissions = ["read_workspace", "elevated_inspect"]
"#
    );

    let cfg = ControlPlaneConfig::from_toml_str(&toml).expect("valid policy config");
    let engine = PolicyEngine::from_config(cfg.policy.clone(), cfg.limits.clone())
        .expect("compiled policy regexes");
    (cfg, engine)
}

fn reader_identity() -> AgentIdentity {
    AgentIdentity {
        id: AgentId::new("agent-reader").unwrap(),
        display_name: "Reader".to_string(),
        max_profile: ProfileTier::Default,
        allowed_permissions: vec!["read_workspace".to_string()],
    }
}

fn admin_identity() -> AgentIdentity {
    AgentIdentity {
        id: AgentId::new("agent-admin").unwrap(),
        display_name: "Admin".to_string(),
        max_profile: ProfileTier::Max,
        allowed_permissions: vec!["read_workspace".to_string(), "elevated_inspect".to_string()],
    }
}

fn eval(
    engine: &PolicyEngine,
    limits: &ResourceLimitsConfig,
    agent: &AgentIdentity,
    req: ExecutionRequest,
) -> agent_execution_control_plane::policy::PolicyDecision {
    let validated = req
        .validate(Uuid::new_v4(), agent, limits)
        .expect("structural validation should pass before policy check");
    engine.evaluate(agent, &validated)
}

#[test]
fn allows_valid_readonly_request_and_produces_clamped_plan() {
    let tmp = std::env::temp_dir().join(format!("aecp-pol-{}", Uuid::new_v4()));
    fs::create_dir_all(tmp.join("sub")).unwrap();
    fs::write(tmp.join("sub/file.txt"), b"hello").unwrap();

    let (cfg, engine) = build_policy_fixture(&tmp);
    let decision = eval(
        &engine,
        &cfg.limits,
        &reader_identity(),
        ExecutionRequest {
            executable: "/bin/cat".to_string(),
            args: vec!["/workspace/sub/file.txt".to_string()],
            working_dir: Some("/workspace/sub".to_string()),
            env: BTreeMap::from([("LANG".to_string(), "C.UTF-8".to_string())]),
            resource_profile: None,
            timeout_ms: Some(3000),
            requested_permissions: vec!["read_workspace".to_string()],
            image: None,
            network_requested: false,
            mounts: vec![RequestedMount {
                host_path: Some("sub".to_string()),
                container_path: "/workspace/sub".to_string(),
                read_write: false,
            }],
            approval_id: None,
        },
    );

    assert_eq!(
        decision.verdict,
        PolicyVerdict::Allow,
        "unexpected deny: {:?}",
        decision.explanation
    );
    assert_eq!(decision.explanation.rule_id, "allow-cat-ro");
    let plan = decision.plan.expect("approved plan");
    assert_eq!(plan.image, "alpine:3.20");
    assert!(!plan.network_enabled);
    assert!(plan.mounts[0].read_only);
    assert_eq!(
        plan.limits,
        ResourceProfileSpec {
            cpu_millicores: 500,
            memory_mb: 256,
            pids_limit: 32,
            tmpfs_mb: 32,
        }
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn default_denies_unknown_executable_and_global_denylist() {
    let tmp = std::env::temp_dir().join(format!("aecp-pol-{}", Uuid::new_v4()));
    fs::create_dir_all(&tmp).unwrap();
    let (cfg, engine) = build_policy_fixture(&tmp);

    // Globally denied shell
    let shell = eval(
        &engine,
        &cfg.limits,
        &admin_identity(),
        ExecutionRequest {
            executable: "/bin/sh".to_string(),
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
        },
    );
    assert_eq!(shell.verdict, PolicyVerdict::Deny);
    assert_eq!(shell.explanation.code, "executable_denied");

    // Unlisted executable -> default deny
    let unknown = eval(
        &engine,
        &cfg.limits,
        &admin_identity(),
        ExecutionRequest {
            executable: "/usr/bin/python3".to_string(),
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
        },
    );
    assert_eq!(unknown.verdict, PolicyVerdict::Deny);
    assert_eq!(unknown.explanation.code, "no_matching_rule");

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn denies_argument_injection_unapproved_env_image_and_network() {
    let tmp = std::env::temp_dir().join(format!("aecp-pol-{}", Uuid::new_v4()));
    fs::create_dir_all(&tmp).unwrap();
    let (cfg, engine) = build_policy_fixture(&tmp);

    // Argument outside allowlist
    let bad_arg = eval(
        &engine,
        &cfg.limits,
        &reader_identity(),
        ExecutionRequest {
            executable: "/bin/cat".to_string(),
            args: vec!["/etc/passwd".to_string()],
            working_dir: None,
            env: BTreeMap::new(),
            resource_profile: None,
            timeout_ms: None,
            requested_permissions: vec![],
            image: None,
            network_requested: false,
            mounts: vec![],
            approval_id: None,
        },
    );
    assert_eq!(bad_arg.verdict, PolicyVerdict::Deny);
    assert_eq!(bad_arg.explanation.code, "argument_not_allowed");

    // Unapproved env var
    let bad_env = eval(
        &engine,
        &cfg.limits,
        &reader_identity(),
        ExecutionRequest {
            executable: "/bin/cat".to_string(),
            args: vec!["/workspace/a".to_string()],
            working_dir: None,
            env: BTreeMap::from([("AWS_SECRET_ACCESS_KEY".to_string(), "leak".to_string())]),
            resource_profile: None,
            timeout_ms: None,
            requested_permissions: vec![],
            image: None,
            network_requested: false,
            mounts: vec![],
            approval_id: None,
        },
    );
    assert_eq!(bad_env.verdict, PolicyVerdict::Deny);
    assert_eq!(bad_env.explanation.code, "env_var_not_allowed");

    // Unapproved image
    let bad_img = eval(
        &engine,
        &cfg.limits,
        &reader_identity(),
        ExecutionRequest {
            executable: "/bin/cat".to_string(),
            args: vec!["/workspace/a".to_string()],
            working_dir: None,
            env: BTreeMap::new(),
            resource_profile: None,
            timeout_ms: None,
            requested_permissions: vec![],
            image: Some("evil/backdoor:latest".to_string()),
            network_requested: false,
            mounts: vec![],
            approval_id: None,
        },
    );
    assert_eq!(bad_img.verdict, PolicyVerdict::Deny);
    assert_eq!(bad_img.explanation.code, "image_not_allowed");

    // Network access requested when disabled
    let bad_net = eval(
        &engine,
        &cfg.limits,
        &reader_identity(),
        ExecutionRequest {
            executable: "/bin/cat".to_string(),
            args: vec!["/workspace/a".to_string()],
            working_dir: None,
            env: BTreeMap::new(),
            resource_profile: None,
            timeout_ms: None,
            requested_permissions: vec![],
            image: None,
            network_requested: true,
            mounts: vec![],
            approval_id: None,
        },
    );
    assert_eq!(bad_net.verdict, PolicyVerdict::Deny);
    assert_eq!(bad_net.explanation.code, "network_denied");

    let _ = fs::remove_dir_all(&tmp);
}

#[cfg(unix)]
#[test]
fn rejects_symlink_escape_and_readonly_write_escalation() {
    use std::os::unix::fs::symlink;

    let tmp = std::env::temp_dir().join(format!("aecp-pol-sym-{}", Uuid::new_v4()));
    let outside = std::env::temp_dir().join(format!("aecp-outside-{}", Uuid::new_v4()));
    fs::create_dir_all(&tmp).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("secret.txt"), b"top-secret").unwrap();
    symlink(&outside, tmp.join("escape_link")).unwrap();

    let (cfg, engine) = build_policy_fixture(&tmp);

    // Symlink pointing outside workspace root must be rejected
    let escape = eval(
        &engine,
        &cfg.limits,
        &reader_identity(),
        ExecutionRequest {
            executable: "/bin/cat".to_string(),
            args: vec!["/workspace/escape_link/secret.txt".to_string()],
            working_dir: Some("/workspace".to_string()),
            env: BTreeMap::new(),
            resource_profile: None,
            timeout_ms: None,
            requested_permissions: vec![],
            image: None,
            network_requested: false,
            mounts: vec![RequestedMount {
                host_path: Some("escape_link".to_string()),
                container_path: "/workspace/escape_link".to_string(),
                read_write: false,
            }],
            approval_id: None,
        },
    );
    assert_eq!(escape.verdict, PolicyVerdict::Deny);
    assert_eq!(escape.explanation.code, "symlink_escape_detected");

    // Read-write mount escalation on read-only workspace must be rejected
    let rw_escalate = eval(
        &engine,
        &cfg.limits,
        &reader_identity(),
        ExecutionRequest {
            executable: "/bin/cat".to_string(),
            args: vec!["/workspace/a".to_string()],
            working_dir: Some("/workspace".to_string()),
            env: BTreeMap::new(),
            resource_profile: None,
            timeout_ms: None,
            requested_permissions: vec![],
            image: None,
            network_requested: false,
            mounts: vec![RequestedMount {
                host_path: None,
                container_path: "/workspace".to_string(),
                read_write: true,
            }],
            approval_id: None,
        },
    );
    assert_eq!(rw_escalate.verdict, PolicyVerdict::Deny);
    assert_eq!(rw_escalate.explanation.code, "mount_read_only_violation");

    let _ = fs::remove_dir_all(&tmp);
    let _ = fs::remove_dir_all(&outside);
}

#[test]
fn enforces_human_approval_and_permission_boundaries() {
    let tmp = std::env::temp_dir().join(format!("aecp-pol-{}", Uuid::new_v4()));
    fs::create_dir_all(&tmp).unwrap();
    let (cfg, engine) = build_policy_fixture(&tmp);

    // Reader cannot invoke rule restricted to admin
    let unauth_agent = eval(
        &engine,
        &cfg.limits,
        &reader_identity(),
        ExecutionRequest {
            executable: "/usr/bin/stat".to_string(),
            args: vec!["/workspace/file.txt".to_string()],
            working_dir: None,
            env: BTreeMap::new(),
            resource_profile: None,
            timeout_ms: None,
            requested_permissions: vec![],
            image: None,
            network_requested: false,
            mounts: vec![],
            approval_id: Some("apr-approved-123".to_string()),
        },
    );
    assert_eq!(unauth_agent.verdict, PolicyVerdict::Deny);

    // Admin without approval_id is denied
    let no_approval = eval(
        &engine,
        &cfg.limits,
        &admin_identity(),
        ExecutionRequest {
            executable: "/usr/bin/stat".to_string(),
            args: vec!["/workspace/file.txt".to_string()],
            working_dir: None,
            env: BTreeMap::new(),
            resource_profile: None,
            timeout_ms: None,
            requested_permissions: vec![],
            image: None,
            network_requested: false,
            mounts: vec![],
            approval_id: None,
        },
    );
    assert_eq!(no_approval.verdict, PolicyVerdict::Deny);
    assert_eq!(no_approval.explanation.code, "approval_required");

    // Admin with valid approval_id is allowed
    let with_approval = eval(
        &engine,
        &cfg.limits,
        &admin_identity(),
        ExecutionRequest {
            executable: "/usr/bin/stat".to_string(),
            args: vec!["/workspace/file.txt".to_string()],
            working_dir: None,
            env: BTreeMap::new(),
            resource_profile: None,
            timeout_ms: None,
            requested_permissions: vec![],
            image: None,
            network_requested: false,
            mounts: vec![],
            approval_id: Some("apr-approved-123".to_string()),
        },
    );
    assert_eq!(with_approval.verdict, PolicyVerdict::Allow);

    let _ = fs::remove_dir_all(&tmp);
}
