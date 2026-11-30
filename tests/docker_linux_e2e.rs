use agent_execution_control_plane::config::{ControlPlaneConfig, RuntimeKind};
use agent_execution_control_plane::control_plane::ControlPlaneService;
use agent_execution_control_plane::domain::{ExecutionRequest, ExecutionState, RequestedMount};
use agent_execution_control_plane::execution::state_machine::CleanupStatus;
use agent_execution_control_plane::sandbox::SandboxRuntime;
use agent_execution_control_plane::sandbox::docker::DockerSandboxRuntime;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use uuid::Uuid;

fn docker_e2e_enabled() -> bool {
    std::env::var("AECP_DOCKER_TEST").as_deref() == Ok("1")
}

fn docker_socket_from_env() -> String {
    std::env::var("AECP_DOCKER_SOCKET")
        .unwrap_or_else(|_| "unix:///var/run/docker.sock".to_string())
}

fn e2e_config(workspace_root: &Path, socket: &str, seccomp_path: &Path) -> ControlPlaneConfig {
    let token_hash: String = Sha256::digest(b"e2e-token")
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let ws = workspace_root.to_string_lossy();
    let seccomp = seccomp_path.to_string_lossy();

    let toml = format!(
        r#"
[server]
bind_address = "127.0.0.1:0"
max_request_body_bytes = 65536
request_timeout_secs = 30

[logging]
level = "info"
format = "pretty"

[runtime]
kind = "docker"
docker_socket = "{socket}"
seccomp_profile_path = "{seccomp}"
container_user = "65532:65532"

[limits]
default_timeout_ms = 5000
max_timeout_ms = 15000
max_args = 16
max_arg_bytes = 1024
max_env_vars = 8
max_env_value_bytes = 512
max_output_bytes = 65536
max_concurrent_executions = 4

[limits.default_profile]
cpu_millicores = 500
memory_mb = 32
pids_limit = 16
tmpfs_mb = 8

[limits.max_profile]
cpu_millicores = 1000
memory_mb = 64
pids_limit = 32
tmpfs_mb = 16

[policy]
default_network = "none"
default_image = "alpine:3.20"
allowed_images = ["alpine:3.20"]
denied_executables = ["/usr/bin/sudo"]

[[policy.workspaces]]
id = "ws-ro"
host_root = "{ws}"
container_mount = "/workspace"
read_only = true
allowed_agents = ["agent-e2e"]

[[policy.rules]]
id = "allow-id"
executable = "/usr/bin/id"
allowed_agents = ["agent-e2e"]
allow_no_args = true
allowed_arg_patterns = ["^-[ug]$"]

[[policy.rules]]
id = "allow-cat"
executable = "/bin/cat"
allowed_agents = ["agent-e2e"]
allow_no_args = false
allowed_arg_patterns = ["^/(workspace|proc|sys)(/[a-zA-Z0-9._-]+)+$"]

[[policy.rules]]
id = "allow-touch"
executable = "/bin/touch"
allowed_agents = ["agent-e2e"]
allow_no_args = false
allowed_arg_patterns = ["^/(etc|workspace)/[a-zA-Z0-9._-]+$"]

[[policy.rules]]
id = "allow-sleep"
executable = "/bin/sleep"
allowed_agents = ["agent-e2e"]
allow_no_args = false
allowed_arg_patterns = ["^[0-9]+$"]

[[policy.rules]]
id = "allow-controlled-sh-test"
executable = "/bin/sh"
allowed_agents = ["agent-e2e"]
allow_no_args = false
allowed_arg_patterns = ["^-c$", "^[a-zA-Z0-9_ /\\.;:&|><'\"()$=\\-]+$"]

[[agents]]
id = "agent-e2e"
display_name = "Linux E2E Agent"
token_sha256 = "{token_hash}"
enabled = true
max_profile = "default"
allowed_permissions = ["read_workspace"]
"#
    );

    let cfg = ControlPlaneConfig::from_toml_str(&toml).expect("valid e2e config");
    assert_eq!(cfg.runtime.kind, RuntimeKind::Docker);
    cfg
}

fn req(
    exe: &str,
    args: Vec<&str>,
    timeout_ms: Option<u64>,
    mounts: Vec<RequestedMount>,
) -> ExecutionRequest {
    ExecutionRequest {
        executable: exe.to_string(),
        args: args.into_iter().map(String::from).collect(),
        working_dir: if mounts.is_empty() {
            Some("/tmp".to_string())
        } else {
            Some("/workspace".to_string())
        },
        env: BTreeMap::new(),
        resource_profile: None,
        timeout_ms,
        requested_permissions: vec![],
        image: None,
        network_requested: false,
        mounts,
        approval_id: None,
    }
}

#[tokio::test]
async fn linux_docker_isolation_and_containment_e2e() {
    if !docker_e2e_enabled() {
        eprintln!("skipping docker_linux_e2e (set AECP_DOCKER_TEST=1 on Linux with Docker)");
        return;
    }

    let ws = std::env::temp_dir().join(format!("aecp-e2e-ws-{}", Uuid::new_v4()));
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("hello.txt"), b"from-host-ro-workspace\n").unwrap();

    let seccomp_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("config/seccomp-default.json");
    let cfg = e2e_config(&ws, &docker_socket_from_env(), &seccomp_path);
    let runtime = Arc::new(DockerSandboxRuntime::from_config(&cfg.runtime).unwrap());
    runtime
        .health_check()
        .await
        .expect("Docker daemon reachable");

    let service = Arc::new(ControlPlaneService::new(cfg, runtime).await.unwrap());
    let agent = service
        .authenticate(Some("Bearer e2e-token"), None)
        .unwrap();

    // 1. Non-root UID verification
    let id_rec = service
        .submit_execution(
            Uuid::new_v4(),
            &agent,
            req("/usr/bin/id", vec!["-u"], None, vec![]),
            true,
        )
        .await
        .unwrap();
    assert_eq!(
        id_rec.state,
        ExecutionState::Completed,
        "stderr: {}",
        id_rec.stderr
    );
    assert_eq!(id_rec.stdout.trim(), "65532");
    assert_eq!(id_rec.cleanup_status, CleanupStatus::Cleaned);

    // 2. Read-only workspace mount + read-only rootfs check
    let cat_rec = service
        .submit_execution(
            Uuid::new_v4(),
            &agent,
            req(
                "/bin/cat",
                vec!["/workspace/hello.txt"],
                None,
                vec![RequestedMount {
                    host_path: None,
                    container_path: "/workspace".to_string(),
                    read_write: false,
                }],
            ),
            true,
        )
        .await
        .unwrap();
    assert_eq!(cat_rec.state, ExecutionState::Completed);
    assert_eq!(cat_rec.stdout, "from-host-ro-workspace\n");

    let ro_root = service
        .submit_execution(
            Uuid::new_v4(),
            &agent,
            req(
                "/bin/sh",
                vec!["-c", "echo x > /var/tmp/pwned"],
                None,
                vec![],
            ),
            true,
        )
        .await
        .unwrap();
    assert_eq!(ro_root.state, ExecutionState::Failed);
    assert_ne!(ro_root.exit_code, Some(0));
    assert!(
        ro_root.stderr.contains("Read-only file system"),
        "expected read-only fs error, got: {}",
        ro_root.stderr
    );

    // 2b. Verify /tmp tmpfs is writable for scratch data yet mounted noexec
    let tmp_noexec = service
        .submit_execution(
            Uuid::new_v4(),
            &agent,
            req(
                "/bin/sh",
                vec![
                    "-c",
                    "cp /bin/echo /tmp/myecho && /tmp/myecho should-not-run",
                ],
                None,
                vec![],
            ),
            true,
        )
        .await
        .unwrap();
    assert_eq!(tmp_noexec.state, ExecutionState::Failed);
    assert_ne!(tmp_noexec.exit_code, Some(0));
    assert!(
        tmp_noexec.stderr.contains("Permission denied")
            || tmp_noexec.stderr.contains("Operation not permitted"),
        "expected noexec denial in /tmp, got: {}",
        tmp_noexec.stderr
    );

    // 3. Capabilities dropped (CapEff == 0) + Seccomp filtering active (Seccomp: 2) + NoNewPrivs: 1
    let status_rec = service
        .submit_execution(
            Uuid::new_v4(),
            &agent,
            req("/bin/cat", vec!["/proc/self/status"], None, vec![]),
            true,
        )
        .await
        .unwrap();
    assert_eq!(status_rec.state, ExecutionState::Completed);
    assert!(status_rec.stdout.contains("CapEff:\t0000000000000000"));
    assert!(status_rec.stdout.contains("NoNewPrivs:\t1"));
    assert!(status_rec.stdout.contains("Seccomp:\t2"));

    // 4. Network isolation check (only loopback interface present)
    let net_rec = service
        .submit_execution(
            Uuid::new_v4(),
            &agent,
            req("/bin/sh", vec!["-c", "ls /sys/class/net"], None, vec![]),
            true,
        )
        .await
        .unwrap();
    assert_eq!(net_rec.state, ExecutionState::Completed);
    assert_eq!(net_rec.stdout.trim(), "lo");

    // 5. Timeout termination + cleanup
    let timeout_rec = service
        .submit_execution(
            Uuid::new_v4(),
            &agent,
            req("/bin/sleep", vec!["30"], Some(400), vec![]),
            true,
        )
        .await
        .unwrap();
    assert_eq!(timeout_rec.state, ExecutionState::TimedOut);
    assert_eq!(timeout_rec.cleanup_status, CleanupStatus::Cleaned);

    // 6. PIDs limit containment (cannot exceed pids_limit = 16)
    let pids_rec = service
        .submit_execution(
            Uuid::new_v4(),
            &agent,
            req(
                "/bin/sh",
                vec!["-c", "for i in $(seq 1 40); do sleep 2 & done; wait"],
                Some(3000),
                vec![],
            ),
            true,
        )
        .await
        .unwrap();
    assert_ne!(
        pids_rec.state,
        ExecutionState::Rejected,
        "policy unexpectedly rejected pids test: {}",
        pids_rec.policy_reason
    );
    assert!(
        pids_rec.stderr.contains("Resource temporarily unavailable")
            || pids_rec.stderr.contains("can't fork")
            || pids_rec.state == ExecutionState::Failed,
        "expected pids_limit enforcement, got state={:?} stderr={}",
        pids_rec.state,
        pids_rec.stderr
    );
    assert_eq!(pids_rec.cleanup_status, CleanupStatus::Cleaned);

    // 7. Memory limit OOM enforcement (memory_mb = 32 -> allocate > 64 MiB)
    let oom_rec = service
        .submit_execution(
            Uuid::new_v4(),
            &agent,
            req(
                "/bin/sh",
                vec![
                    "-c",
                    "x=$(dd if=/dev/zero bs=1M count=64 2>/dev/null | base64)",
                ],
                Some(4000),
                vec![],
            ),
            true,
        )
        .await
        .unwrap();
    assert_eq!(oom_rec.state, ExecutionState::Failed);
    assert!(
        oom_rec.oom_killed || oom_rec.exit_code == Some(137),
        "expected OOM or SIGKILL 137, got oom_killed={} exit_code={:?} stderr={}",
        oom_rec.oom_killed,
        oom_rec.exit_code,
        oom_rec.stderr
    );
    assert_eq!(oom_rec.cleanup_status, CleanupStatus::Cleaned);

    let _ = fs::remove_dir_all(&ws);
}
