#[path = "support/fake_sandbox.rs"]
mod fake_sandbox;

use agent_execution_control_plane::api::{AppState, build_router};
use agent_execution_control_plane::config::ControlPlaneConfig;
use agent_execution_control_plane::control_plane::ControlPlaneService;
use agent_execution_control_plane::domain::{ExecutionRequest, ExecutionState};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use fake_sandbox::{FakeBehavior, FakeSandboxRuntime};
use http_body_util::BodyExt;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tower::ServiceExt;
use uuid::Uuid;

fn audit_config(db_path: &Path) -> ControlPlaneConfig {
    let alpha_hash: String = Sha256::digest(b"audit-alpha-token")
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let db_url = format!("sqlite://{}", db_path.display());

    let toml = format!(
        r#"
[server]
bind_address = "127.0.0.1:0"
max_request_body_bytes = 65536
request_timeout_secs = 30

[logging]
level = "warn"
format = "json"

[audit]
database_url = "{db_url}"

[limits]
default_timeout_ms = 5000
max_timeout_ms = 20000
max_args = 8
max_arg_bytes = 256
max_env_vars = 4
max_env_value_bytes = 256
max_output_bytes = 65536
max_concurrent_executions = 4

[limits.default_profile]
cpu_millicores = 500
memory_mb = 256
pids_limit = 32
tmpfs_mb = 32

[limits.max_profile]
cpu_millicores = 1000
memory_mb = 512
pids_limit = 64
tmpfs_mb = 64

[policy]
default_network = "none"
default_image = "alpine:3.20"
allowed_images = ["alpine:3.20"]
denied_executables = ["/bin/sh"]

[[policy.rules]]
id = "allow-echo"
executable = "/bin/echo"
allowed_agents = ["agent-alpha"]
required_permissions = ["read_workspace"]
allow_no_args = true
allowed_arg_patterns = ["^[a-zA-Z0-9_-]+$"]
allowed_env_keys = ["APP_ENV_LABEL"]

[[agents]]
id = "agent-alpha"
display_name = "Audit Alpha"
token_sha256 = "{alpha_hash}"
enabled = true
max_profile = "default"
allowed_permissions = ["read_workspace"]
"#
    );

    ControlPlaneConfig::from_toml_str(&toml).unwrap()
}

#[tokio::test]
async fn audit_records_persist_across_restarts_without_leaking_env_values() {
    let tmp_dir = std::env::temp_dir().join(format!("aecp-audit-{}", Uuid::new_v4()));
    fs::create_dir_all(&tmp_dir).unwrap();
    let db_path = tmp_dir.join("audit.db");

    let secret_env_val = "SUPER_SENSITIVE_VALUE_DO_NOT_PERSIST_12345";

    let (completed_id, rejected_id) = {
        let fake = FakeSandboxRuntime::new(FakeBehavior::Success {
            stdout: b"persisted-stdout\n".to_vec(),
            stderr: vec![],
            delay: Duration::ZERO,
        });
        let svc = Arc::new(
            ControlPlaneService::new(audit_config(&db_path), fake)
                .await
                .unwrap(),
        );
        let agent = svc
            .authenticate(Some("Bearer audit-alpha-token"), None)
            .unwrap();

        let ok_rec = svc
            .submit_execution(
                Uuid::new_v4(),
                &agent,
                ExecutionRequest {
                    executable: "/bin/echo".to_string(),
                    args: vec!["ok".to_string()],
                    working_dir: None,
                    env: BTreeMap::from([(
                        "APP_ENV_LABEL".to_string(),
                        secret_env_val.to_string(),
                    )]),
                    resource_profile: None,
                    timeout_ms: None,
                    requested_permissions: vec!["read_workspace".to_string()],
                    image: None,
                    network_requested: false,
                    mounts: vec![],
                    approval_id: None,
                },
                true,
            )
            .await
            .unwrap();
        assert_eq!(ok_rec.state, ExecutionState::Completed);

        let rej_rec = svc
            .submit_execution(
                Uuid::new_v4(),
                &agent,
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
                true,
            )
            .await
            .unwrap();
        assert_eq!(rej_rec.state, ExecutionState::Rejected);

        // Verify /metrics renders Prometheus counters & gauges accurately.
        let app = build_router(AppState::new(Arc::clone(&svc)));
        let metrics_resp = app
            .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(metrics_resp.status(), StatusCode::OK);
        let metrics_text = String::from_utf8(
            metrics_resp
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(metrics_text.contains("aecp_active_executions"));
        assert!(metrics_text.contains("aecp_executions_total"));
        assert!(metrics_text.contains("aecp_policy_decisions_total"));

        (ok_rec.execution_id, rej_rec.execution_id)
    };

    // Re-open ControlPlaneService against the same SQLite DB (simulating restart).
    let fake2 = FakeSandboxRuntime::new(FakeBehavior::Success {
        stdout: vec![],
        stderr: vec![],
        delay: Duration::ZERO,
    });
    let svc2 = Arc::new(
        ControlPlaneService::new(audit_config(&db_path), fake2)
            .await
            .unwrap(),
    );
    let agent2 = svc2
        .authenticate(Some("Bearer audit-alpha-token"), None)
        .unwrap();

    let loaded_ok = svc2.inspect_execution(&agent2, completed_id).await.unwrap();
    assert_eq!(loaded_ok.state, ExecutionState::Completed);
    assert_eq!(loaded_ok.stdout, "persisted-stdout\n");
    assert!(!loaded_ok.transitions.is_empty());

    let loaded_rej = svc2.inspect_execution(&agent2, rejected_id).await.unwrap();
    assert_eq!(loaded_rej.state, ExecutionState::Rejected);

    let history = svc2.list_executions(&agent2, 10).await;
    assert_eq!(history.len(), 2);

    // Ensure sensitive env values and raw bearer tokens never landed in SQLite bytes.
    let db_bytes = fs::read(&db_path).unwrap();
    let db_lossy = String::from_utf8_lossy(&db_bytes);
    assert!(!db_lossy.contains(secret_env_val));
    assert!(!db_lossy.contains("audit-alpha-token"));

    let _ = fs::remove_dir_all(&tmp_dir);
}
