#[path = "support/fake_sandbox.rs"]
mod fake_sandbox;

use agent_execution_control_plane::api::{AppState, build_router};
use agent_execution_control_plane::config::ControlPlaneConfig;
use agent_execution_control_plane::control_plane::ControlPlaneService;
use agent_execution_control_plane::domain::{ExecutionRequest, ExecutionState};
use agent_execution_control_plane::execution::state_machine::CleanupStatus;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use fake_sandbox::{FakeBehavior, FakeSandboxRuntime};
use http_body_util::BodyExt;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tower::ServiceExt;
use uuid::Uuid;

fn test_config(
    max_concurrent: usize,
    max_output_bytes: usize,
    max_timeout_ms: u64,
) -> ControlPlaneConfig {
    let alpha_hash: String = Sha256::digest(b"alpha-token")
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let beta_hash: String = Sha256::digest(b"beta-token")
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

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
default_timeout_ms = 500
max_timeout_ms = {max_timeout_ms}
max_args = 8
max_arg_bytes = 256
max_env_vars = 4
max_env_value_bytes = 256
max_output_bytes = {max_output_bytes}
max_concurrent_executions = {max_concurrent}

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
allowed_agents = ["agent-alpha", "agent-beta"]
required_permissions = ["read_workspace"]
allow_no_args = true
allowed_arg_patterns = ["^[a-zA-Z0-9_-]+$"]

[[agents]]
id = "agent-alpha"
display_name = "Alpha"
token_sha256 = "{alpha_hash}"
enabled = true
max_profile = "default"
allowed_permissions = ["read_workspace"]

[[agents]]
id = "agent-beta"
display_name = "Beta"
token_sha256 = "{beta_hash}"
enabled = true
max_profile = "default"
allowed_permissions = ["read_workspace"]
"#
    );

    ControlPlaneConfig::from_toml_str(&toml).unwrap()
}

fn echo_request(timeout_ms: Option<u64>) -> ExecutionRequest {
    ExecutionRequest {
        executable: "/bin/echo".to_string(),
        args: vec!["hello".to_string()],
        working_dir: None,
        env: BTreeMap::new(),
        resource_profile: None,
        timeout_ms,
        requested_permissions: vec!["read_workspace".to_string()],
        image: None,
        network_requested: false,
        mounts: vec![],
        approval_id: None,
    }
}

#[tokio::test]
async fn completes_execution_truncates_output_and_cleans_up() {
    let fake = FakeSandboxRuntime::new(FakeBehavior::Success {
        stdout: b"0123456789ABCDEF".to_vec(),
        stderr: b"warn".to_vec(),
        delay: Duration::ZERO,
    });
    let service = Arc::new(
        ControlPlaneService::new(test_config(2, 8, 2000), fake.clone())
            .await
            .unwrap(),
    );
    let agent = service
        .authenticate(Some("Bearer alpha-token"), None)
        .unwrap();

    let rec = service
        .submit_execution(Uuid::new_v4(), &agent, echo_request(None), true)
        .await
        .unwrap();

    assert_eq!(rec.state, ExecutionState::Completed);
    assert_eq!(rec.exit_code, Some(0));
    assert_eq!(rec.stdout, "01234567");
    assert!(rec.stdout_truncated);
    assert_eq!(rec.stderr, "warn");
    assert!(!rec.stderr_truncated);
    assert_eq!(rec.cleanup_status, CleanupStatus::Cleaned);
    assert_eq!(fake.cleaned_handles.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn handles_oom_and_nonzero_exit_with_cleanup() {
    let fake_nonzero = FakeSandboxRuntime::new(FakeBehavior::ExitNonZero {
        code: 42,
        stderr: b"permission denied".to_vec(),
    });
    let service_nz = Arc::new(
        ControlPlaneService::new(test_config(2, 1024, 2000), fake_nonzero.clone())
            .await
            .unwrap(),
    );
    let agent = service_nz
        .authenticate(Some("Bearer alpha-token"), None)
        .unwrap();

    let rec_nz = service_nz
        .submit_execution(Uuid::new_v4(), &agent, echo_request(None), true)
        .await
        .unwrap();
    assert_eq!(rec_nz.state, ExecutionState::Failed);
    assert_eq!(rec_nz.exit_code, Some(42));
    assert!(!rec_nz.oom_killed);
    assert_eq!(rec_nz.stderr, "permission denied");
    assert_eq!(rec_nz.cleanup_status, CleanupStatus::Cleaned);

    let fake = FakeSandboxRuntime::new(FakeBehavior::OomKilled);
    let service = Arc::new(
        ControlPlaneService::new(test_config(2, 1024, 2000), fake.clone())
            .await
            .unwrap(),
    );
    let agent = service
        .authenticate(Some("Bearer alpha-token"), None)
        .unwrap();

    let rec = service
        .submit_execution(Uuid::new_v4(), &agent, echo_request(None), true)
        .await
        .unwrap();

    assert_eq!(rec.state, ExecutionState::Failed);
    assert!(rec.oom_killed);
    assert_eq!(rec.cleanup_status, CleanupStatus::Cleaned);
    assert_eq!(fake.cleaned_handles.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn enforces_timeout_terminates_and_cleans_up() {
    let fake = FakeSandboxRuntime::new(FakeBehavior::HangUntilCancelled);
    let service = Arc::new(
        ControlPlaneService::new(test_config(2, 1024, 2000), fake.clone())
            .await
            .unwrap(),
    );
    let agent = service
        .authenticate(Some("Bearer alpha-token"), None)
        .unwrap();

    let rec = service
        .submit_execution(Uuid::new_v4(), &agent, echo_request(Some(60)), true)
        .await
        .unwrap();

    assert_eq!(rec.state, ExecutionState::TimedOut);
    assert_eq!(rec.cleanup_status, CleanupStatus::Cleaned);
    assert_eq!(fake.terminated_handles.lock().unwrap().len(), 1);
    assert_eq!(fake.cleaned_handles.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn supports_async_cancel_and_cross_agent_isolation_over_http() {
    let fake = FakeSandboxRuntime::new(FakeBehavior::HangUntilCancelled);
    let service = Arc::new(
        ControlPlaneService::new(test_config(2, 1024, 5000), fake.clone())
            .await
            .unwrap(),
    );
    let app = build_router(AppState::new(service));

    let submit_resp = app
        .clone()
        .oneshot(
            Request::post("/v1/executions?mode=async")
                .header(header::AUTHORIZATION, "Bearer alpha-token")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "executable": "/bin/echo",
                        "args": ["running"],
                        "timeout_ms": 4000,
                        "requested_permissions": ["read_workspace"]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(submit_resp.status(), StatusCode::ACCEPTED);
    let body_bytes = submit_resp.into_body().collect().await.unwrap().to_bytes();
    let submitted: Value = serde_json::from_slice(&body_bytes).unwrap();
    let exec_id = submitted["execution_id"].as_str().unwrap().to_string();

    tokio::time::sleep(Duration::from_millis(40)).await;

    // Cross-agent cancel must be forbidden
    let forbidden_cancel = app
        .clone()
        .oneshot(
            Request::post(format!("/v1/executions/{exec_id}/cancel"))
                .header(header::AUTHORIZATION, "Bearer beta-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(forbidden_cancel.status(), StatusCode::FORBIDDEN);

    // Owner agent cancels successfully
    let cancel_resp = app
        .clone()
        .oneshot(
            Request::post(format!("/v1/executions/{exec_id}/cancel"))
                .header(header::AUTHORIZATION, "Bearer alpha-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cancel_resp.status(), StatusCode::OK);

    tokio::time::sleep(Duration::from_millis(60)).await;

    let inspect_resp = app
        .oneshot(
            Request::get(format!("/v1/executions/{exec_id}"))
                .header(header::AUTHORIZATION, "Bearer alpha-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(inspect_resp.status(), StatusCode::OK);
    let inspect_bytes = inspect_resp.into_body().collect().await.unwrap().to_bytes();
    let inspected: Value = serde_json::from_slice(&inspect_bytes).unwrap();
    assert_eq!(inspected["state"], "CANCELLED");
    assert_eq!(inspected["cleanup_status"], "cleaned");
    assert_eq!(fake.cleaned_handles.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn enforces_max_concurrent_executions_and_cleanup_failed_state() {
    let fake = FakeSandboxRuntime::new(FakeBehavior::Success {
        stdout: b"ok".to_vec(),
        stderr: vec![],
        delay: Duration::from_millis(60),
    });
    let service = Arc::new(
        ControlPlaneService::new(test_config(2, 1024, 2000), fake.clone())
            .await
            .unwrap(),
    );
    let agent = service
        .authenticate(Some("Bearer alpha-token"), None)
        .unwrap();

    let mut joins = Vec::new();
    for _ in 0..5 {
        let svc = Arc::clone(&service);
        let ag = agent.clone();
        joins.push(tokio::spawn(async move {
            svc.submit_execution(Uuid::new_v4(), &ag, echo_request(None), true)
                .await
                .unwrap()
        }));
    }
    for j in joins {
        let rec = j.await.unwrap();
        assert_eq!(rec.state, ExecutionState::Completed);
    }
    assert!(fake.peak_runs.load(Ordering::SeqCst) <= 2);

    // Verify cleanup failure surfaces CleanupFailed
    let fail_cleanup = FakeSandboxRuntime::with_cleanup_failure(FakeBehavior::Success {
        stdout: b"ok".to_vec(),
        stderr: vec![],
        delay: Duration::ZERO,
    });
    let svc2 = Arc::new(
        ControlPlaneService::new(test_config(2, 1024, 2000), fail_cleanup)
            .await
            .unwrap(),
    );
    let rec2 = svc2
        .submit_execution(Uuid::new_v4(), &agent, echo_request(None), true)
        .await
        .unwrap();
    assert_eq!(rec2.state, ExecutionState::CleanupFailed);
    assert!(matches!(rec2.cleanup_status, CleanupStatus::Failed(_)));
}
