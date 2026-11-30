use agent_execution_control_plane::api::{AppState, build_router};
use agent_execution_control_plane::config::ControlPlaneConfig;
use agent_execution_control_plane::control_plane::ControlPlaneService;
use agent_execution_control_plane::sandbox::UnavailableSandboxRuntime;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tower::ServiceExt;

fn test_config() -> ControlPlaneConfig {
    let active_hash: [u8; 32] = Sha256::digest(b"active-test-token").into();
    let active_hex = active_hash
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();

    let disabled_hash: [u8; 32] = Sha256::digest(b"disabled-test-token").into();
    let disabled_hex = disabled_hash
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();

    let toml = format!(
        r#"
[server]
bind_address = "127.0.0.1:0"
max_request_body_bytes = 2048
request_timeout_secs = 10

[logging]
level = "warn"
format = "json"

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
id = "allow-ls"
executable = "/usr/bin/ls"
allowed_agents = ["agent-alpha"]
required_permissions = ["read_workspace"]
allow_no_args = true
allowed_arg_patterns = ["^-[la]{{1,2}}$"]

[[agents]]
id = "agent-alpha"
display_name = "Alpha Test Agent"
token_sha256 = "{active_hex}"
enabled = true
max_profile = "default"
allowed_permissions = ["read_workspace"]

[[agents]]
id = "agent-disabled"
display_name = "Disabled Agent"
token_sha256 = "{disabled_hex}"
enabled = false
max_profile = "default"
allowed_permissions = []
"#
    );

    ControlPlaneConfig::from_toml_str(&toml).expect("valid test config")
}

async fn read_json(resp: axum::response::Response) -> Value {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

async fn build_test_app() -> axum::Router {
    let service = Arc::new(
        ControlPlaneService::new(test_config(), Arc::new(UnavailableSandboxRuntime))
            .await
            .unwrap(),
    );
    build_router(AppState::new(service))
}

#[tokio::test]
async fn health_and_readiness_endpoints_work_without_sensitive_exposure() {
    let app = build_test_app().await;

    let health = app
        .clone()
        .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);
    assert!(health.headers().contains_key("x-request-id"));
    let health_json = read_json(health).await;
    assert_eq!(health_json["status"], "ok");
    assert_eq!(health_json["service"], "agent-execution-control-plane");

    let ready = app
        .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    // With UnavailableSandboxRuntime, /readyz honestly reports 503 not_ready.
    assert_eq!(ready.status(), StatusCode::SERVICE_UNAVAILABLE);
    let ready_json = read_json(ready).await;
    assert_eq!(ready_json["status"], "not_ready");
    assert_eq!(ready_json["components"]["policy_engine"], "ready");
    assert_eq!(ready_json["components"]["audit_store"], "ready");
    assert_eq!(ready_json["components"]["execution_runtime"], "unavailable");
}

#[tokio::test]
async fn whoami_enforces_agent_authentication_and_disabled_state() {
    let app = build_test_app().await;

    let unauth = app
        .clone()
        .oneshot(
            Request::get("/v1/agent/whoami")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    let disabled = app
        .clone()
        .oneshot(
            Request::get("/v1/agent/whoami")
                .header(header::AUTHORIZATION, "Bearer disabled-test-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(disabled.status(), StatusCode::FORBIDDEN);

    let mismatch = app
        .clone()
        .oneshot(
            Request::get("/v1/agent/whoami")
                .header(header::AUTHORIZATION, "Bearer active-test-token")
                .header("x-agent-id", "spoofed-agent")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mismatch.status(), StatusCode::FORBIDDEN);

    let ok = app
        .oneshot(
            Request::get("/v1/agent/whoami")
                .header(header::AUTHORIZATION, "Bearer active-test-token")
                .header("x-agent-id", "agent-alpha")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);
    let json = read_json(ok).await;
    assert_eq!(json["agent_id"], "agent-alpha");
    assert!(json.get("token_sha256").is_none());
}

#[tokio::test]
async fn validate_endpoint_accepts_valid_and_rejects_unsafe_requests() {
    let app = build_test_app().await;

    let valid_body = serde_json::json!({
        "executable": "/usr/bin/cat",
        "args": ["/workspace/README.md"],
        "working_dir": "/workspace",
        "env": { "LANG": "C.UTF-8" },
        "timeout_ms": 5000,
        "requested_permissions": ["read_workspace"]
    });

    let ok = app
        .clone()
        .oneshot(
            Request::post("/v1/executions/validate")
                .header(header::AUTHORIZATION, "Bearer active-test-token")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(valid_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);
    let ok_json = read_json(ok).await;
    assert_eq!(ok_json["state"], "VALIDATING");
    assert_eq!(ok_json["validated_request"]["executable"], "/usr/bin/cat");
    assert_eq!(
        ok_json["validated_request"]["env_keys"],
        serde_json::json!(["LANG"])
    );

    // Reject unknown JSON field (deny_unknown_fields)
    let unknown_field = serde_json::json!({
        "executable": "/usr/bin/ls",
        "bypass_policy": true
    });
    let rejected = app
        .clone()
        .oneshot(
            Request::post("/v1/executions/validate")
                .header(header::AUTHORIZATION, "Bearer active-test-token")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(unknown_field.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rejected.status(), StatusCode::BAD_REQUEST);

    // Reject path traversal
    let traversal = serde_json::json!({
        "executable": "/usr/bin/ls",
        "working_dir": "/workspace/../../etc"
    });
    let rejected_trav = app
        .clone()
        .oneshot(
            Request::post("/v1/executions/validate")
                .header(header::AUTHORIZATION, "Bearer active-test-token")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(traversal.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rejected_trav.status(), StatusCode::BAD_REQUEST);
    let trav_json = read_json(rejected_trav).await;
    assert_eq!(trav_json["error"]["code"], "path_traversal_disallowed");

    // Reject oversized body (> 2048 bytes configured in test_config)
    let oversized = serde_json::json!({
        "executable": "/usr/bin/echo",
        "args": ["a".repeat(3000)]
    });
    let too_large = app
        .oneshot(
            Request::post("/v1/executions/validate")
                .header(header::AUTHORIZATION, "Bearer active-test-token")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(oversized.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(too_large.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn policy_evaluate_and_executions_enforce_default_deny() {
    let app = build_test_app().await;

    // Allowed request on /v1/policy/evaluate
    let allowed = serde_json::json!({
        "executable": "/usr/bin/ls",
        "args": ["-la"],
        "requested_permissions": ["read_workspace"]
    });
    let eval_ok = app
        .clone()
        .oneshot(
            Request::post("/v1/policy/evaluate")
                .header(header::AUTHORIZATION, "Bearer active-test-token")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(allowed.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(eval_ok.status(), StatusCode::OK);
    let eval_json = read_json(eval_ok).await;
    assert_eq!(eval_json["verdict"], "ALLOW");
    assert_eq!(eval_json["explanation"]["rule_id"], "allow-ls");

    // Denied executable on /v1/executions returns 403 Forbidden and REJECTED state
    let denied = serde_json::json!({
        "executable": "/bin/sh",
        "args": ["-c", "id"]
    });
    let exec_denied = app
        .clone()
        .oneshot(
            Request::post("/v1/executions")
                .header(header::AUTHORIZATION, "Bearer active-test-token")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(denied.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(exec_denied.status(), StatusCode::FORBIDDEN);
    let denied_json = read_json(exec_denied).await;
    assert_eq!(denied_json["state"], "REJECTED");

    // Allowed executable with UnavailableSandboxRuntime finishes in FAILED state cleanly
    let exec_allowed = app
        .oneshot(
            Request::post("/v1/executions")
                .header(header::AUTHORIZATION, "Bearer active-test-token")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(allowed.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(exec_allowed.status(), StatusCode::OK);
    let failed_json = read_json(exec_allowed).await;
    assert_eq!(failed_json["state"], "FAILED");
}
