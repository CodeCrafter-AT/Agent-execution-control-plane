#[path = "support/fake_sandbox.rs"]
mod fake_sandbox;

use agent_execution_control_plane::api::{AppState, build_router};
use agent_execution_control_plane::config::ControlPlaneConfig;
use agent_execution_control_plane::control_plane::ControlPlaneService;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use fake_sandbox::{FakeBehavior, FakeSandboxRuntime};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::Duration;
use tower::ServiceExt;

fn mcp_test_config() -> ControlPlaneConfig {
    let alpha_hash: String = Sha256::digest(b"mcp-alpha-token")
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

[[agents]]
id = "agent-alpha"
display_name = "MCP Alpha"
token_sha256 = "{alpha_hash}"
enabled = true
max_profile = "default"
allowed_permissions = ["read_workspace"]
"#
    );

    ControlPlaneConfig::from_toml_str(&toml).unwrap()
}

async fn post_mcp(
    app: &axum::Router,
    token: Option<&str>,
    session_id: Option<&str>,
    payload: Value,
) -> axum::response::Response {
    let mut builder = Request::post("/mcp")
        .header(header::HOST, "localhost")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream");
    if let Some(tok) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    if let Some(sid) = session_id {
        builder = builder.header("mcp-session-id", sid);
    }
    app.clone()
        .oneshot(builder.body(Body::from(payload.to_string())).unwrap())
        .await
        .unwrap()
}

async fn read_json(resp: axum::response::Response) -> Value {
    let status = resp.status();
    let ct = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8_lossy(&bytes);
    if ct.contains("text/event-stream") {
        let data_line = text
            .lines()
            .filter_map(|l| l.strip_prefix("data: ").or_else(|| l.strip_prefix("data:")))
            .map(str::trim)
            .find(|s| !s.is_empty())
            .unwrap_or_else(|| panic!("SSE without JSON data line (status={status}): {text}"));
        return serde_json::from_str(data_line)
            .unwrap_or_else(|e| panic!("bad SSE JSON ({e}): {data_line}"));
    }
    serde_json::from_slice(&bytes).unwrap_or_else(|e| {
        panic!("non-JSON MCP response (status={status}, ct={ct}, err={e}): {text}")
    })
}

#[tokio::test]
async fn mcp_endpoint_enforces_auth_and_routes_tools_through_policy_and_lifecycle() {
    let fake = FakeSandboxRuntime::new(FakeBehavior::Success {
        stdout: b"mcp-ok\n".to_vec(),
        stderr: vec![],
        delay: Duration::ZERO,
    });
    let service = Arc::new(
        ControlPlaneService::new(mcp_test_config(), fake)
            .await
            .unwrap(),
    );
    let app = build_router(AppState::new(service));

    // 1. Missing auth header -> 401 Unauthorized
    let unauth = post_mcp(
        &app,
        None,
        None,
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
    )
    .await;
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // 2. Initialize MCP session
    let init_resp = post_mcp(
        &app,
        Some("mcp-alpha-token"),
        None,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": { "name": "test-client", "version": "0.1.0" }
            }
        }),
    )
    .await;
    assert_eq!(init_resp.status(), StatusCode::OK);
    let session_id = init_resp
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(String::from);
    let init_json = read_json(init_resp).await;
    assert!(init_json["result"]["capabilities"]["tools"].is_object());

    // Send notifications/initialized
    let _ = post_mcp(
        &app,
        Some("mcp-alpha-token"),
        session_id.as_deref(),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
    )
    .await;

    // 3. List tools
    let list_resp = post_mcp(
        &app,
        Some("mcp-alpha-token"),
        session_id.as_deref(),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
    )
    .await;
    assert_eq!(list_resp.status(), StatusCode::OK);
    let list_json = read_json(list_resp).await;
    let tools = list_json["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert!(names.contains(&"execute_command"));
    assert!(names.contains(&"inspect_execution"));
    assert!(names.contains(&"cancel_execution"));
    assert!(names.contains(&"list_execution_history"));
    assert!(names.contains(&"validate_policy"));

    // 4. Policy denial via MCP validate_policy (no bypass!)
    let deny_resp = post_mcp(
        &app,
        Some("mcp-alpha-token"),
        session_id.as_deref(),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "validate_policy",
                "arguments": {
                    "executable": "/bin/sh",
                    "args": ["-c", "whoami"]
                }
            }
        }),
    )
    .await;
    assert_eq!(deny_resp.status(), StatusCode::OK);
    let deny_json = read_json(deny_resp).await;
    assert_eq!(deny_json["result"]["isError"], true);
    assert_eq!(deny_json["result"]["structuredContent"]["verdict"], "DENY");

    // 5. Allowed execution via MCP execute_command
    let exec_resp = post_mcp(
        &app,
        Some("mcp-alpha-token"),
        session_id.as_deref(),
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "execute_command",
                "arguments": {
                    "executable": "/bin/echo",
                    "args": ["hello"],
                    "requested_permissions": ["read_workspace"]
                }
            }
        }),
    )
    .await;
    assert_eq!(exec_resp.status(), StatusCode::OK);
    let exec_json = read_json(exec_resp).await;
    assert_eq!(exec_json["result"]["isError"], false);
    assert_eq!(
        exec_json["result"]["structuredContent"]["state"],
        "COMPLETED"
    );
    assert_eq!(
        exec_json["result"]["structuredContent"]["stdout"],
        "mcp-ok\n"
    );
    let exec_id = exec_json["result"]["structuredContent"]["execution_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 6. Inspect and list history via MCP
    let inspect_resp = post_mcp(
        &app,
        Some("mcp-alpha-token"),
        session_id.as_deref(),
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "inspect_execution",
                "arguments": { "execution_id": exec_id }
            }
        }),
    )
    .await;
    assert_eq!(inspect_resp.status(), StatusCode::OK);
    let inspect_json = read_json(inspect_resp).await;
    assert_eq!(
        inspect_json["result"]["structuredContent"]["state"],
        "COMPLETED"
    );

    let history_resp = post_mcp(
        &app,
        Some("mcp-alpha-token"),
        session_id.as_deref(),
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "list_execution_history",
                "arguments": { "limit": 10 }
            }
        }),
    )
    .await;
    assert_eq!(history_resp.status(), StatusCode::OK);
    let history_json = read_json(history_resp).await;
    assert_eq!(
        history_json["result"]["structuredContent"]["executions"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn mcp_supports_async_execute_and_cancel_execution() {
    let fake = FakeSandboxRuntime::new(FakeBehavior::HangUntilCancelled);
    let service = Arc::new(
        ControlPlaneService::new(mcp_test_config(), fake)
            .await
            .unwrap(),
    );
    let app = build_router(AppState::new(service));

    let init_resp = post_mcp(
        &app,
        Some("mcp-alpha-token"),
        None,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": { "name": "test-client", "version": "0.1.0" }
            }
        }),
    )
    .await;
    let session_id = init_resp
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(String::from);

    let _ = post_mcp(
        &app,
        Some("mcp-alpha-token"),
        session_id.as_deref(),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
    )
    .await;

    let start_resp = post_mcp(
        &app,
        Some("mcp-alpha-token"),
        session_id.as_deref(),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "execute_command",
                "arguments": {
                    "executable": "/bin/echo",
                    "args": ["hang"],
                    "requested_permissions": ["read_workspace"],
                    "wait": false
                }
            }
        }),
    )
    .await;
    let start_json = read_json(start_resp).await;
    let exec_id = start_json["result"]["structuredContent"]["execution_id"]
        .as_str()
        .unwrap()
        .to_string();

    tokio::time::sleep(Duration::from_millis(30)).await;

    let cancel_resp = post_mcp(
        &app,
        Some("mcp-alpha-token"),
        session_id.as_deref(),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "cancel_execution",
                "arguments": { "execution_id": exec_id }
            }
        }),
    )
    .await;
    assert_eq!(cancel_resp.status(), StatusCode::OK);

    tokio::time::sleep(Duration::from_millis(50)).await;

    let inspect_resp = post_mcp(
        &app,
        Some("mcp-alpha-token"),
        session_id.as_deref(),
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "inspect_execution",
                "arguments": { "execution_id": exec_id }
            }
        }),
    )
    .await;
    let inspect_json = read_json(inspect_resp).await;
    assert_eq!(
        inspect_json["result"]["structuredContent"]["state"],
        "CANCELLED"
    );
}
