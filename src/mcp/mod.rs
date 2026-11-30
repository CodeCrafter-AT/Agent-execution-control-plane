pub mod tools;

use crate::auth::AgentIdentity;
use crate::control_plane::ControlPlaneService;
use anyhow::Context;
use rmcp::ServiceExt;
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use std::sync::Arc;
use tools::{ControlPlaneMcpServer, McpAuthMode};

/// Build the Streamable HTTP MCP Tower service mounted under `/mcp` on the Axum router.
/// Enforces configured body limits, DNS-rebinding host allowlist, and strict Origin rejection.
pub fn build_streamable_http_service(
    service: Arc<ControlPlaneService>,
) -> StreamableHttpService<ControlPlaneMcpServer, LocalSessionManager> {
    let mut cfg = StreamableHttpServerConfig::default().enforce_origin_validation();
    cfg.legacy_session_mode = false;
    cfg.json_response = true;
    cfg.max_request_body_bytes = service.config.server.max_request_body_bytes;

    StreamableHttpService::new(
        move || {
            Ok(ControlPlaneMcpServer::new(
                Arc::clone(&service),
                McpAuthMode::HttpRequestParts,
            ))
        },
        LocalSessionManager::default().into(),
        cfg,
    )
}

/// Serve the MCP gateway over `stdio` (newline-delimited JSON-RPC 2.0 on stdin/stdout).
/// All operational logs must be routed to `stderr` so `stdout` carries only valid MCP messages.
pub async fn serve_stdio(
    service: Arc<ControlPlaneService>,
    identity: AgentIdentity,
) -> anyhow::Result<()> {
    let server = ControlPlaneMcpServer::new(Arc::clone(&service), McpAuthMode::Fixed(identity));
    let running = server
        .serve(rmcp::transport::io::stdio())
        .await
        .context("failed to initialize MCP stdio transport")?;
    running
        .waiting()
        .await
        .context("MCP stdio server terminated with error")?;
    service.executions.shutdown().await;
    Ok(())
}
