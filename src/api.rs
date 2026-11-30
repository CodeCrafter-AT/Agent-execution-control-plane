use crate::auth::AgentIdentity;
use crate::config::ProfileTier;
use crate::control_plane::ControlPlaneService;
use crate::domain::{
    ControlPlaneError, ExecutionId, ExecutionRequest, ExecutionState, ValidatedExecutionRequest,
};
use crate::execution::state_machine::ExecutionRecord;
use crate::mcp::build_streamable_http_service;
use crate::policy::PolicyDecision;
use axum::extract::{DefaultBodyLimit, Path, Query, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::Duration;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer};
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;
use uuid::Uuid;

#[derive(Clone)]
pub struct AppState {
    pub service: Arc<ControlPlaneService>,
}

impl AppState {
    pub fn new(service: Arc<ControlPlaneService>) -> Self {
        Self { service }
    }
}

/// Build the HTTP control-plane router with request IDs, body limits,
/// request timeouts, and structured HTTP tracing (excluding sensitive headers).
pub fn build_router(state: AppState) -> Router {
    let max_body_bytes = state.service.config.server.max_request_body_bytes;
    let request_timeout = Duration::from_secs(state.service.config.server.request_timeout_secs);
    let mcp_service = build_streamable_http_service(Arc::clone(&state.service));

    let mcp_router = Router::new().nest_service("/mcp", mcp_service).route_layer(
        middleware::from_fn_with_state(state.clone(), require_agent_auth),
    );

    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/metrics", get(prometheus_metrics))
        .route("/v1/agent/whoami", get(whoami))
        .route("/v1/executions/validate", post(validate_execution_request))
        .route("/v1/policy/evaluate", post(evaluate_policy_endpoint))
        .route(
            "/v1/executions",
            post(submit_execution).get(list_executions),
        )
        .route("/v1/executions/{id}", get(inspect_execution))
        .route("/v1/executions/{id}/cancel", post(cancel_execution))
        .merge(mcp_router)
        .with_state(state)
        .layer(DefaultBodyLimit::max(max_body_bytes))
        .layer(RequestBodyLimitLayer::new(max_body_bytes))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            request_timeout,
        ))
        .layer(
            TraceLayer::new_for_http().make_span_with(|request: &Request| {
                let request_id = request
                    .headers()
                    .get("x-request-id")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("unknown");
                tracing::info_span!(
                    "http_request",
                    method = %request.method(),
                    uri = %request.uri().path(),
                    request_id = %request_id,
                )
            }),
        )
        .layer(PropagateRequestIdLayer::x_request_id())
        .layer(SetRequestIdLayer::x_request_id(MakeRequestUuid))
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    service: &'static str,
    version: &'static str,
}

async fn healthz() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        service: env!("CARGO_PKG_NAME"),
        version: env!("CARGO_PKG_VERSION"),
    })
}

#[derive(Serialize)]
struct ReadyResponse {
    status: &'static str,
    components: ReadyComponents,
}

#[derive(Serialize)]
struct ReadyComponents {
    config: &'static str,
    auth_registry: &'static str,
    policy_engine: &'static str,
    audit_store: &'static str,
    execution_runtime: &'static str,
}

async fn readyz(State(state): State<AppState>) -> impl IntoResponse {
    let runtime_healthy = state
        .service
        .executions
        .runtime_health_check()
        .await
        .is_ok();
    let audit_healthy = state.service.executions.audit_health_check().await.is_ok();
    let agents_ready = state.service.agents.agent_count() > 0;
    let runtime_status = if runtime_healthy {
        "ready"
    } else {
        "unavailable"
    };
    let audit_status = if audit_healthy {
        "ready"
    } else {
        "unavailable"
    };

    if !agents_ready || !runtime_healthy || !audit_healthy {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ReadyResponse {
                status: "not_ready",
                components: ReadyComponents {
                    config: "loaded",
                    auth_registry: if agents_ready { "ready" } else { "empty" },
                    policy_engine: "ready",
                    audit_store: audit_status,
                    execution_runtime: runtime_status,
                },
            }),
        );
    }

    (
        StatusCode::OK,
        Json(ReadyResponse {
            status: "ready",
            components: ReadyComponents {
                config: "loaded",
                auth_registry: "ready",
                policy_engine: "ready",
                audit_store: audit_status,
                execution_runtime: runtime_status,
            },
        }),
    )
}

async fn prometheus_metrics(State(state): State<AppState>) -> impl IntoResponse {
    let body = state.service.metrics.render_prometheus();
    (
        StatusCode::OK,
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
}

#[derive(Serialize)]
struct WhoAmIResponse {
    agent_id: String,
    display_name: String,
    max_profile: ProfileTier,
    allowed_permissions: Vec<String>,
}

async fn whoami(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<WhoAmIResponse>, ControlPlaneError> {
    let identity = authenticate_headers(&state.service, &headers)?;
    Ok(Json(WhoAmIResponse {
        agent_id: identity.id.to_string(),
        display_name: identity.display_name,
        max_profile: identity.max_profile,
        allowed_permissions: identity.allowed_permissions,
    }))
}

#[derive(Serialize)]
struct ValidateExecutionResponse {
    execution_id: ExecutionId,
    state: ExecutionState,
    validated_request: ValidatedExecutionRequest,
}

async fn validate_execution_request(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<ExecutionRequest>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<ValidateExecutionResponse>, ControlPlaneError> {
    let identity = authenticate_headers(&state.service, &headers)?;
    let request_id = extract_request_id(&headers);
    let Json(raw_req) = payload.map_err(map_json_rejection)?;

    let validated = state
        .service
        .validate_request(request_id, &identity, raw_req)?;

    Ok(Json(ValidateExecutionResponse {
        execution_id: ExecutionId::new(),
        state: ExecutionState::Validating,
        validated_request: validated,
    }))
}

async fn evaluate_policy_endpoint(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<ExecutionRequest>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<PolicyDecision>, ControlPlaneError> {
    let identity = authenticate_headers(&state.service, &headers)?;
    let request_id = extract_request_id(&headers);
    let Json(raw_req) = payload.map_err(map_json_rejection)?;

    let validated = state
        .service
        .validate_request(request_id, &identity, raw_req)?;
    let decision = state.service.evaluate_policy(&identity, &validated);

    Ok(Json(decision))
}

#[derive(Deserialize)]
struct SubmitQuery {
    #[serde(default)]
    mode: Option<String>,
}

async fn submit_execution(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<SubmitQuery>,
    payload: Result<Json<ExecutionRequest>, axum::extract::rejection::JsonRejection>,
) -> Result<impl IntoResponse, ControlPlaneError> {
    let identity = authenticate_headers(&state.service, &headers)?;
    let request_id = extract_request_id(&headers);
    let Json(raw_req) = payload.map_err(map_json_rejection)?;

    let wait = !matches!(query.mode.as_deref(), Some("async"));
    let record = state
        .service
        .submit_execution(request_id, &identity, raw_req, wait)
        .await?;

    let status = match record.state {
        ExecutionState::Rejected => StatusCode::FORBIDDEN,
        ExecutionState::Authorized | ExecutionState::Starting | ExecutionState::Running => {
            StatusCode::ACCEPTED
        }
        _ => StatusCode::OK,
    };

    Ok((status, Json(record)))
}

async fn inspect_execution(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<ExecutionRecord>, ControlPlaneError> {
    let identity = authenticate_headers(&state.service, &headers)?;
    let uuid = Uuid::parse_str(&id)
        .map_err(|_| ControlPlaneError::validation("id", "invalid_execution_id", "invalid UUID"))?;
    let record = state
        .service
        .inspect_execution(&identity, ExecutionId(uuid))
        .await?;
    Ok(Json(record))
}

#[derive(Deserialize)]
struct ListQuery {
    #[serde(default = "default_list_limit")]
    limit: usize,
}

const fn default_list_limit() -> usize {
    50
}

#[derive(Serialize)]
struct ListExecutionsResponse {
    executions: Vec<ExecutionRecord>,
}

async fn list_executions(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<ListQuery>,
) -> Result<Json<ListExecutionsResponse>, ControlPlaneError> {
    let identity = authenticate_headers(&state.service, &headers)?;
    let executions = state.service.list_executions(&identity, query.limit).await;
    Ok(Json(ListExecutionsResponse { executions }))
}

async fn cancel_execution(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<ExecutionRecord>, ControlPlaneError> {
    let identity = authenticate_headers(&state.service, &headers)?;
    let uuid = Uuid::parse_str(&id)
        .map_err(|_| ControlPlaneError::validation("id", "invalid_execution_id", "invalid UUID"))?;
    let record = state
        .service
        .cancel_execution(&identity, ExecutionId(uuid))
        .await?;
    Ok(Json(record))
}

async fn require_agent_auth(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Result<Response, ControlPlaneError> {
    let identity = authenticate_headers(&state.service, request.headers())?;
    request.extensions_mut().insert(identity);
    Ok(next.run(request).await)
}

fn map_json_rejection(rejection: axum::extract::rejection::JsonRejection) -> ControlPlaneError {
    if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
        return ControlPlaneError::PayloadTooLarge(
            "request body exceeds configured max_request_body_bytes",
        );
    }
    ControlPlaneError::validation("body", "malformed_json", rejection.body_text())
}

fn authenticate_headers(
    service: &ControlPlaneService,
    headers: &HeaderMap,
) -> Result<AgentIdentity, ControlPlaneError> {
    let auth_header = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    let claimed_agent_id = headers.get("x-agent-id").and_then(|v| v.to_str().ok());
    service.authenticate(auth_header, claimed_agent_id)
}

fn extract_request_id(headers: &HeaderMap) -> Uuid {
    headers
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| Uuid::parse_str(s).ok())
        .unwrap_or_else(Uuid::new_v4)
}
