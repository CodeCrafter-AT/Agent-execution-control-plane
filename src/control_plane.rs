use crate::audit::AuditStore;
use crate::auth::{AgentIdentity, AgentRegistry};
use crate::config::ControlPlaneConfig;
use crate::domain::{ControlPlaneError, ExecutionId, ExecutionRequest, ValidatedExecutionRequest};
use crate::execution::ExecutionManager;
use crate::execution::state_machine::ExecutionRecord;
use crate::observability::ControlPlaneMetrics;
use crate::policy::{PolicyDecision, PolicyEngine, PolicyVerdict};
use crate::sandbox::SandboxRuntime;
use std::sync::Arc;
use uuid::Uuid;

/// Unified control-plane facade shared across HTTP API and MCP gateway.
/// Ensures identical authentication, validation, policy evaluation, execution,
/// persistent auditing, and Prometheus metrics collection.
pub struct ControlPlaneService {
    pub config: Arc<ControlPlaneConfig>,
    pub agents: AgentRegistry,
    pub policy: Arc<PolicyEngine>,
    pub executions: Arc<ExecutionManager>,
    pub metrics: Arc<ControlPlaneMetrics>,
}

impl ControlPlaneService {
    pub async fn new(
        config: ControlPlaneConfig,
        runtime: Arc<dyn SandboxRuntime>,
    ) -> Result<Self, ControlPlaneError> {
        let agents = AgentRegistry::from_config(&config.agents)?;
        let policy = PolicyEngine::from_config(config.policy.clone(), config.limits.clone())
            .map_err(|_| ControlPlaneError::Internal("invalid regex in validated policy config"))?;
        let audit = AuditStore::connect_and_migrate(&config.audit.database_url)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "failed to initialize SQLite audit store");
                ControlPlaneError::Internal("failed to initialize audit database")
            })?;
        let metrics = Arc::new(ControlPlaneMetrics::new());
        let config = Arc::new(config);
        let executions = Arc::new(ExecutionManager::new(
            Arc::clone(&config),
            runtime,
            audit,
            Arc::clone(&metrics),
        ));

        Ok(Self {
            config,
            agents,
            policy: Arc::new(policy),
            executions,
            metrics,
        })
    }

    pub fn authenticate(
        &self,
        authorization_header: Option<&str>,
        claimed_agent_id: Option<&str>,
    ) -> Result<AgentIdentity, ControlPlaneError> {
        self.agents
            .authenticate(authorization_header, claimed_agent_id)
    }

    pub fn validate_request(
        &self,
        request_id: Uuid,
        agent: &AgentIdentity,
        raw: ExecutionRequest,
    ) -> Result<ValidatedExecutionRequest, ControlPlaneError> {
        raw.validate(request_id, agent, &self.config.limits)
    }

    pub fn evaluate_policy(
        &self,
        agent: &AgentIdentity,
        validated: &ValidatedExecutionRequest,
    ) -> PolicyDecision {
        let decision = self.policy.evaluate(agent, validated);
        let label = match decision.verdict {
            PolicyVerdict::Allow => "allow",
            PolicyVerdict::Deny => "deny",
        };
        self.metrics.record_policy_decision(label);
        decision
    }

    /// Submit an execution request through validation, policy enforcement, and sandbox lifecycle.
    /// Rejected requests are persisted in the audit store.
    pub async fn submit_execution(
        &self,
        request_id: Uuid,
        agent: &AgentIdentity,
        raw: ExecutionRequest,
        wait: bool,
    ) -> Result<ExecutionRecord, ControlPlaneError> {
        let validated = self.validate_request(request_id, agent, raw)?;
        let decision = self.evaluate_policy(agent, &validated);
        let execution_id = ExecutionId::new();

        match decision.verdict {
            PolicyVerdict::Deny => {
                let rejected = self
                    .executions
                    .record_rejected(execution_id, agent, &validated, &decision)
                    .await;
                tracing::warn!(
                    %execution_id,
                    %request_id,
                    agent_id = %agent.id,
                    rule_id = %decision.explanation.rule_id,
                    code = %decision.explanation.code,
                    "execution request rejected by policy"
                );
                Ok(rejected)
            }
            PolicyVerdict::Allow => {
                let plan = decision.plan.clone().ok_or(ControlPlaneError::Internal(
                    "allow decision missing approved execution plan",
                ))?;
                self.executions
                    .submit_approved(execution_id, agent, &validated, &decision, plan, wait)
                    .await
            }
        }
    }

    pub async fn inspect_execution(
        &self,
        agent: &AgentIdentity,
        execution_id: ExecutionId,
    ) -> Result<ExecutionRecord, ControlPlaneError> {
        self.executions.get_execution(agent, execution_id).await
    }

    pub async fn list_executions(
        &self,
        agent: &AgentIdentity,
        limit: usize,
    ) -> Vec<ExecutionRecord> {
        self.executions.list_executions(agent, limit).await
    }

    pub async fn cancel_execution(
        &self,
        agent: &AgentIdentity,
        execution_id: ExecutionId,
    ) -> Result<ExecutionRecord, ControlPlaneError> {
        self.executions.cancel_execution(agent, execution_id).await
    }
}
