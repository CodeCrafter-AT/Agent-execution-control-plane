pub mod state_machine;

use crate::audit::AuditStore;
use crate::auth::AgentIdentity;
use crate::config::ControlPlaneConfig;
use crate::domain::{ControlPlaneError, ExecutionId, ExecutionState, ValidatedExecutionRequest};
use crate::execution::state_machine::{CleanupStatus, ExecutionRecord, is_terminal_state};
use crate::observability::ControlPlaneMetrics;
use crate::policy::{ApprovedExecutionPlan, PolicyDecision, PolicyVerdict};
use crate::sandbox::{CancelSignal, SandboxHandle, SandboxRuntime};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, RwLock, Semaphore};
use tokio::task::JoinHandle;

/// Manages execution scheduling, state transitions, concurrency bounds, timeouts,
/// cooperative cancellation, persistent audit writes, metrics, and guaranteed cleanup.
pub struct ExecutionManager {
    config: Arc<ControlPlaneConfig>,
    runtime: Arc<dyn SandboxRuntime>,
    audit: AuditStore,
    metrics: Arc<ControlPlaneMetrics>,
    concurrency_semaphore: Arc<Semaphore>,
    records: Arc<RwLock<HashMap<ExecutionId, ExecutionRecord>>>,
    cancellations: Arc<RwLock<HashMap<ExecutionId, CancelSignal>>>,
    active_tasks: Arc<Mutex<HashMap<ExecutionId, JoinHandle<()>>>>,
}

impl ExecutionManager {
    pub fn new(
        config: Arc<ControlPlaneConfig>,
        runtime: Arc<dyn SandboxRuntime>,
        audit: AuditStore,
        metrics: Arc<ControlPlaneMetrics>,
    ) -> Self {
        let max_concurrent = config.limits.max_concurrent_executions;
        Self {
            config,
            runtime,
            audit,
            metrics,
            concurrency_semaphore: Arc::new(Semaphore::new(max_concurrent)),
            records: Arc::new(RwLock::new(HashMap::new())),
            cancellations: Arc::new(RwLock::new(HashMap::new())),
            active_tasks: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn runtime_name(&self) -> &'static str {
        self.runtime.runtime_name()
    }

    pub async fn runtime_health_check(&self) -> Result<(), String> {
        self.runtime.health_check().await.map_err(|e| e.to_string())
    }

    pub async fn audit_health_check(&self) -> Result<(), String> {
        self.audit.health_check().await.map_err(|e| e.to_string())
    }

    /// Record a rejected request persistently without invoking the sandbox runtime.
    pub async fn record_rejected(
        &self,
        execution_id: ExecutionId,
        agent: &AgentIdentity,
        req: &ValidatedExecutionRequest,
        decision: &PolicyDecision,
    ) -> ExecutionRecord {
        let mut record = ExecutionRecord::new_received(
            execution_id,
            req.request_id,
            agent.id.clone(),
            req.executable.clone(),
            req.args.clone(),
            req.image
                .clone()
                .unwrap_or_else(|| self.config.policy.default_image.clone()),
            decision.explanation.rule_id.clone(),
            decision.verdict,
            decision.explanation.reason.clone(),
        );
        let _ = record.transition(ExecutionState::Validating, "structural validation complete");
        let _ = record.transition(
            ExecutionState::Rejected,
            format!(
                "policy denied ({}): {}",
                decision.explanation.code, decision.explanation.reason
            ),
        );
        record.cleanup_status = CleanupStatus::NotNeeded;
        record.failure_reason = Some(decision.explanation.reason.clone());

        self.records
            .write()
            .await
            .insert(execution_id, record.clone());
        self.persist_record(&record, &req.env_keys).await;
        self.metrics.record_outcome("rejected", None);
        record
    }

    /// Schedule an approved execution. If `wait` is true, awaits completion while
    /// preserving background cleanup if the caller disconnects.
    pub async fn submit_approved(
        self: &Arc<Self>,
        execution_id: ExecutionId,
        agent: &AgentIdentity,
        req: &ValidatedExecutionRequest,
        decision: &PolicyDecision,
        plan: ApprovedExecutionPlan,
        wait: bool,
    ) -> Result<ExecutionRecord, ControlPlaneError> {
        if decision.verdict != PolicyVerdict::Allow {
            return Err(ControlPlaneError::Internal(
                "attempted to schedule unapproved execution plan",
            ));
        }

        let mut record = ExecutionRecord::new_received(
            execution_id,
            req.request_id,
            agent.id.clone(),
            plan.executable.clone(),
            plan.args.clone(),
            plan.image.clone(),
            plan.rule_id.clone(),
            decision.verdict,
            decision.explanation.reason.clone(),
        );
        record
            .transition(ExecutionState::Validating, "structural validation complete")
            .map_err(|_| ControlPlaneError::Internal("invalid initial state transition"))?;
        record
            .transition(
                ExecutionState::Authorized,
                format!("approved by rule '{}'", plan.rule_id),
            )
            .map_err(|_| ControlPlaneError::Internal("invalid authorization state transition"))?;

        let cancel = CancelSignal::new();
        self.records
            .write()
            .await
            .insert(execution_id, record.clone());
        self.persist_record(&record, &plan.env_keys).await;
        self.cancellations
            .write()
            .await
            .insert(execution_id, cancel.clone());

        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let manager = Arc::clone(self);
        let handle = tokio::spawn(async move {
            manager
                .run_execution_lifecycle(execution_id, plan, cancel)
                .await;
            let _ = done_tx.send(());
        });

        self.active_tasks.lock().await.insert(execution_id, handle);

        if wait {
            let _ = done_rx.await;
            self.records
                .read()
                .await
                .get(&execution_id)
                .cloned()
                .ok_or(ControlPlaneError::Internal("execution record missing"))
        } else {
            Ok(record)
        }
    }

    async fn run_execution_lifecycle(
        &self,
        execution_id: ExecutionId,
        plan: ApprovedExecutionPlan,
        cancel: CancelSignal,
    ) {
        let deadline = Duration::from_millis(plan.timeout_ms);
        let max_output_bytes = self.config.limits.max_output_bytes;
        let env_keys = plan.env_keys.clone();

        // Acquire concurrency permit while honoring cancellation.
        let permit = tokio::select! {
            _ = cancel.cancelled() => {
                self.finish_without_sandbox(
                    execution_id,
                    ExecutionState::Cancelled,
                    "cancelled before execution slot acquired",
                    &env_keys,
                    "cancelled",
                ).await;
                self.remove_tracking(execution_id).await;
                return;
            }
            permit = self.concurrency_semaphore.clone().acquire_owned() => {
                match permit {
                    Ok(p) => p,
                    Err(_) => {
                        self.finish_without_sandbox(
                            execution_id,
                            ExecutionState::Failed,
                            "concurrency semaphore closed",
                            &env_keys,
                            "failed",
                        ).await;
                        self.remove_tracking(execution_id).await;
                        return;
                    }
                }
            }
        };

        self.metrics.inc_active();
        let started_clock = Instant::now();

        self.transition_record(
            execution_id,
            ExecutionState::Starting,
            "acquired execution slot; preparing sandbox",
        )
        .await;

        let prepare_res = tokio::select! {
            _ = cancel.cancelled() => {
                self.finish_without_sandbox(
                    execution_id,
                    ExecutionState::Cancelled,
                    "cancelled during sandbox preparation",
                    &env_keys,
                    "cancelled",
                ).await;
                self.metrics.dec_active();
                drop(permit);
                self.remove_tracking(execution_id).await;
                return;
            }
            _ = tokio::time::sleep(deadline) => {
                self.finish_without_sandbox(
                    execution_id,
                    ExecutionState::TimedOut,
                    format!("timed out preparing sandbox after {}ms", plan.timeout_ms),
                    &env_keys,
                    "timed_out",
                ).await;
                self.metrics.dec_active();
                drop(permit);
                self.remove_tracking(execution_id).await;
                return;
            }
            res = self.runtime.prepare(execution_id, &plan) => res,
        };

        let sandbox_handle: SandboxHandle = match prepare_res {
            Ok(h) => h,
            Err(err) => {
                self.finish_without_sandbox(
                    execution_id,
                    ExecutionState::Failed,
                    format!("sandbox prepare failed: {err}"),
                    &env_keys,
                    "failed",
                )
                .await;
                self.metrics.dec_active();
                drop(permit);
                self.remove_tracking(execution_id).await;
                return;
            }
        };

        self.transition_record(
            execution_id,
            ExecutionState::Running,
            format!("sandbox '{}' running", sandbox_handle.id),
        )
        .await;

        let run_cancel = cancel.clone();
        tokio::select! {
            res = self.runtime.run(&sandbox_handle, max_output_bytes, run_cancel) => {
                match res {
                    Ok(outcome) => {
                        let mut records = self.records.write().await;
                        if let Some(rec) = records.get_mut(&execution_id) {
                            rec.exit_code = outcome.exit_code;
                            rec.oom_killed = outcome.oom_killed;
                            rec.stdout = String::from_utf8_lossy(&outcome.stdout).into_owned();
                            rec.stderr = String::from_utf8_lossy(&outcome.stderr).into_owned();
                            rec.stdout_truncated = outcome.stdout_truncated;
                            rec.stderr_truncated = outcome.stderr_truncated;

                            if cancel.is_cancelled() {
                                rec.failure_reason = Some("execution cancelled".to_string());
                                let _ = rec.transition(ExecutionState::Cancelled, "execution cancelled");
                            } else if outcome.oom_killed {
                                let msg = "process killed by cgroup OOM limit".to_string();
                                rec.failure_reason = Some(msg.clone());
                                let _ = rec.transition(ExecutionState::Failed, msg);
                            } else if outcome.exit_code == Some(0) {
                                let _ = rec.transition(ExecutionState::Completed, "exit code 0");
                            } else {
                                let msg = format!("process exited with code {:?}", outcome.exit_code);
                                rec.failure_reason = Some(msg.clone());
                                let _ = rec.transition(ExecutionState::Failed, msg);
                            }
                        }
                    }
                    Err(err) => {
                        let mut records = self.records.write().await;
                        if let Some(rec) = records.get_mut(&execution_id) {
                            let msg = format!("sandbox execution error: {err}");
                            rec.failure_reason = Some(msg.clone());
                            let _ = rec.transition(ExecutionState::Failed, msg);
                        }
                    }
                }
            }
            _ = tokio::time::sleep(deadline) => {
                cancel.cancel();
                let _ = self.runtime.terminate(&sandbox_handle).await;
                let mut records = self.records.write().await;
                if let Some(rec) = records.get_mut(&execution_id) {
                    let msg = format!("execution exceeded {}ms timeout", plan.timeout_ms);
                    rec.failure_reason = Some(msg.clone());
                    let _ = rec.transition(ExecutionState::TimedOut, msg);
                }
            }
            _ = cancel.cancelled() => {
                let _ = self.runtime.terminate(&sandbox_handle).await;
                let mut records = self.records.write().await;
                if let Some(rec) = records.get_mut(&execution_id) {
                    let msg = "execution cancelled by operator or shutdown".to_string();
                    rec.failure_reason = Some(msg.clone());
                    let _ = rec.transition(ExecutionState::Cancelled, msg);
                }
            }
        }

        // Guaranteed sandbox cleanup regardless of completion, failure, timeout, or cancellation.
        let cleanup_res = self.runtime.cleanup(&sandbox_handle).await;
        let final_snapshot = {
            let mut records = self.records.write().await;
            if let Some(rec) = records.get_mut(&execution_id) {
                match cleanup_res {
                    Ok(()) => {
                        rec.cleanup_status = CleanupStatus::Cleaned;
                    }
                    Err(err) => {
                        tracing::error!(%execution_id, error = %err, "sandbox cleanup failed");
                        self.metrics.record_cleanup_failure();
                        let msg = err.to_string();
                        rec.cleanup_status = CleanupStatus::Failed(msg.clone());
                        let _ = rec.transition(
                            ExecutionState::CleanupFailed,
                            format!("sandbox cleanup failed: {msg}"),
                        );
                    }
                }
                Some(rec.clone())
            } else {
                None
            }
        };

        if let Some(rec) = final_snapshot {
            let elapsed_secs = started_clock.elapsed().as_secs_f64();
            let outcome_label = match rec.state {
                ExecutionState::Completed => "completed",
                ExecutionState::Rejected => "rejected",
                ExecutionState::TimedOut => "timed_out",
                ExecutionState::Cancelled => "cancelled",
                ExecutionState::CleanupFailed => "cleanup_failed",
                _ => "failed",
            };
            self.metrics
                .record_outcome(outcome_label, Some(elapsed_secs));
            self.persist_record(&rec, &env_keys).await;
        }

        self.metrics.dec_active();
        drop(permit);
        self.remove_tracking(execution_id).await;
    }

    async fn transition_record(
        &self,
        execution_id: ExecutionId,
        to: ExecutionState,
        detail: impl Into<String>,
    ) {
        let mut records = self.records.write().await;
        if let Some(rec) = records.get_mut(&execution_id)
            && let Err(e) = rec.transition(to, detail)
        {
            tracing::warn!(%execution_id, error = %e, "unexpected state transition attempt");
        }
    }

    async fn finish_without_sandbox(
        &self,
        execution_id: ExecutionId,
        to: ExecutionState,
        reason: impl Into<String>,
        env_keys: &[String],
        metric_outcome: &'static str,
    ) {
        let reason = reason.into();
        let snapshot = {
            let mut records = self.records.write().await;
            if let Some(rec) = records.get_mut(&execution_id) {
                rec.cleanup_status = CleanupStatus::NotNeeded;
                rec.failure_reason = Some(reason.clone());
                let _ = rec.transition(to, reason);
                Some(rec.clone())
            } else {
                None
            }
        };
        if let Some(rec) = snapshot {
            self.metrics.record_outcome(metric_outcome, None);
            self.persist_record(&rec, env_keys).await;
        }
    }

    async fn persist_record(&self, rec: &ExecutionRecord, env_keys: &[String]) {
        if let Err(err) = self.audit.save_execution(rec, env_keys).await {
            tracing::error!(execution_id = %rec.execution_id, error = %err, "failed to persist audit record");
            self.metrics.record_audit_write_error();
        }
    }

    async fn remove_tracking(&self, execution_id: ExecutionId) {
        self.cancellations.write().await.remove(&execution_id);
        self.active_tasks.lock().await.remove(&execution_id);
    }

    pub async fn get_execution(
        &self,
        agent: &AgentIdentity,
        execution_id: ExecutionId,
    ) -> Result<ExecutionRecord, ControlPlaneError> {
        if let Some(rec) = self.records.read().await.get(&execution_id).cloned() {
            if rec.agent_id != agent.id {
                return Err(ControlPlaneError::Forbidden(
                    "execution belongs to a different agent".to_string(),
                ));
            }
            return Ok(rec);
        }

        let persisted = self.audit.get_execution(execution_id).await.map_err(|e| {
            tracing::error!(%execution_id, error = %e, "audit read error");
            ControlPlaneError::Internal("failed to query persistent audit store")
        })?;

        let rec = persisted.ok_or_else(|| {
            ControlPlaneError::NotFound(format!("execution {execution_id} not found"))
        })?;
        if rec.agent_id != agent.id {
            return Err(ControlPlaneError::Forbidden(
                "execution belongs to a different agent".to_string(),
            ));
        }
        Ok(rec)
    }

    pub async fn list_executions(
        &self,
        agent: &AgentIdentity,
        limit: usize,
    ) -> Vec<ExecutionRecord> {
        match self.audit.list_executions(&agent.id, limit).await {
            Ok(rows) => rows,
            Err(err) => {
                tracing::error!(agent_id = %agent.id, error = %err, "audit list failed; falling back to in-memory cache");
                self.metrics.record_audit_write_error();
                let records = self.records.read().await;
                let mut list: Vec<ExecutionRecord> = records
                    .values()
                    .filter(|r| r.agent_id == agent.id)
                    .cloned()
                    .collect();
                list.sort_by_key(|a| std::cmp::Reverse(a.created_at));
                list.truncate(limit.clamp(1, 200));
                list
            }
        }
    }

    pub async fn cancel_execution(
        &self,
        agent: &AgentIdentity,
        execution_id: ExecutionId,
    ) -> Result<ExecutionRecord, ControlPlaneError> {
        let current = self.get_execution(agent, execution_id).await?;
        if is_terminal_state(current.state) {
            return Ok(current);
        }
        if let Some(cancel) = self.cancellations.read().await.get(&execution_id) {
            cancel.cancel();
        }
        self.get_execution(agent, execution_id).await
    }

    pub async fn active_count(&self) -> usize {
        self.active_tasks.lock().await.len()
    }

    /// Cancel all in-flight executions and await cleanup up to a bounded grace window.
    pub async fn shutdown(&self) {
        let signals: Vec<CancelSignal> =
            self.cancellations.read().await.values().cloned().collect();
        for sig in signals {
            sig.cancel();
        }

        let tasks: Vec<(ExecutionId, JoinHandle<()>)> = {
            let mut guard = self.active_tasks.lock().await;
            guard.drain().collect()
        };

        if tasks.is_empty() {
            return;
        }

        tracing::info!(
            count = tasks.len(),
            "draining active executions for shutdown"
        );
        let _ = tokio::time::timeout(Duration::from_secs(10), async {
            for (_, handle) in tasks {
                let _ = handle.await;
            }
        })
        .await;
    }
}
