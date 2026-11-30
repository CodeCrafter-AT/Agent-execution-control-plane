use crate::domain::{AgentId, ExecutionId, ExecutionState};
use crate::policy::PolicyVerdict;
use chrono::{DateTime, Utc};
use serde::Serialize;
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
#[error("invalid execution state transition from {from:?} to {to:?}")]
pub struct InvalidStateTransition {
    pub from: ExecutionState,
    pub to: ExecutionState,
}

#[derive(Debug, Clone, Serialize)]
pub struct StateTransitionRecord {
    pub from: Option<ExecutionState>,
    pub to: ExecutionState,
    pub at: DateTime<Utc>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanupStatus {
    Pending,
    NotNeeded,
    Cleaned,
    Failed(String),
}

/// Complete tracked lifecycle state of an execution request.
#[derive(Debug, Clone, Serialize)]
pub struct ExecutionRecord {
    pub execution_id: ExecutionId,
    pub request_id: Uuid,
    pub agent_id: AgentId,
    pub state: ExecutionState,
    pub executable: String,
    pub args: Vec<String>,
    pub image: String,
    pub rule_id: String,
    pub policy_verdict: PolicyVerdict,
    pub policy_reason: String,
    pub created_at: DateTime<Utc>,
    pub started_at: Option<DateTime<Utc>>,
    pub finished_at: Option<DateTime<Utc>>,
    pub exit_code: Option<i64>,
    pub oom_killed: bool,
    pub stdout: String,
    pub stderr: String,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub cleanup_status: CleanupStatus,
    pub failure_reason: Option<String>,
    pub transitions: Vec<StateTransitionRecord>,
}

impl ExecutionRecord {
    #[allow(clippy::too_many_arguments)]
    pub fn new_received(
        execution_id: ExecutionId,
        request_id: Uuid,
        agent_id: AgentId,
        executable: String,
        args: Vec<String>,
        image: String,
        rule_id: String,
        policy_verdict: PolicyVerdict,
        policy_reason: String,
    ) -> Self {
        let now = Utc::now();
        Self {
            execution_id,
            request_id,
            agent_id,
            state: ExecutionState::Received,
            executable,
            args,
            image,
            rule_id,
            policy_verdict,
            policy_reason,
            created_at: now,
            started_at: None,
            finished_at: None,
            exit_code: None,
            oom_killed: false,
            stdout: String::new(),
            stderr: String::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            cleanup_status: CleanupStatus::Pending,
            failure_reason: None,
            transitions: vec![StateTransitionRecord {
                from: None,
                to: ExecutionState::Received,
                at: now,
                detail: "request received".to_string(),
            }],
        }
    }

    pub fn transition(
        &mut self,
        to: ExecutionState,
        detail: impl Into<String>,
    ) -> Result<(), InvalidStateTransition> {
        if !is_valid_transition(self.state, to) {
            return Err(InvalidStateTransition {
                from: self.state,
                to,
            });
        }
        let now = Utc::now();
        let from = self.state;
        self.state = to;
        if to == ExecutionState::Running && self.started_at.is_none() {
            self.started_at = Some(now);
        }
        if is_terminal_state(to) && self.finished_at.is_none() {
            self.finished_at = Some(now);
        }
        self.transitions.push(StateTransitionRecord {
            from: Some(from),
            to,
            at: now,
            detail: detail.into(),
        });
        Ok(())
    }
}

pub const fn is_terminal_state(state: ExecutionState) -> bool {
    matches!(
        state,
        ExecutionState::Completed
            | ExecutionState::Rejected
            | ExecutionState::Failed
            | ExecutionState::TimedOut
            | ExecutionState::Cancelled
            | ExecutionState::CleanupFailed
    )
}

pub const fn is_valid_transition(from: ExecutionState, to: ExecutionState) -> bool {
    use ExecutionState::*;
    matches!(
        (from, to),
        (Received, Validating)
            | (Validating, Authorized)
            | (Validating, Rejected)
            | (Authorized, Starting)
            | (Authorized, Cancelled)
            | (Authorized, Failed)
            | (Starting, Running)
            | (Starting, Failed)
            | (Starting, TimedOut)
            | (Starting, Cancelled)
            | (Starting, CleanupFailed)
            | (Running, Completed)
            | (Running, Failed)
            | (Running, TimedOut)
            | (Running, Cancelled)
            | (Running, CleanupFailed)
            | (Completed, CleanupFailed)
            | (Failed, CleanupFailed)
            | (TimedOut, CleanupFailed)
            | (Cancelled, CleanupFailed)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_valid_and_rejects_invalid_transitions() {
        let mut rec = ExecutionRecord::new_received(
            ExecutionId::new(),
            Uuid::new_v4(),
            AgentId::new("agent-1").unwrap(),
            "/bin/ls".to_string(),
            vec![],
            "alpine:3.20".to_string(),
            "allow-ls".to_string(),
            PolicyVerdict::Allow,
            "ok".to_string(),
        );

        rec.transition(ExecutionState::Validating, "validating")
            .unwrap();
        rec.transition(ExecutionState::Authorized, "authorized")
            .unwrap();
        rec.transition(ExecutionState::Starting, "starting")
            .unwrap();
        rec.transition(ExecutionState::Running, "running").unwrap();
        rec.transition(ExecutionState::Completed, "done").unwrap();
        assert!(rec.started_at.is_some());
        assert!(rec.finished_at.is_some());

        // Cannot transition from Completed back to Running
        assert!(rec.transition(ExecutionState::Running, "illegal").is_err());

        // Cleanup failure after Completed can still surface CleanupFailed
        rec.transition(ExecutionState::CleanupFailed, "rm failed")
            .unwrap();
    }
}
