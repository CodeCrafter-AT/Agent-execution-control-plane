use crate::domain::{AgentId, ExecutionId, ExecutionState};
use crate::execution::state_machine::{CleanupStatus, ExecutionRecord, StateTransitionRecord};
use crate::policy::PolicyVerdict;
use chrono::{DateTime, Utc};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
use sqlx::{Row, SqlitePool};
use std::str::FromStr;
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum AuditError {
    #[error("invalid audit database URL '{url}': {reason}")]
    InvalidDatabaseUrl { url: String, reason: String },
    #[error("audit database operation failed: {0}")]
    Database(#[from] sqlx::Error),
    #[error("audit database migration failed: {0}")]
    Migration(#[from] sqlx::migrate::MigrateError),
    #[error("corrupted audit record: {0}")]
    CorruptRecord(String),
}

/// Persistent SQLite audit store recording executions, policy decisions,
/// lifecycle state transitions, and cleanup outcomes (never raw secret values).
#[derive(Clone)]
pub struct AuditStore {
    pool: SqlitePool,
}

impl AuditStore {
    pub async fn connect_and_migrate(database_url: &str) -> Result<Self, AuditError> {
        let is_memory = database_url == "sqlite::memory:" || database_url.contains("mode=memory");

        if !is_memory
            && let Some(file_part) = database_url.strip_prefix("sqlite://")
            && let Some(parent) = std::path::Path::new(file_part).parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|e| AuditError::InvalidDatabaseUrl {
                url: database_url.to_string(),
                reason: format!("failed to create parent directory: {e}"),
            })?;
        }

        let mut opts = SqliteConnectOptions::from_str(database_url)
            .map_err(|e| AuditError::InvalidDatabaseUrl {
                url: database_url.to_string(),
                reason: e.to_string(),
            })?
            .create_if_missing(true)
            .foreign_keys(true);

        if !is_memory {
            opts = opts.journal_mode(SqliteJournalMode::Wal);
        }

        let max_conns = if is_memory { 1 } else { 5 };
        let pool = SqlitePoolOptions::new()
            .max_connections(max_conns)
            .connect_with(opts)
            .await?;

        sqlx::migrate!("./migrations").run(&pool).await?;
        Ok(Self { pool })
    }

    pub async fn health_check(&self) -> Result<(), AuditError> {
        sqlx::query("SELECT 1").execute(&self.pool).await?;
        Ok(())
    }

    /// Persist or update an execution record and synchronize its transition log atomically.
    /// Stores only environment variable key names, never values.
    pub async fn save_execution(
        &self,
        record: &ExecutionRecord,
        env_keys: &[String],
    ) -> Result<(), AuditError> {
        let mut tx = self.pool.begin().await?;

        let exec_id = record.execution_id.to_string();
        let req_id = record.request_id.to_string();
        let args_json = serde_json::to_string(&record.args).unwrap_or_else(|_| "[]".to_string());
        let env_keys_json = serde_json::to_string(env_keys).unwrap_or_else(|_| "[]".to_string());
        let verdict_str = serialize_verdict(record.policy_verdict);
        let state_str = serialize_state(record.state);
        let created_at = record.created_at.to_rfc3339();
        let started_at = record.started_at.map(|t| t.to_rfc3339());
        let finished_at = record.finished_at.map(|t| t.to_rfc3339());
        let cleanup_str = serialize_cleanup(&record.cleanup_status);

        sqlx::query(
            r#"
            INSERT INTO executions (
                execution_id, request_id, agent_id, executable, args_json, image,
                rule_id, policy_verdict, policy_reason, state, created_at, started_at,
                finished_at, exit_code, oom_killed, stdout, stderr, stdout_truncated,
                stderr_truncated, cleanup_status, failure_reason, env_keys_json
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6,
                ?7, ?8, ?9, ?10, ?11, ?12,
                ?13, ?14, ?15, ?16, ?17, ?18,
                ?19, ?20, ?21, ?22
            )
            ON CONFLICT(execution_id) DO UPDATE SET
                state = excluded.state,
                started_at = excluded.started_at,
                finished_at = excluded.finished_at,
                exit_code = excluded.exit_code,
                oom_killed = excluded.oom_killed,
                stdout = excluded.stdout,
                stderr = excluded.stderr,
                stdout_truncated = excluded.stdout_truncated,
                stderr_truncated = excluded.stderr_truncated,
                cleanup_status = excluded.cleanup_status,
                failure_reason = excluded.failure_reason
            "#,
        )
        .bind(&exec_id)
        .bind(&req_id)
        .bind(record.agent_id.as_str())
        .bind(&record.executable)
        .bind(&args_json)
        .bind(&record.image)
        .bind(&record.rule_id)
        .bind(verdict_str)
        .bind(&record.policy_reason)
        .bind(state_str)
        .bind(&created_at)
        .bind(&started_at)
        .bind(&finished_at)
        .bind(record.exit_code)
        .bind(i64::from(record.oom_killed))
        .bind(&record.stdout)
        .bind(&record.stderr)
        .bind(i64::from(record.stdout_truncated))
        .bind(i64::from(record.stderr_truncated))
        .bind(&cleanup_str)
        .bind(&record.failure_reason)
        .bind(&env_keys_json)
        .execute(&mut *tx)
        .await?;

        sqlx::query("DELETE FROM execution_transitions WHERE execution_id = ?1")
            .bind(&exec_id)
            .execute(&mut *tx)
            .await?;

        for tr in &record.transitions {
            let from_s = tr.from.map(serialize_state);
            let to_s = serialize_state(tr.to);
            sqlx::query(
                r#"
                INSERT INTO execution_transitions (
                    execution_id, from_state, to_state, transitioned_at, detail
                ) VALUES (?1, ?2, ?3, ?4, ?5)
                "#,
            )
            .bind(&exec_id)
            .bind(from_s)
            .bind(to_s)
            .bind(tr.at.to_rfc3339())
            .bind(&tr.detail)
            .execute(&mut *tx)
            .await?;
        }

        tx.commit().await?;
        Ok(())
    }

    pub async fn get_execution(
        &self,
        execution_id: ExecutionId,
    ) -> Result<Option<ExecutionRecord>, AuditError> {
        let exec_str = execution_id.to_string();
        let row = sqlx::query(
            r#"
            SELECT execution_id, request_id, agent_id, executable, args_json, image,
                   rule_id, policy_verdict, policy_reason, state, created_at, started_at,
                   finished_at, exit_code, oom_killed, stdout, stderr, stdout_truncated,
                   stderr_truncated, cleanup_status, failure_reason
            FROM executions
            WHERE execution_id = ?1
            "#,
        )
        .bind(&exec_str)
        .fetch_optional(&self.pool)
        .await?;

        let Some(row) = row else {
            return Ok(None);
        };

        let transitions = self.load_transitions(&exec_str).await?;
        let record = row_to_record(&row, transitions)?;
        Ok(Some(record))
    }

    pub async fn list_executions(
        &self,
        agent_id: &AgentId,
        limit: usize,
    ) -> Result<Vec<ExecutionRecord>, AuditError> {
        let capped = (limit.clamp(1, 200)) as i64;
        let rows = sqlx::query(
            r#"
            SELECT execution_id, request_id, agent_id, executable, args_json, image,
                   rule_id, policy_verdict, policy_reason, state, created_at, started_at,
                   finished_at, exit_code, oom_killed, stdout, stderr, stdout_truncated,
                   stderr_truncated, cleanup_status, failure_reason
            FROM executions
            WHERE agent_id = ?1
            ORDER BY created_at DESC
            LIMIT ?2
            "#,
        )
        .bind(agent_id.as_str())
        .bind(capped)
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let exec_str: String = row.try_get("execution_id")?;
            let transitions = self.load_transitions(&exec_str).await?;
            out.push(row_to_record(&row, transitions)?);
        }
        Ok(out)
    }

    async fn load_transitions(
        &self,
        execution_id: &str,
    ) -> Result<Vec<StateTransitionRecord>, AuditError> {
        let rows = sqlx::query(
            r#"
            SELECT from_state, to_state, transitioned_at, detail
            FROM execution_transitions
            WHERE execution_id = ?1
            ORDER BY id ASC
            "#,
        )
        .bind(execution_id)
        .fetch_all(&self.pool)
        .await?;

        let mut transitions = Vec::with_capacity(rows.len());
        for row in rows {
            let from_raw: Option<String> = row.try_get("from_state")?;
            let to_raw: String = row.try_get("to_state")?;
            let at_raw: String = row.try_get("transitioned_at")?;
            let detail: String = row.try_get("detail")?;

            let from = from_raw.as_deref().map(parse_state).transpose()?;
            let to = parse_state(&to_raw)?;
            let at = parse_ts(&at_raw)?;
            transitions.push(StateTransitionRecord {
                from,
                to,
                at,
                detail,
            });
        }
        Ok(transitions)
    }
}

fn row_to_record(
    row: &sqlx::sqlite::SqliteRow,
    transitions: Vec<StateTransitionRecord>,
) -> Result<ExecutionRecord, AuditError> {
    let exec_str: String = row.try_get("execution_id")?;
    let req_str: String = row.try_get("request_id")?;
    let agent_str: String = row.try_get("agent_id")?;
    let args_json: String = row.try_get("args_json")?;
    let verdict_str: String = row.try_get("policy_verdict")?;
    let state_str: String = row.try_get("state")?;
    let created_str: String = row.try_get("created_at")?;
    let started_str: Option<String> = row.try_get("started_at")?;
    let finished_str: Option<String> = row.try_get("finished_at")?;
    let cleanup_str: String = row.try_get("cleanup_status")?;

    let execution_id = ExecutionId(
        Uuid::parse_str(&exec_str)
            .map_err(|e| AuditError::CorruptRecord(format!("invalid execution_id: {e}")))?,
    );
    let request_id = Uuid::parse_str(&req_str)
        .map_err(|e| AuditError::CorruptRecord(format!("invalid request_id: {e}")))?;
    let agent_id = AgentId::new(agent_str).map_err(AuditError::CorruptRecord)?;
    let args: Vec<String> = serde_json::from_str(&args_json)
        .map_err(|e| AuditError::CorruptRecord(format!("invalid args_json: {e}")))?;

    Ok(ExecutionRecord {
        execution_id,
        request_id,
        agent_id,
        state: parse_state(&state_str)?,
        executable: row.try_get("executable")?,
        args,
        image: row.try_get("image")?,
        rule_id: row.try_get("rule_id")?,
        policy_verdict: parse_verdict(&verdict_str)?,
        policy_reason: row.try_get("policy_reason")?,
        created_at: parse_ts(&created_str)?,
        started_at: started_str.as_deref().map(parse_ts).transpose()?,
        finished_at: finished_str.as_deref().map(parse_ts).transpose()?,
        exit_code: row.try_get("exit_code")?,
        oom_killed: row.try_get::<i64, _>("oom_killed")? != 0,
        stdout: row.try_get("stdout")?,
        stderr: row.try_get("stderr")?,
        stdout_truncated: row.try_get::<i64, _>("stdout_truncated")? != 0,
        stderr_truncated: row.try_get::<i64, _>("stderr_truncated")? != 0,
        cleanup_status: parse_cleanup(&cleanup_str),
        failure_reason: row.try_get("failure_reason")?,
        transitions,
    })
}

fn parse_ts(raw: &str) -> Result<DateTime<Utc>, AuditError> {
    DateTime::parse_from_rfc3339(raw)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|e| AuditError::CorruptRecord(format!("invalid timestamp '{raw}': {e}")))
}

const fn serialize_verdict(v: PolicyVerdict) -> &'static str {
    match v {
        PolicyVerdict::Allow => "ALLOW",
        PolicyVerdict::Deny => "DENY",
    }
}

fn parse_verdict(raw: &str) -> Result<PolicyVerdict, AuditError> {
    match raw {
        "ALLOW" => Ok(PolicyVerdict::Allow),
        "DENY" => Ok(PolicyVerdict::Deny),
        other => Err(AuditError::CorruptRecord(format!(
            "unknown policy_verdict '{other}'"
        ))),
    }
}

const fn serialize_state(s: ExecutionState) -> &'static str {
    match s {
        ExecutionState::Received => "RECEIVED",
        ExecutionState::Validating => "VALIDATING",
        ExecutionState::Authorized => "AUTHORIZED",
        ExecutionState::Starting => "STARTING",
        ExecutionState::Running => "RUNNING",
        ExecutionState::Completed => "COMPLETED",
        ExecutionState::Rejected => "REJECTED",
        ExecutionState::Failed => "FAILED",
        ExecutionState::TimedOut => "TIMED_OUT",
        ExecutionState::Cancelled => "CANCELLED",
        ExecutionState::CleanupFailed => "CLEANUP_FAILED",
    }
}

fn parse_state(raw: &str) -> Result<ExecutionState, AuditError> {
    match raw {
        "RECEIVED" => Ok(ExecutionState::Received),
        "VALIDATING" => Ok(ExecutionState::Validating),
        "AUTHORIZED" => Ok(ExecutionState::Authorized),
        "STARTING" => Ok(ExecutionState::Starting),
        "RUNNING" => Ok(ExecutionState::Running),
        "COMPLETED" => Ok(ExecutionState::Completed),
        "REJECTED" => Ok(ExecutionState::Rejected),
        "FAILED" => Ok(ExecutionState::Failed),
        "TIMED_OUT" => Ok(ExecutionState::TimedOut),
        "CANCELLED" => Ok(ExecutionState::Cancelled),
        "CLEANUP_FAILED" => Ok(ExecutionState::CleanupFailed),
        other => Err(AuditError::CorruptRecord(format!(
            "unknown execution state '{other}'"
        ))),
    }
}

fn serialize_cleanup(c: &CleanupStatus) -> String {
    match c {
        CleanupStatus::Pending => "pending".to_string(),
        CleanupStatus::NotNeeded => "not_needed".to_string(),
        CleanupStatus::Cleaned => "cleaned".to_string(),
        CleanupStatus::Failed(msg) => format!("failed:{msg}"),
    }
}

fn parse_cleanup(raw: &str) -> CleanupStatus {
    match raw {
        "pending" => CleanupStatus::Pending,
        "not_needed" => CleanupStatus::NotNeeded,
        "cleaned" => CleanupStatus::Cleaned,
        other => CleanupStatus::Failed(other.strip_prefix("failed:").unwrap_or(other).to_string()),
    }
}
