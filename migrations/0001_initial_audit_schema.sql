CREATE TABLE IF NOT EXISTS executions (
    execution_id TEXT PRIMARY KEY NOT NULL,
    request_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    executable TEXT NOT NULL,
    args_json TEXT NOT NULL,
    image TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    policy_verdict TEXT NOT NULL,
    policy_reason TEXT NOT NULL,
    state TEXT NOT NULL,
    created_at TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT,
    exit_code INTEGER,
    oom_killed INTEGER NOT NULL DEFAULT 0,
    stdout TEXT NOT NULL DEFAULT '',
    stderr TEXT NOT NULL DEFAULT '',
    stdout_truncated INTEGER NOT NULL DEFAULT 0,
    stderr_truncated INTEGER NOT NULL DEFAULT 0,
    cleanup_status TEXT NOT NULL,
    failure_reason TEXT,
    env_keys_json TEXT NOT NULL DEFAULT '[]'
);

CREATE INDEX IF NOT EXISTS idx_executions_agent_created
    ON executions (agent_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_executions_state
    ON executions (state);

CREATE TABLE IF NOT EXISTS execution_transitions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    execution_id TEXT NOT NULL,
    from_state TEXT,
    to_state TEXT NOT NULL,
    transitioned_at TEXT NOT NULL,
    detail TEXT NOT NULL,
    FOREIGN KEY (execution_id) REFERENCES executions (execution_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_transitions_execution_id
    ON execution_transitions (execution_id, id ASC);
