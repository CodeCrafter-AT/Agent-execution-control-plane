use agent_execution_control_plane::domain::ExecutionId;
use agent_execution_control_plane::policy::ApprovedExecutionPlan;
use agent_execution_control_plane::sandbox::{
    BoxFuture, CancelSignal, SandboxError, SandboxHandle, SandboxRunOutcome, SandboxRuntime,
    truncate_bytes,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[allow(dead_code)]
#[derive(Clone)]
pub enum FakeBehavior {
    Success {
        stdout: Vec<u8>,
        stderr: Vec<u8>,
        delay: Duration,
    },
    ExitNonZero {
        code: i64,
        stderr: Vec<u8>,
    },
    OomKilled,
    HangUntilCancelled,
}

/// Deterministic in-memory `SandboxRuntime` for testing execution lifecycle invariants
/// (concurrency bounds, timeouts, cancellation, output truncation, and cleanup failures).
pub struct FakeSandboxRuntime {
    pub behavior: Mutex<FakeBehavior>,
    pub fail_cleanup: bool,
    pub active_runs: AtomicUsize,
    pub peak_runs: AtomicUsize,
    pub terminated_handles: Mutex<Vec<String>>,
    pub cleaned_handles: Mutex<Vec<String>>,
}

impl FakeSandboxRuntime {
    pub fn new(behavior: FakeBehavior) -> Arc<Self> {
        Arc::new(Self {
            behavior: Mutex::new(behavior),
            fail_cleanup: false,
            active_runs: AtomicUsize::new(0),
            peak_runs: AtomicUsize::new(0),
            terminated_handles: Mutex::new(Vec::new()),
            cleaned_handles: Mutex::new(Vec::new()),
        })
    }

    #[allow(dead_code)]
    pub fn with_cleanup_failure(behavior: FakeBehavior) -> Arc<Self> {
        Arc::new(Self {
            behavior: Mutex::new(behavior),
            fail_cleanup: true,
            active_runs: AtomicUsize::new(0),
            peak_runs: AtomicUsize::new(0),
            terminated_handles: Mutex::new(Vec::new()),
            cleaned_handles: Mutex::new(Vec::new()),
        })
    }
}

impl SandboxRuntime for FakeSandboxRuntime {
    fn runtime_name(&self) -> &'static str {
        "fake-test-sandbox"
    }

    fn health_check(&self) -> BoxFuture<'_, Result<(), SandboxError>> {
        Box::pin(async { Ok(()) })
    }

    fn prepare<'a>(
        &'a self,
        execution_id: ExecutionId,
        _plan: &'a ApprovedExecutionPlan,
    ) -> BoxFuture<'a, Result<SandboxHandle, SandboxError>> {
        Box::pin(async move {
            Ok(SandboxHandle {
                id: format!("fake-ctr-{execution_id}"),
            })
        })
    }

    fn run<'a>(
        &'a self,
        _handle: &'a SandboxHandle,
        max_output_bytes: usize,
        cancel: CancelSignal,
    ) -> BoxFuture<'a, Result<SandboxRunOutcome, SandboxError>> {
        Box::pin(async move {
            let current = self.active_runs.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak_runs.fetch_max(current, Ordering::SeqCst);

            let behavior = self.behavior.lock().unwrap().clone();
            let outcome = match behavior {
                FakeBehavior::Success {
                    stdout,
                    stderr,
                    delay,
                } => {
                    if !delay.is_zero() {
                        tokio::select! {
                            _ = tokio::time::sleep(delay) => {}
                            _ = cancel.cancelled() => {}
                        }
                    }
                    let (stdout, stdout_truncated) = truncate_bytes(stdout, max_output_bytes);
                    let (stderr, stderr_truncated) = truncate_bytes(stderr, max_output_bytes);
                    SandboxRunOutcome {
                        exit_code: Some(0),
                        oom_killed: false,
                        stdout,
                        stderr,
                        stdout_truncated,
                        stderr_truncated,
                    }
                }
                FakeBehavior::ExitNonZero { code, stderr } => {
                    let (stderr, stderr_truncated) = truncate_bytes(stderr, max_output_bytes);
                    SandboxRunOutcome {
                        exit_code: Some(code),
                        oom_killed: false,
                        stdout: Vec::new(),
                        stderr,
                        stdout_truncated: false,
                        stderr_truncated,
                    }
                }
                FakeBehavior::OomKilled => SandboxRunOutcome {
                    exit_code: Some(137),
                    oom_killed: true,
                    stdout: Vec::new(),
                    stderr: b"Killed".to_vec(),
                    stdout_truncated: false,
                    stderr_truncated: false,
                },
                FakeBehavior::HangUntilCancelled => {
                    cancel.cancelled().await;
                    SandboxRunOutcome {
                        exit_code: Some(137),
                        oom_killed: false,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        stdout_truncated: false,
                        stderr_truncated: false,
                    }
                }
            };

            self.active_runs.fetch_sub(1, Ordering::SeqCst);
            Ok(outcome)
        })
    }

    fn terminate<'a>(
        &'a self,
        handle: &'a SandboxHandle,
    ) -> BoxFuture<'a, Result<(), SandboxError>> {
        Box::pin(async move {
            self.terminated_handles
                .lock()
                .unwrap()
                .push(handle.id.clone());
            Ok(())
        })
    }

    fn cleanup<'a>(&'a self, handle: &'a SandboxHandle) -> BoxFuture<'a, Result<(), SandboxError>> {
        Box::pin(async move {
            if self.fail_cleanup {
                return Err(SandboxError::CleanupFailed(
                    "simulated daemon cleanup error".to_string(),
                ));
            }
            self.cleaned_handles.lock().unwrap().push(handle.id.clone());
            Ok(())
        })
    }
}
