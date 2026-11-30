pub mod docker;

use crate::domain::ExecutionId;
use crate::policy::ApprovedExecutionPlan;
use std::future::Future;
use std::pin::Pin;
use thiserror::Error;
use tokio::sync::watch;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Lightweight cooperative cancellation token backed by `tokio::sync::watch`.
#[derive(Clone)]
pub struct CancelSignal {
    tx: watch::Sender<bool>,
    rx: watch::Receiver<bool>,
}

impl CancelSignal {
    pub fn new() -> Self {
        let (tx, rx) = watch::channel(false);
        Self { tx, rx }
    }

    pub fn cancel(&self) {
        let _ = self.tx.send(true);
    }

    pub fn is_cancelled(&self) -> bool {
        *self.rx.borrow()
    }

    pub async fn cancelled(&self) {
        let mut rx = self.rx.clone();
        if *rx.borrow() {
            return;
        }
        while rx.changed().await.is_ok() {
            if *rx.borrow() {
                return;
            }
        }
    }
}

impl Default for CancelSignal {
    fn default() -> Self {
        Self::new()
    }
}

/// Opaque identifier of a prepared/running sandbox instance (e.g. container ID).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxHandle {
    pub id: String,
}

/// Output and exit telemetry collected from a sandbox execution.
#[derive(Debug, Clone)]
pub struct SandboxRunOutcome {
    pub exit_code: Option<i64>,
    pub oom_killed: bool,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
}

#[derive(Debug, Error)]
pub enum SandboxError {
    #[error("sandbox runtime unavailable: {0}")]
    Unavailable(String),
    #[error("sandbox image error: {0}")]
    ImageError(String),
    #[error("sandbox preparation failed: {0}")]
    PrepareFailed(String),
    #[error("sandbox execution failed: {0}")]
    ExecutionFailed(String),
    #[error("sandbox cleanup failed: {0}")]
    CleanupFailed(String),
}

/// Runtime boundary separating control-plane orchestration from container/VM isolation backends.
pub trait SandboxRuntime: Send + Sync + 'static {
    fn runtime_name(&self) -> &'static str;

    fn health_check(&self) -> BoxFuture<'_, Result<(), SandboxError>>;

    fn prepare<'a>(
        &'a self,
        execution_id: ExecutionId,
        plan: &'a ApprovedExecutionPlan,
    ) -> BoxFuture<'a, Result<SandboxHandle, SandboxError>>;

    fn run<'a>(
        &'a self,
        handle: &'a SandboxHandle,
        max_output_bytes: usize,
        cancel: CancelSignal,
    ) -> BoxFuture<'a, Result<SandboxRunOutcome, SandboxError>>;

    fn terminate<'a>(
        &'a self,
        handle: &'a SandboxHandle,
    ) -> BoxFuture<'a, Result<(), SandboxError>>;

    fn cleanup<'a>(&'a self, handle: &'a SandboxHandle) -> BoxFuture<'a, Result<(), SandboxError>>;
}

/// Bounded UTF-8 lossy decoding helper for captured stdout/stderr streams.
pub fn truncate_bytes(mut buf: Vec<u8>, max_bytes: usize) -> (Vec<u8>, bool) {
    if buf.len() > max_bytes {
        buf.truncate(max_bytes);
        (buf, true)
    } else {
        (buf, false)
    }
}

/// Fail-closed runtime placeholder used only when no container engine is configured.
pub struct UnavailableSandboxRuntime;

impl SandboxRuntime for UnavailableSandboxRuntime {
    fn runtime_name(&self) -> &'static str {
        "unavailable"
    }

    fn health_check(&self) -> BoxFuture<'_, Result<(), SandboxError>> {
        Box::pin(async {
            Err(SandboxError::Unavailable(
                "no container sandbox runtime configured".to_string(),
            ))
        })
    }

    fn prepare<'a>(
        &'a self,
        _execution_id: ExecutionId,
        _plan: &'a ApprovedExecutionPlan,
    ) -> BoxFuture<'a, Result<SandboxHandle, SandboxError>> {
        Box::pin(async {
            Err(SandboxError::Unavailable(
                "no container sandbox runtime configured".to_string(),
            ))
        })
    }

    fn run<'a>(
        &'a self,
        _handle: &'a SandboxHandle,
        _max_output_bytes: usize,
        _cancel: CancelSignal,
    ) -> BoxFuture<'a, Result<SandboxRunOutcome, SandboxError>> {
        Box::pin(async {
            Err(SandboxError::Unavailable(
                "no container sandbox runtime configured".to_string(),
            ))
        })
    }

    fn terminate<'a>(
        &'a self,
        _handle: &'a SandboxHandle,
    ) -> BoxFuture<'a, Result<(), SandboxError>> {
        Box::pin(async { Ok(()) })
    }

    fn cleanup<'a>(
        &'a self,
        _handle: &'a SandboxHandle,
    ) -> BoxFuture<'a, Result<(), SandboxError>> {
        Box::pin(async { Ok(()) })
    }
}
