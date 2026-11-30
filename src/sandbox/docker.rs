use crate::config::RuntimeConfig;
use crate::domain::ExecutionId;
use crate::policy::ApprovedExecutionPlan;
use crate::sandbox::{
    BoxFuture, CancelSignal, SandboxError, SandboxHandle, SandboxRunOutcome, SandboxRuntime,
};
use bollard::container::LogOutput;
use bollard::models::{ContainerCreateBody, HostConfig, ResourcesUlimits};
use bollard::query_parameters::{
    CreateContainerOptionsBuilder, KillContainerOptionsBuilder, LogsOptionsBuilder,
    RemoveContainerOptionsBuilder, WaitContainerOptionsBuilder,
};
use bollard::{API_DEFAULT_VERSION, Docker};
use futures_util::StreamExt;
use std::collections::HashMap;
use std::fs;

/// Docker Engine adapter implementing defense-in-depth Linux container isolation.
pub struct DockerSandboxRuntime {
    docker: Docker,
    container_user: String,
    seccomp_json_compact: String,
}

impl DockerSandboxRuntime {
    /// Connect to the configured Docker socket and load/validate the seccomp profile.
    pub fn from_config(cfg: &RuntimeConfig) -> Result<Self, SandboxError> {
        let seccomp_raw = fs::read_to_string(&cfg.seccomp_profile_path).map_err(|e| {
            SandboxError::PrepareFailed(format!(
                "failed to read seccomp profile '{}': {e}",
                cfg.seccomp_profile_path.display()
            ))
        })?;
        let seccomp_val: serde_json::Value = serde_json::from_str(&seccomp_raw).map_err(|e| {
            SandboxError::PrepareFailed(format!("invalid seccomp JSON profile: {e}"))
        })?;
        let seccomp_json_compact = serde_json::to_string(&seccomp_val).map_err(|e| {
            SandboxError::PrepareFailed(format!("failed to serialize seccomp profile: {e}"))
        })?;

        let socket = cfg
            .docker_socket
            .strip_prefix("unix://")
            .unwrap_or(&cfg.docker_socket);

        let docker = Docker::connect_with_unix(socket, 30, API_DEFAULT_VERSION)
            .map_err(|e| SandboxError::Unavailable(format!("Docker connection failed: {e}")))?;

        Ok(Self {
            docker,
            container_user: cfg.container_user.clone(),
            seccomp_json_compact,
        })
    }
}

impl SandboxRuntime for DockerSandboxRuntime {
    fn runtime_name(&self) -> &'static str {
        "docker-linux"
    }

    fn health_check(&self) -> BoxFuture<'_, Result<(), SandboxError>> {
        Box::pin(async move {
            self.docker
                .ping()
                .await
                .map(|_| ())
                .map_err(|e| SandboxError::Unavailable(format!("Docker daemon ping failed: {e}")))
        })
    }

    fn prepare<'a>(
        &'a self,
        execution_id: ExecutionId,
        plan: &'a ApprovedExecutionPlan,
    ) -> BoxFuture<'a, Result<SandboxHandle, SandboxError>> {
        Box::pin(async move {
            // Require the approved image to exist locally rather than pulling mutable tags at runtime.
            self.docker.inspect_image(&plan.image).await.map_err(|e| {
                SandboxError::ImageError(format!(
                    "approved image '{}' is not available locally: {e}",
                    plan.image
                ))
            })?;

            let container_name = format!("aecp-exec-{execution_id}");
            let options = CreateContainerOptionsBuilder::default()
                .name(&container_name)
                .build();

            let binds: Vec<String> = plan
                .mounts
                .iter()
                .map(|m| {
                    format!(
                        "{}:{}:{}",
                        m.host_path.display(),
                        m.container_path,
                        if m.read_only { "ro" } else { "rw" }
                    )
                })
                .collect();

            let mut tmpfs = HashMap::new();
            tmpfs.insert(
                "/tmp".to_string(),
                format!("rw,noexec,nosuid,nodev,size={}m", plan.limits.tmpfs_mb),
            );

            let memory_bytes = (plan.limits.memory_mb as i64).saturating_mul(1024 * 1024);
            let nano_cpus = i64::from(plan.limits.cpu_millicores).saturating_mul(1_000_000);

            let host_config = HostConfig {
                readonly_rootfs: Some(true),
                tmpfs: Some(tmpfs),
                cap_drop: Some(vec!["ALL".to_string()]),
                security_opt: Some(vec![
                    "no-new-privileges:true".to_string(),
                    format!("seccomp={}", self.seccomp_json_compact),
                ]),
                network_mode: Some(
                    if plan.network_enabled {
                        "bridge"
                    } else {
                        "none"
                    }
                    .to_string(),
                ),
                nano_cpus: Some(nano_cpus),
                memory: Some(memory_bytes),
                memory_swap: Some(memory_bytes),
                pids_limit: Some(i64::from(plan.limits.pids_limit)),
                binds: if binds.is_empty() { None } else { Some(binds) },
                ulimits: Some(vec![
                    ResourcesUlimits {
                        name: Some("nofile".to_string()),
                        soft: Some(256),
                        hard: Some(256),
                    },
                    ResourcesUlimits {
                        name: Some("fsize".to_string()),
                        soft: Some(67_108_864),
                        hard: Some(67_108_864),
                    },
                ]),
                auto_remove: Some(false),
                ..Default::default()
            };

            let env_list: Vec<String> = plan.env.iter().map(|(k, v)| format!("{k}={v}")).collect();

            let mut labels = HashMap::new();
            labels.insert("aecp.managed".to_string(), "true".to_string());
            labels.insert("aecp.execution_id".to_string(), execution_id.to_string());
            labels.insert("aecp.agent_id".to_string(), plan.agent_id.to_string());
            labels.insert("aecp.rule_id".to_string(), plan.rule_id.clone());

            let body = ContainerCreateBody {
                image: Some(plan.image.clone()),
                user: Some(self.container_user.clone()),
                entrypoint: Some(vec![plan.executable.clone()]),
                cmd: Some(plan.args.clone()),
                working_dir: Some(plan.working_dir.clone()),
                env: if env_list.is_empty() {
                    None
                } else {
                    Some(env_list)
                },
                network_disabled: Some(!plan.network_enabled),
                attach_stdout: Some(true),
                attach_stderr: Some(true),
                tty: Some(false),
                labels: Some(labels),
                host_config: Some(host_config),
                ..Default::default()
            };

            let created = self
                .docker
                .create_container(Some(options), body)
                .await
                .map_err(|e| {
                    SandboxError::PrepareFailed(format!("create_container failed: {e}"))
                })?;

            Ok(SandboxHandle { id: created.id })
        })
    }

    fn run<'a>(
        &'a self,
        handle: &'a SandboxHandle,
        max_output_bytes: usize,
        cancel: CancelSignal,
    ) -> BoxFuture<'a, Result<SandboxRunOutcome, SandboxError>> {
        Box::pin(async move {
            self.docker
                .start_container(&handle.id, None)
                .await
                .map_err(|e| {
                    SandboxError::ExecutionFailed(format!("start_container failed: {e}"))
                })?;

            let log_opts = LogsOptionsBuilder::default()
                .follow(true)
                .stdout(true)
                .stderr(true)
                .build();
            let mut log_stream = self.docker.logs(&handle.id, Some(log_opts));

            let wait_opts = WaitContainerOptionsBuilder::default()
                .condition("not-running")
                .build();
            let mut wait_stream = self.docker.wait_container(&handle.id, Some(wait_opts));

            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let mut stdout_truncated = false;
            let mut stderr_truncated = false;

            // Drain logs until container stops or cancellation triggers.
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => {
                        break;
                    }
                    item = log_stream.next() => {
                        match item {
                            Some(Ok(LogOutput::StdOut { message })) | Some(Ok(LogOutput::Console { message })) => {
                                append_bounded(&mut stdout, &mut stdout_truncated, &message, max_output_bytes);
                            }
                            Some(Ok(LogOutput::StdErr { message })) => {
                                append_bounded(&mut stderr, &mut stderr_truncated, &message, max_output_bytes);
                            }
                            Some(Ok(LogOutput::StdIn { .. })) => {}
                            Some(Err(e)) => {
                                tracing::warn!(container_id = %handle.id, error = %e, "log stream error");
                                break;
                            }
                            None => break,
                        }
                    }
                }
            }

            if !cancel.is_cancelled() {
                let _ = wait_stream.next().await;
            }

            let inspect = self
                .docker
                .inspect_container(&handle.id, None)
                .await
                .map_err(|e| {
                    SandboxError::ExecutionFailed(format!("inspect_container failed: {e}"))
                })?;

            let (exit_code, oom_killed) = match inspect.state {
                Some(state) => (state.exit_code, state.oom_killed.unwrap_or(false)),
                None => (None, false),
            };

            Ok(SandboxRunOutcome {
                exit_code,
                oom_killed,
                stdout,
                stderr,
                stdout_truncated,
                stderr_truncated,
            })
        })
    }

    fn terminate<'a>(
        &'a self,
        handle: &'a SandboxHandle,
    ) -> BoxFuture<'a, Result<(), SandboxError>> {
        Box::pin(async move {
            let opts = KillContainerOptionsBuilder::default()
                .signal("SIGKILL")
                .build();
            match self.docker.kill_container(&handle.id, Some(opts)).await {
                Ok(()) => Ok(()),
                Err(bollard::errors::Error::DockerResponseServerError { status_code, .. })
                    if status_code == 404 || status_code == 409 =>
                {
                    Ok(())
                }
                Err(e) => Err(SandboxError::ExecutionFailed(format!(
                    "kill_container failed: {e}"
                ))),
            }
        })
    }

    fn cleanup<'a>(&'a self, handle: &'a SandboxHandle) -> BoxFuture<'a, Result<(), SandboxError>> {
        Box::pin(async move {
            let opts = RemoveContainerOptionsBuilder::default()
                .force(true)
                .v(true)
                .build();
            match self.docker.remove_container(&handle.id, Some(opts)).await {
                Ok(()) => Ok(()),
                Err(bollard::errors::Error::DockerResponseServerError {
                    status_code: 404, ..
                }) => Ok(()),
                Err(e) => Err(SandboxError::CleanupFailed(format!(
                    "remove_container failed: {e}"
                ))),
            }
        })
    }
}

fn append_bounded(buf: &mut Vec<u8>, truncated: &mut bool, chunk: &[u8], max_bytes: usize) {
    if buf.len() >= max_bytes {
        *truncated = true;
        return;
    }
    let remaining = max_bytes - buf.len();
    if chunk.len() > remaining {
        buf.extend_from_slice(&chunk[..remaining]);
        *truncated = true;
    } else {
        buf.extend_from_slice(chunk);
    }
}
