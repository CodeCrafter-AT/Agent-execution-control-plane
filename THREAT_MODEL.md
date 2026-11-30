# Threat Model

## 1. Assets & Security Objectives

| Asset | Security Objective |
|---|---|
| Host operating system & kernel | Prevent arbitrary command execution, host filesystem tampering, and privilege escalation from AI agents. |
| Docker daemon socket (`/var/run/docker.sock` or rootless socket) | Never expose or mount into any sandbox container; restrict access strictly to the trusted control plane. |
| Agent credentials & sensitive env vars | Authenticate agents in constant time; never persist bearer tokens or environment variable values in logs or SQLite. |
| Approved workspaces | Enforce read-only access by default; prevent `..` traversal and symlink escapes outside `host_root`. |
| Audit trail | Ensure rejected, failed, timed-out, cancelled, and cleanup-failed executions are recorded consistently. |

---

## 2. Trust Boundaries

1. **Boundary A (Untrusted Caller -> Control Plane Ingress)**: HTTP and MCP clients are untrusted (`Zone 0`). Every request requires valid bearer authentication (`Zone 1`), strict JSON schema validation (`deny_unknown_fields`), and body size/timeout limits.
2. **Boundary B (Ingress -> Policy Engine)**: Validated requests enter deterministic default-deny evaluation (`Zone 1`). Agents cannot override resource ceilings, images, mounts, or network rules.
3. **Boundary C (Control Plane -> Container Daemon)**: Only `ApprovedExecutionPlan` values reach `ExecutionManager` and `DockerSandboxRuntime` (`Zone 2 -> Zone 3`).
4. **Boundary D (Container Daemon -> Sandbox Workload)**: Workloads execute in `Zone 4` with non-root UID/GID (`65532:65532`), `ReadOnlyRootfs`, `CapDrop=ALL`, `no-new-privileges`, seccomp-BPF, `network=none`, and cgroups v2 resource limits.

---

## 3. Threats, Mitigations & Verification Status

| Threat | Mitigation | Verification |
|---|---|---|
| **Prompt-injection / Command injection** | Direct `Entrypoint`/`Cmd` exec without shell wrapping; global executable denylist; per-rule argument allowlist/denylist regexes. | Unit & integration tested (`security_policy.rs`). |
| **Path traversal & Symlink escape** | Lexical `..` / NUL rejection; `symlink_metadata` + `canonicalize` check ensuring resolved path stays inside `canonical_root`; forbidden system prefixes blocked. | Tested with real symlinks (`security_policy.rs`). |
| **Environment-variable leakage** | Blocked linker/shell vars (`LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `IFS`); per-rule `allowed_env_keys`; control plane never forwards its own env; SQLite stores `env_keys` only. | Tested (`domain.rs`, `security_policy.rs`, `audit_observability.rs`). |
| **Unauthorized agent / cross-agent access** | Constant-time SHA-256 bearer verification; `enabled` check; `X-Agent-Id` consistency check; inspection/cancellation scoped to owning `agent_id`. | Tested (`auth.rs`, `api_foundation.rs`, `execution_lifecycle.rs`, `mcp_integration.rs`). |
| **MCP security bypass** | All 5 MCP tools call `ControlPlaneService`; Streamable HTTP `/mcp` guarded by bearer auth middleware + Origin rejection + Host allowlisting. | Tested (`mcp_integration.rs`). |
| **Privilege escalation inside container** | Non-root `65532:65532`, `CapDrop: ALL`, `no-new-privileges:true`, custom seccomp-BPF allowlist, `ReadOnlyRootfs`, `noexec,nosuid,nodev` on `/tmp` `tmpfs`. | Verified on Linux ARM64 rootless Docker (`docker_linux_e2e.rs`). |
| **Fork bombs & Resource exhaustion** | `pids_limit`, `memory` + `memory_swap = memory`, `nano_cpus`, `ulimits` (`nofile`, `fsize`), `max_concurrent_executions` semaphore, bounded log capture (`max_output_bytes`), HTTP body limits. | Verified on Linux ARM64 (`docker_linux_e2e.rs`) and lifecycle tests (`execution_lifecycle.rs`). |
| **Network exfiltration** | `network_mode: "none"` and `network_disabled: true` by default; policy denies `network_requested: true`. | Verified on Linux ARM64 (`lo` only in `docker_linux_e2e.rs`). |
| **Orphan / Zombie containers** | `auto_remove: false` with deterministic `terminate` + `cleanup` in all exit/timeout/cancel/shutdown paths; `CLEANUP_FAILED` state + metric on failure. | Tested (`execution_lifecycle.rs`, `docker_linux_e2e.rs`). |
| **Audit tampering / omission** | Rejected, failed, timed-out, cancelled, and cleanup-failed executions all persist to SQLite (`executions` + `execution_transitions`). | Tested (`audit_observability.rs`). |
| **Dependency / Unsafe Rust risk** | `#![forbid(unsafe_code)]`; `Cargo.lock` pinned; CI runs `cargo-audit`, `cargo-deny`, `gitleaks`. | `#![forbid(unsafe_code)]` enforced by compiler; CI configured. |

---

## 4. Residual Limitations & Accepted Risks

1. **Shared Linux Kernel**: Docker containers share the host Linux kernel. A kernel zero-day accessible through an allowed syscall in `config/seccomp-default.json` could compromise the container boundary. For hostile untrusted multi-tenant workloads, pair with **rootless Docker** (limits breakout to unprivileged UID) or a future **gVisor / Firecracker** runtime backend.
2. **TOCTOU on Host Bind Mounts**: `path_guard` canonicalizes and checks symlinks immediately before container creation, but an external host process with write access to a bind-mounted workspace could swap a file for a symlink between check time and container execution. Mitigate by keeping workspaces read-only (`read_only = true`) and isolating workspace directories from untrusted host writers.
3. **Privileged Daemon Boundary**: When configured with rootful `/var/run/docker.sock`, the control-plane service effectively holds Docker daemon privileges; run the control plane under a dedicated service user and prefer **rootless Docker** where cgroup v2 delegation permits.
4. **No Built-In Multi-Node Coordination or Distributed Approval Workflow**: `approved_approval_ids` is static config in v1; dynamic out-of-band human approval persistence is planned roadmap work.
