# Technical Architecture

`agent-execution-control-plane` is a single-binary Rust control plane that sits between untrusted AI agents (HTTP or MCP clients) and an isolated Linux execution runtime.

## 1. Design Principles

1. **Single Enforcement Path**: Both the HTTP REST API (`/v1/*`) and the Model Context Protocol gateway (`/mcp` Streamable HTTP and `mcp-stdio`) delegate to the exact same `ControlPlaneService`. Neither transport can bypass authentication, structural validation, policy evaluation, resource clamping, or audit logging.
2. **Default-Deny Authorization**: Requests are denied unless an explicit policy rule matches the authenticated agent identity, executable path, argument regexes, environment allowlist, image allowlist, and workspace mount permissions.
3. **No Shell Interpolation**: Commands are modeled as `(executable: String, args: Vec<String>)` and passed directly to the container `Entrypoint` and `Cmd`. Untrusted strings are never concatenated into a shell invocation.
4. **Fail-Closed Startup & Runtime**: Invalid TOML configuration, bad regexes, missing seccomp profiles, root container UIDs (`0` / `root`), or unreachable audit storage cause startup to fail cleanly rather than running degraded.
5. **Memory Safety**: `#![forbid(unsafe_code)]` is enforced at crate root (`src/lib.rs` and `src/main.rs`).

---

## 2. Component Architecture

### `src/config.rs` — Validated Configuration
- Loads TOML (`#[serde(deny_unknown_fields)]`) and applies explicit environment overrides (`AECP_BIND_ADDR`, `AECP_LOG_LEVEL`, `AECP_LOG_FORMAT`).
- Enforces invariants at startup: `default_profile <= max_profile`, `default_timeout_ms <= max_timeout_ms`, valid SHA-256 hex token digests, non-root `runtime.container_user`, valid policy regex compilation, and safe `host_root` declarations.

### `src/auth.rs` — Agent Identity & Authentication
- Parses `Authorization: Bearer <token>` and optional `X-Agent-Id` consistency header.
- Computes SHA-256 over the presented token and performs constant-time comparison (`subtle::ConstantTimeEq`) across all registered agents.
- Enforces `agent.enabled` and redacts `token_sha256` in `Debug` output.

### `src/domain.rs` — Domain Types & Structural Request Validation
- Rejects unknown JSON fields (`#[serde(deny_unknown_fields)]`), relative executables, `..` path traversal, NUL/control bytes, oversized argument/env counts, and loader/shell injection environment variables (`LD_PRELOAD`, `LD_LIBRARY_PATH`, `DYLD_INSERT_LIBRARIES`, `BASH_ENV`, `IFS`, etc.).
- Clamps requested timeouts and resource profiles against system and agent ceilings.

### `src/policy/` — Deterministic Policy Engine (`engine.rs`, `path_guard.rs`)
- Evaluates in strict order:
  1. Global `denied_executables`
  2. `allowed_images`
  3. `(executable, agent_id)` rule match
  4. Agent `allowed_permissions` vs rule `required_permissions` and `requested_permissions`
  5. Optional human `approval_id` verification
  6. Argument denylist regexes -> argument allowlist regexes
  7. Per-rule `allowed_env_keys`
  8. Network policy (`default_network = "none"` by default)
  9. Filesystem/workspace mounts via `path_guard.rs` (`symlink_metadata` + `canonicalize` containment checks, read-only enforcement, forbidden host prefix blocking)
  10. Independent resource clamping (`min(requested, agent_ceiling, rule_ceiling, system_max)`)
- Produces an explainable `PolicyDecision` (`ALLOW` / `DENY`, `rule_id`, `code`, `reason`, per-check trace) and an `ApprovedExecutionPlan`.

### `src/execution/` — Execution Manager & State Machine (`mod.rs`, `state_machine.rs`)
- Enforces valid state transitions:
  - `RECEIVED -> VALIDATING -> AUTHORIZED -> STARTING -> RUNNING -> COMPLETED`
  - Error/abort paths: `REJECTED`, `FAILED`, `TIMED_OUT`, `CANCELLED`, `CLEANUP_FAILED`
- Uses a Tokio `Semaphore` to cap concurrent executions (`max_concurrent_executions`).
- Drives `prepare -> run -> terminate (on timeout/cancel) -> cleanup` with `CancelSignal` (`tokio::sync::watch`) and `tokio::time::sleep` deadlines.
- Guarantees `cleanup()` runs whenever a `SandboxHandle` was created, surfacing `CLEANUP_FAILED` and incrementing `aecp_cleanup_failures_total` on failure.
- Drains and cancels active tasks on `SIGINT`/`SIGTERM` shutdown.

### `src/sandbox/` — Runtime Abstraction & Linux Docker Adapter (`mod.rs`, `docker.rs`)
- `SandboxRuntime` trait decouples orchestration from container engines, enabling deterministic testing via `FakeSandboxRuntime` and clean integration of `DockerSandboxRuntime` (`bollard`).
- `DockerSandboxRuntime` configures:
  - Non-root execution (`65532:65532`)
  - `ReadOnlyRootfs: true`
  - Bounded `tmpfs` `/tmp` (`rw,noexec,nosuid,nodev,size=...m`)
  - `CapDrop: ["ALL"]`
  - `SecurityOpt: ["no-new-privileges:true", "seccomp=<config/seccomp-default.json>"]`
  - `NetworkMode: "none"` (unless explicitly enabled by policy)
  - `NanoCpus`, `Memory`, `MemorySwap == Memory`, `PidsLimit`, `ulimits` (`nofile`, `fsize`)
  - `auto_remove: false` so exit code, `oom_killed`, and bounded logs are inspected deterministically before container removal.

### `src/mcp/` — Model Context Protocol Gateway (`mod.rs`, `tools.rs`)
- Built with the official `rmcp` (`3.12`) Rust SDK supporting MCP `2026-07-28` and `2025-11-25`.
- Supports **Streamable HTTP** (`/mcp` on Axum, protected by bearer auth middleware, host allowlisting, and origin validation) and **stdio** (`mcp-stdio` subcommand, authenticated via `AECP_AGENT_TOKEN`, logging strictly to `stderr`).
- Exposes 5 tools (`execute_command`, `inspect_execution`, `cancel_execution`, `list_execution_history`, `validate_policy`) backed exclusively by `ControlPlaneService`.

### `src/audit/` & `src/observability.rs` — Persistent Audit & Metrics
- SQLite persistence via `sqlx` (`migrations/0001_initial_audit_schema.sql`) with WAL mode and foreign keys.
- Persists execution metadata, policy verdicts/reasons, exit codes, OOM flags, bounded outputs, cleanup status, transition history, and environment variable **key names only** (never values).
- Prometheus `/metrics` endpoint via `metrics-exporter-prometheus` (`aecp_active_executions`, `aecp_executions_total`, `aecp_policy_decisions_total`, `aecp_cleanup_failures_total`, `aecp_audit_write_errors_total`, `aecp_execution_duration_seconds`).

---

## 3. Future Runtime Evaluation (gVisor & Firecracker)

Docker + Linux namespaces + cgroups v2 + seccomp-BPF shares the host Linux kernel across containers. Stronger isolation backends fit behind the existing `SandboxRuntime` trait without altering Control Plane, Policy, MCP, or Audit layers:
- **gVisor (`runsc`)**: Can be added to `DockerSandboxRuntime` by supporting an optional `runtime = "runsc"` in `HostConfig`, intercepting application syscalls in a user-space Go kernel at modest syscall overhead.
- **Firecracker microVMs**: Provides hardware-virtualized KVM isolation with dedicated guest kernels, requiring `/dev/kvm`, rootfs/kernel artifact lifecycle, and a guest exec agent over vsock—appropriate when executing multi-tenant hostile code where shared-kernel risk is unacceptable.
