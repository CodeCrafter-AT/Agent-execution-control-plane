# Contributing

Thank you for contributing to `agent-execution-control-plane`.

## Development Principles

- Keep `#![forbid(unsafe_code)]` intact; do not introduce `unsafe` Rust.
- Preserve the single enforcement path: both HTTP and MCP tools must flow through `ControlPlaneService` and `PolicyEngine`.
- Every new file or module must have a clear, non-overlapping responsibility.
- Never commit secrets, bearer tokens, `.env` files, or `/target/` artifacts.

## Local Development & Testing

### macOS / Cross-Platform Control-Plane Checks
```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo run -- validate-config --config config/control-plane.example.toml
```

### Linux Container Isolation Checks
Linux kernel isolation (`seccomp`, `cgroups v2`, `ReadOnlyRootfs`, `pids_limit`, `network=none`) must be verified on Linux with Docker Engine running and `alpine:3.20` pulled:

```bash
docker pull alpine:3.20
AECP_DOCKER_TEST=1 AECP_DOCKER_SOCKET="unix:///var/run/docker.sock" \
  cargo test --test docker_linux_e2e -- --nocapture
```

For rootless Docker, point `AECP_DOCKER_SOCKET` at `unix:///run/user/$(id -u)/docker.sock`.
