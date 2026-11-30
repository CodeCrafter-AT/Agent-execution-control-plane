#![forbid(unsafe_code)]

use agent_execution_control_plane::api::{AppState, build_router};
use agent_execution_control_plane::config::{ControlPlaneConfig, LogFormat, RuntimeKind};
use agent_execution_control_plane::control_plane::ControlPlaneService;
use agent_execution_control_plane::mcp::serve_stdio;
use agent_execution_control_plane::sandbox::docker::DockerSandboxRuntime;
use agent_execution_control_plane::sandbox::{SandboxRuntime, UnavailableSandboxRuntime};
use anyhow::{Context, Result, bail};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

enum Command {
    Serve { config_path: PathBuf },
    McpStdio { config_path: PathBuf },
    ValidateConfig { config_path: PathBuf },
    Help,
    Version,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cmd = parse_cli(std::env::args().skip(1))?;
    match cmd {
        Command::Help => {
            print_usage();
            Ok(())
        }
        Command::Version => {
            println!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Command::ValidateConfig { config_path } => {
            let config = ControlPlaneConfig::load_from_path(&config_path).with_context(|| {
                format!("failed to validate config at {}", config_path.display())
            })?;
            println!(
                "configuration valid: bind_address={}, agents={}, max_concurrent_executions={}",
                config.server.bind_address,
                config.agents.len(),
                config.limits.max_concurrent_executions
            );
            Ok(())
        }
        Command::Serve { config_path } => {
            let config = ControlPlaneConfig::load_from_path(&config_path)
                .with_context(|| format!("failed to load config from {}", config_path.display()))?;

            init_tracing(&config);

            let bind_address = config.server.bind_address;
            let runtime: Arc<dyn SandboxRuntime> = match config.runtime.kind {
                RuntimeKind::Docker => Arc::new(
                    DockerSandboxRuntime::from_config(&config.runtime)
                        .context("failed to initialize Docker sandbox runtime")?,
                ),
                RuntimeKind::Unavailable => Arc::new(UnavailableSandboxRuntime),
            };
            let runtime_name = runtime.runtime_name();
            let service = Arc::new(
                ControlPlaneService::new(config, runtime)
                    .await
                    .context("failed to initialize control plane service")?,
            );
            let executions = Arc::clone(&service.executions);
            let state = AppState::new(service);
            let router = build_router(state);

            let listener = TcpListener::bind(bind_address)
                .await
                .with_context(|| format!("failed to bind listener on {bind_address}"))?;

            tracing::info!(%bind_address, runtime = runtime_name, "agent execution control plane listening");

            axum::serve(listener, router)
                .with_graceful_shutdown(shutdown_signal())
                .await
                .context("HTTP server terminated with error")?;

            executions.shutdown().await;
            tracing::info!("control plane shutdown complete");
            Ok(())
        }
        Command::McpStdio { config_path } => {
            let config = ControlPlaneConfig::load_from_path(&config_path)
                .with_context(|| format!("failed to load config from {}", config_path.display()))?;

            init_tracing(&config);

            let token = std::env::var("AECP_AGENT_TOKEN")
                .context("AECP_AGENT_TOKEN environment variable is required for mcp-stdio mode")?;
            let claimed_agent_id = std::env::var("AECP_AGENT_ID").ok();

            let runtime: Arc<dyn SandboxRuntime> = match config.runtime.kind {
                RuntimeKind::Docker => Arc::new(
                    DockerSandboxRuntime::from_config(&config.runtime)
                        .context("failed to initialize Docker sandbox runtime")?,
                ),
                RuntimeKind::Unavailable => Arc::new(UnavailableSandboxRuntime),
            };
            let service = Arc::new(
                ControlPlaneService::new(config, runtime)
                    .await
                    .context("failed to initialize control plane service")?,
            );

            let auth_header = format!("Bearer {token}");
            let identity = service
                .authenticate(Some(&auth_header), claimed_agent_id.as_deref())
                .context("failed to authenticate mcp-stdio agent credentials")?;

            tracing::info!(agent_id = %identity.id, "starting MCP stdio server");
            serve_stdio(service, identity).await
        }
    }
}

fn parse_cli(mut args: impl Iterator<Item = String>) -> Result<Command> {
    let first = args.next();
    match first.as_deref() {
        Some("--help") | Some("-h") | Some("help") => Ok(Command::Help),
        Some("--version") | Some("-V") => Ok(Command::Version),
        Some("serve") => {
            let config_path = parse_config_flag(args)?;
            Ok(Command::Serve { config_path })
        }
        Some("mcp-stdio") => {
            let config_path = parse_config_flag(args)?;
            Ok(Command::McpStdio { config_path })
        }
        Some("validate-config") => {
            let config_path = parse_config_flag(args)?;
            Ok(Command::ValidateConfig { config_path })
        }
        Some(other) => bail!("unknown command '{other}'. Run with --help for usage."),
        None => bail!("missing subcommand. Run with --help for usage."),
    }
}

fn parse_config_flag(mut args: impl Iterator<Item = String>) -> Result<PathBuf> {
    let mut path: Option<PathBuf> = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" | "-c" => {
                let val = args.next().context("expected file path after --config")?;
                path = Some(PathBuf::from(val));
            }
            "--help" | "-h" => {
                print_usage();
                std::process::exit(0);
            }
            other => bail!("unexpected argument '{other}'"),
        }
    }

    if let Some(p) = path {
        return Ok(p);
    }

    if let Ok(env_path) = std::env::var("AECP_CONFIG") {
        let trimmed = env_path.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }

    bail!("configuration path required via --config <path> or AECP_CONFIG")
}

fn init_tracing(config: &ControlPlaneConfig) {
    let filter =
        EnvFilter::try_new(&config.logging.level).unwrap_or_else(|_| EnvFilter::new("info"));

    match config.logging.format {
        LogFormat::Json => {
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_writer(std::io::stderr)
                .json()
                .init();
        }
        LogFormat::Pretty => {
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_writer(std::io::stderr)
                .init();
        }
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sigterm) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sigterm.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    tracing::info!("shutdown signal received");
}

fn print_usage() {
    println!(
        "{} {}\n\nUSAGE:\n  agent-execution-control-plane <COMMAND> [OPTIONS]\n\nCOMMANDS:\n  serve             Start the HTTP + Streamable HTTP MCP control-plane server\n  mcp-stdio         Start the MCP gateway over stdio (requires AECP_AGENT_TOKEN)\n  validate-config   Validate TOML configuration and exit\n\nOPTIONS:\n  -c, --config <PATH>   Path to configuration TOML (or set AECP_CONFIG)\n  -h, --help            Print help\n  -V, --version         Print version",
        env!("CARGO_PKG_NAME"),
        env!("CARGO_PKG_VERSION")
    );
}
