//! NSK command line interface (§ Phase 13) — kernel diagnostics & testing
//! tool. Not part of the kernel itself (§1.3).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;
use std::sync::Arc;

use nsk_provider::traits::SandboxProvider;

mod capabilities;
mod cleanup;
mod control;
mod doctor;
mod inspect;
mod report;
mod run;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ProviderChoice {
    /// Platform default (Linux on Linux, Seatbelt PoC on macOS,
    /// Job Objects MVP on Windows).
    Platform,
    /// Linux provider explicitly (works only on Linux hosts).
    Linux,
    /// macOS provider (Seatbelt PoC: workspace-write + network isolation,
    /// watchdog limits).
    Macos,
    /// Windows provider (Job Objects MVP: process-set + resource limits,
    /// no fs/network isolation).
    Windows,
    /// Test provider WITHOUT isolation — explicit opt-in only.
    Mock,
}

#[derive(Parser)]
#[command(
    name = "nsk",
    version,
    about = "NSK · Native Sandbox Kernel — diagnostics & testing CLI",
    long_about = None
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Probe the host and report usable isolation capabilities.
    Doctor {
        #[arg(long, value_enum, default_value = "platform")]
        provider: ProviderChoice,
        /// Emit JSON instead of a table.
        #[arg(long)]
        json: bool,
    },
    /// Print the capability report (alias of doctor with JSON default).
    Capabilities {
        #[arg(long, value_enum, default_value = "platform")]
        provider: ProviderChoice,
    },
    /// Run a program inside a sandbox (§14.3 execute).
    Run {
        /// Policy profile (§17).
        #[arg(long, value_enum, default_value = "minimal")]
        profile: ProfileChoice,
        /// Wall-time limit in seconds (overrides the profile).
        #[arg(long)]
        wall_time: Option<u64>,
        /// Memory limit in MiB (overrides the profile).
        #[arg(long)]
        memory: Option<u64>,
        /// Max processes (overrides the profile).
        #[arg(long)]
        pids: Option<u32>,
        /// Environment whitelist entries KEY=VALUE (repeatable).
        #[arg(long = "env")]
        env_vars: Vec<String>,
        /// Stdin from file.
        #[arg(long)]
        stdin_file: Option<PathBuf>,
        /// Stdin from a string.
        #[arg(long)]
        stdin_str: Option<String>,
        /// Do not delete the kernel-managed workspace afterwards.
        #[arg(long)]
        keep_workspace: bool,
        #[arg(long, value_enum, default_value = "platform")]
        provider: ProviderChoice,
        /// Relax isolation requirements (required for the mock provider;
        /// the program then runs WITHOUT isolation on the host).
        #[arg(long)]
        no_isolation: bool,
        /// Drop isolation domains the selected provider cannot provide
        /// (probed at runtime, loudly recorded in the result diagnostics).
        #[arg(long)]
        relax_unsupported: bool,
        /// Emit the full result as JSON.
        #[arg(long)]
        json: bool,
        /// Run-registry state directory (default: $NSK_STATE_DIR or the
        /// per-user state directory). The sandbox is published there so other
        /// processes can `ps`/`inspect`/`cancel` it.
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Do not publish the run to the registry (single-process mode).
        #[arg(long)]
        no_registry: bool,
        /// The program and its arguments (after `--`).
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Render a stored run result or a live registry record.
    Inspect {
        /// Path to a stored result JSON document (`run --json > result.json`).
        #[arg(conflicts_with = "id")]
        result_file: Option<PathBuf>,
        /// Sandbox id (or unique prefix) to inspect in the run registry.
        #[arg(long, conflicts_with = "result_file")]
        id: Option<String>,
        /// Run-registry state directory (default: $NSK_STATE_DIR or the
        /// per-user state directory).
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Emit the record as JSON.
        #[arg(long)]
        json: bool,
    },
    /// List sandboxes tracked by the run registry (any process).
    Ps {
        /// Include finished sandboxes (default: live and stale only).
        #[arg(long)]
        all: bool,
        /// Emit JSON instead of a table.
        #[arg(long)]
        json: bool,
        /// Run-registry state directory (default: $NSK_STATE_DIR or the
        /// per-user state directory).
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Cancel a sandbox started by any process (waits for its final state).
    Cancel {
        /// Sandbox id or unique id prefix (see `nsk ps`).
        id: String,
        /// Seconds to wait for the terminal record.
        #[arg(long, default_value_t = control::CANCEL_TIMEOUT.as_secs())]
        timeout: u64,
        /// Emit the final record as JSON.
        #[arg(long)]
        json: bool,
        /// Run-registry state directory (default: $NSK_STATE_DIR or the
        /// per-user state directory).
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Find and remove stale kernel-owned workspaces (recovery tooling).
    Cleanup {
        /// Workspace base directory (default: <tmpdir>/nsk-workspaces).
        #[arg(long)]
        base_dir: Option<PathBuf>,
        /// Only report what would be removed.
        #[arg(long)]
        dry_run: bool,
        /// Actually remove stale workspaces.
        #[arg(long)]
        yes: bool,
        /// Run-registry state directory (finished records older than a day
        /// are pruned together with stale workspaces).
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ProfileChoice {
    Minimal,
    Strict,
    Extended,
}

fn make_provider(choice: ProviderChoice) -> Result<Arc<dyn SandboxProvider>, String> {
    match choice {
        ProviderChoice::Platform => {
            nsk_runtime::create_default_provider().map_err(|e| e.to_string())
        }
        ProviderChoice::Linux => Ok(Arc::new(nsk_provider_linux::LinuxProvider::new(
            nsk_provider_linux::LinuxProviderConfig::default(),
        ))),
        ProviderChoice::Macos => Ok(Arc::new(nsk_provider_macos::MacOSProvider::new())),
        ProviderChoice::Windows => Ok(Arc::new(nsk_provider_windows::WindowsProvider::new())),
        ProviderChoice::Mock => Ok(nsk_runtime::create_mock_provider()),
    }
}

/// Open the run registry, degrading to single-process mode with a warning
/// when the state directory is unusable: a sandbox must never refuse to run
/// just because its diagnostics cannot be published.
fn open_registry(state_dir: Option<PathBuf>) -> Option<nsk_runtime::RunRegistry> {
    let dir = state_dir.unwrap_or_else(nsk_runtime::default_state_dir);
    match nsk_runtime::RunRegistry::new(&dir) {
        Ok(registry) => Some(registry),
        Err(e) => {
            eprintln!(
                "warning: run registry unavailable at {}: {e}",
                dir.display()
            );
            None
        }
    }
}

/// Registry for commands that cannot work without one.
fn require_registry(state_dir: Option<PathBuf>) -> nsk_runtime::RunRegistry {
    let dir = state_dir.unwrap_or_else(nsk_runtime::default_state_dir);
    match nsk_runtime::RunRegistry::new(&dir) {
        Ok(registry) => registry,
        Err(e) => {
            eprintln!("cannot open run registry at {}: {e}", dir.display());
            std::process::exit(4);
        }
    }
}

fn init_tracing() {
    use tracing_subscriber::EnvFilter;
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    // Logs go to stderr: stdout carries machine-readable output (`--json`),
    // and a warning line in front of a JSON document breaks every consumer.
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init();
}

#[tokio::main]
async fn main() {
    init_tracing();
    let cli = Cli::parse();

    match cli.command {
        Commands::Doctor { provider, json } => {
            let provider = match make_provider(provider) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("error: {e}");
                    std::process::exit(4);
                }
            };
            match provider.probe().await {
                Ok(caps) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&caps).unwrap_or_default()
                        );
                    } else {
                        doctor::print_report(&caps, provider.name());
                    }
                }
                Err(e) => {
                    eprintln!("probe failed: {e}");
                    std::process::exit(4);
                }
            }
        }

        Commands::Capabilities { provider } => {
            let provider = match make_provider(provider) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("error: {e}");
                    std::process::exit(4);
                }
            };
            match provider.probe().await {
                Ok(caps) => {
                    let rows = capabilities::flatten(&caps);
                    let doc = serde_json::json!({
                        "platform": caps.platform,
                        "provider": provider.name(),
                        "capabilities": rows,
                        "isolated_execution_available": capabilities::isolation_usable(&caps),
                    });
                    println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
                }
                Err(e) => {
                    eprintln!("probe failed: {e}");
                    std::process::exit(4);
                }
            }
        }

        Commands::Run {
            profile,
            wall_time,
            memory,
            pids,
            env_vars,
            stdin_file,
            stdin_str,
            keep_workspace,
            provider,
            no_isolation,
            relax_unsupported,
            json,
            state_dir,
            no_registry,
            command,
        } => {
            let provider = match make_provider(provider) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("error: {e}");
                    std::process::exit(4);
                }
            };

            if provider.name() == "mock" && !no_isolation {
                eprintln!("refusing: the mock provider provides NO isolation.");
                eprintln!(
                    "pass --no-isolation to acknowledge this for tests, or use a Linux host for real isolation."
                );
                std::process::exit(4);
            }
            if provider.name() == "mock" && no_isolation {
                eprintln!("WARNING: running WITHOUT isolation (mock provider) — for tests only");
            }

            let mut env = Vec::new();
            for var in env_vars {
                if let Some((k, v)) = var.split_once('=') {
                    env.push((k.to_string(), v.to_string()));
                } else {
                    eprintln!("invalid --env entry (want KEY=VALUE): {var}");
                    std::process::exit(4);
                }
            }

            let profile_name = match profile {
                ProfileChoice::Minimal => "minimal",
                ProfileChoice::Strict => "strict",
                ProfileChoice::Extended => "extended",
            };
            let mut spec = match run::build_spec(
                command[0].clone(),
                command[1..].to_vec(),
                profile_name,
                wall_time,
                memory,
                pids,
                stdin_file.map(|p| p.display().to_string()),
                stdin_str,
                keep_workspace,
                env,
            ) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("invalid spec: {e}");
                    std::process::exit(4);
                }
            };
            if no_isolation {
                run::relax_isolation(&mut spec);
            }
            if relax_unsupported {
                // Probe once and drop exactly the domains the provider
                // cannot honor — the result diagnostics record every drop.
                match provider.probe().await {
                    Ok(caps) => {
                        let dropped = run::relax_unsupported_domains(&mut spec, &caps);
                        if dropped.is_empty() {
                            eprintln!(
                                "--relax-unsupported: nothing to relax (all requested domains are available)"
                            );
                        } else {
                            eprintln!(
                                "WARNING: --relax-unsupported dropped unavailable domains: {}",
                                dropped.join(", ")
                            );
                        }
                    }
                    Err(e) => {
                        eprintln!("probe failed: {e}");
                        std::process::exit(4);
                    }
                }
            }

            // Publish the run cross-process unless explicitly disabled: this
            // is what makes `nsk ps` / `nsk cancel` work from another shell.
            let registry = if no_registry {
                None
            } else {
                open_registry(state_dir)
            };

            let runtime = match run::build_runtime(provider, registry).await {
                Ok(rt) => rt,
                Err(e) => {
                    eprintln!("runtime init failed: {e}");
                    std::process::exit(4);
                }
            };

            match run::run(runtime, spec, json).await {
                Ok(code) => std::process::exit(code),
                Err(e) => {
                    eprintln!("execution failed: {e}");
                    std::process::exit(4);
                }
            }
        }

        Commands::Inspect {
            result_file,
            id,
            state_dir,
            json,
        } => {
            let outcome = match (result_file, id) {
                (Some(path), _) => inspect::inspect(&path),
                (None, Some(target)) => {
                    let registry = require_registry(state_dir);
                    inspect::inspect_record(&registry, &target, json)
                }
                (None, None) => Err(
                    "give a result file (`nsk inspect result.json`) or --id <sandbox-id>".into(),
                ),
            };
            match outcome {
                Ok(code) => std::process::exit(code),
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(4);
                }
            }
        }

        Commands::Ps {
            all,
            json,
            state_dir,
        } => {
            let registry = require_registry(state_dir);
            if json {
                let views = match registry.list() {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("cannot read run registry: {e}");
                        std::process::exit(4);
                    }
                };
                let views: Vec<_> = if all {
                    views
                } else {
                    views
                        .into_iter()
                        .filter(|v| v.liveness != nsk_runtime::RunLiveness::Finished)
                        .collect()
                };
                println!(
                    "{}",
                    serde_json::to_string_pretty(&views).unwrap_or_default()
                );
            } else if let Err(e) = control::print_list(&registry, all) {
                eprintln!("{e}");
                std::process::exit(4);
            }
        }

        Commands::Cancel {
            id,
            timeout,
            json,
            state_dir,
        } => {
            let registry = require_registry(state_dir);
            match control::cancel(
                &registry,
                &id,
                std::time::Duration::from_secs(timeout),
                json,
            )
            .await
            {
                Ok(code) => std::process::exit(code),
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(4);
                }
            }
        }

        Commands::Cleanup {
            base_dir,
            dry_run,
            yes,
            state_dir,
        } => match cleanup::run_cleanup(base_dir, dry_run, yes, state_dir) {
            Ok(_) => {}
            Err(e) => {
                eprintln!("cleanup failed: {e}");
                std::process::exit(4);
            }
        },
    }
}
