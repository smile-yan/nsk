//! `run` subcommand implementation (§ Phase 13).

use std::io::Read;
use std::sync::Arc;

use nsk_core::error::SandboxError;
use nsk_core::result::SandboxStatus;
use nsk_core::spec::{CommandSpec, SandboxSpec, StdinSpec, WorkspaceSpec};
use nsk_provider::traits::SandboxProvider;
use nsk_runtime::{SandboxRuntime, SandboxRuntimeBuilder};

/// Execution outcome classification for the process exit code.
pub fn exit_code_for(status: SandboxStatus) -> i32 {
    match status {
        SandboxStatus::Success => 0,
        SandboxStatus::NonZeroExit => 2,
        SandboxStatus::TimeLimitExceeded
        | SandboxStatus::CpuLimitExceeded
        | SandboxStatus::MemoryLimitExceeded
        | SandboxStatus::ProcessLimitExceeded
        | SandboxStatus::OutputLimitExceeded
        | SandboxStatus::DiskLimitExceeded => 3,
        SandboxStatus::Cancelled => 130,
        SandboxStatus::SpawnFailed
        | SandboxStatus::IsolationFailed
        | SandboxStatus::ResourceLimitUnavailable
        | SandboxStatus::InternalError => 4,
    }
}

/// Build the runtime for a chosen provider.
///
/// `registry` enables the cross-process run registry (so other processes can
/// see and cancel the run); `None` keeps the single-process kernel.
pub async fn build_runtime(
    provider: Arc<dyn SandboxProvider>,
    registry: Option<nsk_runtime::RunRegistry>,
) -> Result<Arc<dyn SandboxRuntime>, SandboxError> {
    let mut builder = SandboxRuntimeBuilder::new().with_provider(provider);
    if let Some(registry) = registry {
        builder = builder.with_run_registry(registry);
    }
    Ok(Arc::new(builder.build().await?))
}

/// Build a spec from CLI options.
#[allow(clippy::too_many_arguments)]
pub fn build_spec(
    executable: String,
    args: Vec<String>,
    profile: &str,
    wall_time_override: Option<u64>,
    memory_mb_override: Option<u64>,
    pids_override: Option<u32>,
    stdin_file: Option<String>,
    stdin_str: Option<String>,
    keep_workspace: bool,
    env: Vec<(String, String)>,
) -> Result<SandboxSpec, SandboxError> {
    let mut policy = match profile {
        "strict" => nsk_core::policy::SandboxPolicy::strict(),
        "extended" => nsk_core::policy::SandboxPolicy::extended(),
        _ => nsk_core::policy::SandboxPolicy::minimal(),
    };
    if let Some(secs) = wall_time_override {
        policy.resources.wall_time = std::time::Duration::from_secs(secs);
    }
    if let Some(mb) = memory_mb_override {
        policy.resources.memory_bytes = mb * 1024 * 1024;
    }
    if let Some(pids) = pids_override {
        policy.resources.max_processes = pids;
        policy.process.max_processes = pids;
    }

    let stdin = if let Some(file) = stdin_file {
        let bytes = std::fs::read(&file)
            .map_err(|e| SandboxError::Internal(format!("cannot read stdin file {file}: {e}")))?;
        StdinSpec::Bytes(bytes)
    } else if let Some(s) = stdin_str {
        StdinSpec::Bytes(s.into_bytes())
    } else {
        StdinSpec::Closed
    };

    let mut spec = SandboxSpec::new(CommandSpec::new(executable).args(args).stdin_bytes(
        match stdin {
            StdinSpec::Bytes(b) => b,
            StdinSpec::Closed => Vec::new(),
        },
    ));
    spec.workspace = WorkspaceSpec {
        root: Default::default(),
        writable_paths: Default::default(),
        readonly_paths: Default::default(),
        cleanup_on_exit: !keep_workspace,
    };
    for (k, v) in env {
        spec.environment = spec.environment.with(k, v);
    }
    spec.policy = policy;
    Ok(spec)
}

/// Relax the isolation policy for providers that cannot provide it
/// (explicit `--no-isolation` / mock provider path; loudly warned by main).
pub fn relax_isolation(spec: &mut SandboxSpec) {
    spec.policy.isolation = nsk_core::policy::IsolationPolicy {
        isolate_process: false,
        isolate_filesystem: false,
        isolate_network: false,
        isolate_ipc: false,
        isolate_uts: false,
    };
    spec.policy.filesystem.isolate_root = false;
    spec.policy.filesystem.deny_host_paths = false;
    spec.policy.security.no_new_privileges = false;
    spec.policy.security.drop_privileges = false;
    spec.policy.security.require_user_namespace = false;
    spec.policy.security.require_cgroup = false;
}

/// Drop exactly the isolation domains the probed provider cannot provide,
/// returning what was dropped (surfaced as loud CLI warnings; the resolver
/// additionally records every limitation in the result diagnostics).
pub fn relax_unsupported_domains(
    spec: &mut SandboxSpec,
    caps: &nsk_core::capability::PlatformCapabilities,
) -> Vec<String> {
    use nsk_core::capability::CapabilityStatus;
    let mut dropped = Vec::new();
    let iso = &caps.isolation;

    let mut relax = |available: bool, name: &str, spec: &mut SandboxSpec| {
        if !available {
            dropped.push(name.to_string());
            match name {
                "process" => spec.policy.isolation.isolate_process = false,
                "filesystem" => {
                    spec.policy.isolation.isolate_filesystem = false;
                    spec.policy.filesystem.isolate_root = false;
                    spec.policy.filesystem.deny_host_paths = false;
                }
                "network" => spec.policy.isolation.isolate_network = false,
                "ipc" => spec.policy.isolation.isolate_ipc = false,
                "uts" => spec.policy.isolation.isolate_uts = false,
                "no_new_privileges" => spec.policy.security.no_new_privileges = false,
                "user_namespace" => spec.policy.security.require_user_namespace = false,
                _ => {}
            }
        }
    };

    relax(
        // The resolver matches the process domain against `pid_namespace`
        // (a process *set* mechanism does not isolate process visibility), so
        // the CLI must use the same criterion — otherwise runs are refused for
        // a domain the provider cannot provide.
        iso.pid_namespace.is_available(),
        "process",
        spec,
    );
    relax(iso.filesystem_isolation.is_available(), "filesystem", spec);
    relax(iso.network_isolation.is_available(), "network", spec);
    relax(iso.ipc_namespace.is_available(), "ipc", spec);
    relax(iso.uts_namespace.is_available(), "uts", spec);
    relax(
        caps.security.no_new_privileges.is_available(),
        "no_new_privileges",
        spec,
    );
    if spec.policy.security.require_user_namespace && !iso.user_namespace.is_available() {
        spec.policy.security.require_user_namespace = false;
        dropped.push("user_namespace".to_string());
    }
    if spec.policy.security.require_cgroup
        && caps.resources.cgroup_v2 != CapabilityStatus::Available
    {
        spec.policy.security.require_cgroup = false;
        dropped.push("require_cgroup".to_string());
    }
    // Host-path hiding and root remapping are namespace-only capabilities;
    // providers with other filesystem mechanisms (e.g. AppContainer) cannot
    // honor them and refuse (fail-closed) — drop them explicitly here.
    if !iso.mount_namespace.is_available() {
        if spec.policy.filesystem.deny_host_paths {
            spec.policy.filesystem.deny_host_paths = false;
            dropped.push("deny_host_paths".to_string());
        }
        if spec.policy.filesystem.isolate_root {
            spec.policy.filesystem.isolate_root = false;
            dropped.push("isolate_root".to_string());
        }
    }
    dropped
}

/// Run a program inside the sandbox; returns the CLI exit code.
///
/// Uses `create` + `start` + `wait` (instead of `execute`) for one reason:
/// the sandbox id is known before the program starts, so it can be announced
/// (and cancelled from another terminal via `nsk cancel`), and Ctrl-C can
/// request a *cancellation* instead of dropping the future and leaving the
/// child tree running.
pub async fn run(
    runtime: Arc<dyn SandboxRuntime>,
    spec: SandboxSpec,
    json: bool,
) -> Result<i32, SandboxError> {
    let id = runtime.create(spec).await?;
    eprintln!("[nsk] sandbox {id} created — cancel with `nsk cancel {id}`");
    runtime.start(id).await?;

    let result = tokio::select! {
        r = runtime.wait(id) => r?,
        _ = tokio::signal::ctrl_c() => {
            eprintln!("[nsk] SIGINT received — cancelling sandbox {id}");
            runtime.cancel(id).await?;
            runtime.wait(id).await?
        }
    };

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&*result).unwrap_or_default()
        );
    } else {
        crate::report::print_result_summary(&result);
    }
    Ok(exit_code_for(result.status))
}

/// Read stdin passthrough bytes from the actual process stdin when requested.
#[allow(dead_code)]
pub fn read_stdin_bytes() -> Option<Vec<u8>> {
    let mut buf = Vec::new();
    match std::io::stdin().read_to_end(&mut buf) {
        Ok(0) => None,
        Ok(_) => Some(buf),
        Err(_) => None,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn exit_code_classification() {
        assert_eq!(exit_code_for(SandboxStatus::Success), 0);
        assert_eq!(exit_code_for(SandboxStatus::NonZeroExit), 2);
        assert_eq!(exit_code_for(SandboxStatus::TimeLimitExceeded), 3);
        assert_eq!(exit_code_for(SandboxStatus::MemoryLimitExceeded), 3);
        assert_eq!(exit_code_for(SandboxStatus::Cancelled), 130);
        assert_eq!(exit_code_for(SandboxStatus::IsolationFailed), 4);
    }

    #[test]
    fn spec_building() {
        let spec = build_spec(
            "/bin/echo".into(),
            vec!["hi".into()],
            "strict",
            Some(3),
            Some(64),
            Some(4),
            None,
            None,
            false,
            vec![("A".into(), "B".into())],
        )
        .expect("spec");
        assert_eq!(
            spec.policy.resources.wall_time,
            std::time::Duration::from_secs(3)
        );
        assert_eq!(spec.policy.resources.memory_bytes, 64 * 1024 * 1024);
        assert_eq!(spec.policy.process.max_processes, 4);
        assert_eq!(spec.command.args.len(), 1);
        assert_eq!(spec.environment.variables.len(), 1);
        assert!(spec.workspace.cleanup_on_exit);
    }

    #[tokio::test]
    async fn run_end_to_end_mock() {
        let provider = nsk_provider::create_mock_provider();
        // Relax isolation like the CLI's --no-isolation would.
        let mut spec = build_spec(
            "/bin/echo".into(),
            vec!["cli-test".into()],
            "minimal",
            None,
            None,
            None,
            None,
            None,
            false,
            vec![],
        )
        .unwrap();
        relax_isolation(&mut spec);
        let runtime = build_runtime(provider, None).await.unwrap();
        let code = run(runtime, spec, false).await.unwrap();
        assert_eq!(code, 0);
    }

    /// `--relax-unsupported` must produce a policy the resolver accepts.
    /// On a provider that isolates filesystem/network by mechanism but has no
    /// PID namespace, the process domain has to be dropped — exactly what the
    /// resolver would otherwise refuse.
    #[test]
    fn relax_drops_domains_the_resolver_cannot_match() {
        use nsk_core::capability::{
            CapabilityStatus, CgroupControllers, IsolationCapabilities, Platform,
            PlatformCapabilities, ResourceCapabilities, SecurityCapabilities, ToolInfo,
        };
        let a = CapabilityStatus::Available;
        let u = CapabilityStatus::Unsupported;
        let caps = PlatformCapabilities {
            platform: Platform::Unknown,
            isolation: IsolationCapabilities {
                filesystem_isolation: a,
                network_isolation: a,
                launcher: ToolInfo {
                    status: a,
                    ..Default::default()
                },
                ..Default::default()
            },
            resources: ResourceCapabilities {
                cgroup_v2: u,
                controllers: CgroupControllers::unsupported(),
                rlimits: u,
                // Memory and process limits must be enforceable for the spec
                // to resolve at all; the degraded rlimit rungs are the only
                // ones left without cgroups on this fixture.
                rlimit_address_space: a,
                rlimit_processes: a,
                memory_watchdog: u,
                process_watchdog: u,
                process_tree_kill: a,
                disk_quota: u,
                disk_watchdog: a,
            },
            security: SecurityCapabilities {
                seccomp: u,
                no_new_privileges: u,
                privilege_dropping: a,
            },
            diagnostics: Vec::new(),
        };
        let mut spec = build_spec(
            "/bin/echo".into(),
            vec![],
            "minimal",
            None,
            None,
            None,
            None,
            None,
            false,
            vec![],
        )
        .unwrap();
        let dropped = relax_unsupported_domains(&mut spec, &caps);
        assert!(dropped.contains(&"process".to_string()), "{dropped:?}");
        assert!(dropped.contains(&"ipc".to_string()), "{dropped:?}");
        assert!(dropped.contains(&"uts".to_string()), "{dropped:?}");
        // The verified domains stay requested — they are really provided.
        assert!(spec.policy.isolation.isolate_filesystem);
        assert!(spec.policy.isolation.isolate_network);
        assert!(!spec.policy.isolation.isolate_process);
        // And the relaxed spec resolves, which is the point of the flag.
        let eff = nsk_policy::effective::resolve(&spec, &caps).expect("relaxed spec must resolve");
        assert_eq!(
            eff.applied.isolation.filesystem,
            CapabilityStatus::Available
        );
        assert_eq!(eff.applied.isolation.network, CapabilityStatus::Available);
    }
}
