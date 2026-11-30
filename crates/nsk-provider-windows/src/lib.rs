//! # nsk-provider-windows
//!
//! Windows provider — **Job Objects + restricted token + AppContainer**
//! (design document §11, phases 15–16).
//!
//! Windows has no namespaces, cgroups or POSIX rlimits; §11 prescribes an
//! independent security design instead of copying Linux semantics. This
//! provider implements the pieces whose boundaries are well-defined and
//! verifiable, and reports everything else honestly:
//!
//! * **Job Objects** ([`job`], §11.3): process-set containment, preventive
//!   per-tree limits (memory commit, active process count, CPU rate hard
//!   limit), UI restrictions, and whole-tree termination
//!   (`TerminateJobObject`, `KILL_ON_JOB_CLOSE` backstop). The child is
//!   created `CREATE_SUSPENDED` and resumed only *after* job assignment —
//!   no escape window for grandchildren. Limit crossings are reported by the
//!   kernel through the job's completion port (notification threshold +
//!   `JOB_OBJECT_MSG_*`), so the runtime classifies them deterministically
//!   instead of inferring from exit codes (§7.4, [`limit_events`]).
//! * **Restricted Token** ([`token`] + [`spawn`], §11.4): every sandboxed
//!   child is created via `CreateProcessAsUserW` with a primary token
//!   derived through `DuplicateTokenEx` → `CreateRestrictedToken`
//!   (`DISABLE_MAX_PRIVILEGE`), self-managed pipes and a
//!   `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` inheritance allowlist. The probe
//!   verifies the full path functionally (spawn a trivial child with the
//!   token, require exit 0), so `privilege_dropping` reports `Available`
//!   only where restricted-token spawn actually works.
//! * **AppContainer** ([`appcontainer`], §11.5): profile lifecycle
//!   (create/derive/delete), container spawn via
//!   `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES`, **real security
//!   verification** of the isolation boundary — and the *wiring* of that
//!   boundary into policy enforcement: `prepare` creates a per-sandbox
//!   profile and grants exactly the workspace/policy scopes, `spawn` enters
//!   the container (no capabilities granted, so no network), `cleanup`
//!   deletes the profile. `filesystem_isolation` / `network_isolation` are
//!   claimed only for the domains whose verification passed (§2.6).
//!
//! Fail-closed rules (§2.4):
//! * filesystem/network isolation requested while the AppContainer boundary
//!   is unverified → refused by the Policy Engine (the capability fields
//!   stay `Unsupported`);
//! * `filesystem.isolate_root` → refused by `prepare` (AppContainer gates
//!   access per path but does not remap the filesystem root);
//! * a network policy other than `Disabled` while the container is in use →
//!   refused by `prepare` (the container runs with zero network
//!   capabilities, so even loopback is denied);
//! * profile creation or scope grants fail → refused by `prepare` (never a
//!   silently unconfined spawn);
//! * Job Objects unavailable/broken → refused by the Policy Engine
//!   (memory/process limits have no fallback mechanism on Windows);
//! * probed on a non-Windows host → everything `Unsupported`, `prepare`
//!   refuses.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod cmdline;
pub mod limit_events;
pub mod limits;
pub mod probe;

#[cfg(windows)]
pub mod appcontainer;
#[cfg(windows)]
pub mod job;
#[cfg(windows)]
pub mod spawn;
#[cfg(windows)]
pub mod token;

use std::sync::Arc;

use async_trait::async_trait;
use tracing::debug;

use nsk_core::capability::PlatformCapabilities;
use nsk_core::diagnostic::{Diagnostic, codes};
use nsk_core::error::SandboxError;
use nsk_core::policy::NetworkPolicy;
use nsk_core::result::ResourceUsage;
use nsk_provider::traits::{
    ExecutionPlan, PrepareContext, PreparedSandbox, ProviderResources, RunningSandbox,
    SandboxProvider, SpawnContext,
};

/// `CREATE_SUSPENDED`: the supervisor spawns the child suspended so the
/// provider can place it under the Job Object before its first instruction.
#[cfg(windows)]
pub const CREATE_SUSPENDED: u32 = 0x0000_0004;

/// Deterministic AppContainer profile name for one sandbox:
/// `nsk.sb.<uuid>`.
///
/// AppContainer profile names are limited to 50 characters of
/// `[A-Za-z0-9.-]`; a UUID (36 characters) fits after the 7-character
/// prefix, and being sandbox-unique means concurrent sandboxes never share
/// — or delete — each other's profile (§11.5).
pub fn appcontainer_profile_name(id: &nsk_core::id::SandboxId) -> String {
    format!("nsk.sb.{id}")
}

/// Windows provider (Job Objects + restricted token + AppContainer).
#[derive(Debug, Default, Clone)]
pub struct WindowsProvider {
    probe_cache: Arc<tokio::sync::OnceCell<PlatformCapabilities>>,
}

impl WindowsProvider {
    pub fn new() -> Self {
        Self::default()
    }

    /// Capabilities, probed once per provider instance.
    pub async fn capabilities(&self) -> Result<PlatformCapabilities, SandboxError> {
        let caps = self
            .probe_cache
            .get_or_init(|| async move {
                if cfg!(windows) {
                    crate::probe::probe_capabilities().await
                } else {
                    crate::probe::probe_capabilities_off_host()
                }
            })
            .await
            .clone();
        Ok(caps)
    }

    /// Build the execution plan + job limits (unit-testable core).
    ///
    /// `container` selects the AppContainer execution path, which changes
    /// the environment block: creating a container process expands
    /// `LOCALAPPDATA`/`USERPROFILE` **from the child block** to derive the
    /// container's private storage (`ERROR_ENVVAR_NOT_FOUND` 203 otherwise,
    /// see [`cmdline::minimal_child_env`]).
    fn build_execution_plan(
        &self,
        ctx: &PrepareContext,
        container: bool,
    ) -> Result<(ExecutionPlan, limits::JobLimits), SandboxError> {
        let spec = &ctx.spec;
        let policy = &ctx.policy;
        let r = &policy.requested.resources;

        // Host paths are used verbatim (Job Objects do not remap paths);
        // canonicalize the workspace + working directory for determinism.
        let workspace_root = ctx.workspace.root.clone();
        let cwd = spec.working_directory(&workspace_root).to_path_buf();

        // Explicit environment whitelist (never the host env, §5.4).
        let mut env: Vec<(String, String)> = if container {
            cmdline::minimal_child_env()
        } else {
            // SystemRoot/COMSPEC are required by cmd.exe and the loader.
            vec![
                ("SystemRoot".into(), "C:\\Windows".into()),
                ("windir".into(), "C:\\Windows".into()),
                ("PATH".into(), "C:\\Windows\\System32;C:\\Windows".into()),
                ("COMSPEC".into(), "C:\\Windows\\system32\\cmd.exe".into()),
            ]
        };
        let tmp = workspace_root.join("tmp");
        if std::fs::create_dir_all(&tmp).is_ok() {
            // Child-facing text: the canonicalized workspace root carries
            // the `\\?\` verbatim prefix, which tools parse as a UNC path.
            let tmp_text = cmdline::child_path(&tmp).display().to_string();
            env.retain(|(k, _)| k != "TEMP" && k != "TMP");
            env.push(("TEMP".into(), tmp_text.clone()));
            env.push(("TMP".into(), tmp_text));
        }
        for var in &spec.environment.variables {
            env.retain(|(k, _)| k != &var.key);
            env.push((var.key.clone(), var.value.clone()));
        }

        // The executable may be bare (cmd resolves via PATH); record it as
        // given. Args are passed through (no shell interpretation).
        let mut argv = vec![spec.command.executable.display().to_string()];
        for a in &spec.command.args {
            argv.push(a.to_string_lossy().to_string());
        }

        // No rlimits on Windows; NOFILE/FSIZE have no mechanism and the
        // resolver records them Unsupported (never claimed as enforced).

        let cpu_quota = policy
            .applied
            .resources
            .iter()
            .find(|l| l.kind == nsk_policy::effective::LimitKind::CpuQuota)
            .and_then(|l| l.effective.as_ref())
            .and_then(|s| s.split(' ').next()?.parse::<f64>().ok());

        let job_limits = limits::JobLimits::from_policy(
            r.memory_bytes,
            r.max_processes,
            cpu_quota,
            true, // UI restrictions: clipboard/handles/global atoms/exit
        );

        let plan = ExecutionPlan {
            argv,
            cwd: Some(cwd),
            env,
            stdin: spec.command.stdin.clone(),
            process_group: false,
            rlimits: Vec::new(),
            inline_sandbox: None,
        };
        Ok((plan, job_limits))
    }
}

/// The AppContainer is the enforcement path for the domains the resolver
/// actually applied: when either filesystem or network isolation resolves
/// to `Available`, the sandbox must run inside a container — otherwise the
/// applied policy would claim isolation that is not enforced.
fn wants_appcontainer(policy: &nsk_policy::EffectivePolicy) -> bool {
    policy.applied.isolation.filesystem.is_available()
        || policy.applied.isolation.network.is_available()
}

/// Refuse the policy shapes the AppContainer cannot honor, before any
/// resource is created (fail-closed, §2.4).
fn check_container_policy(ctx: &PrepareContext) -> Result<(), SandboxError> {
    if ctx.policy.requested.filesystem.isolate_root {
        return Err(SandboxError::Isolation(
            "filesystem.isolate_root cannot be honored on Windows: the AppContainer gates \
             access per path but does not remap the filesystem root (set it to false; \
             workspace writes are still the only granted writes)"
                .into(),
        ));
    }
    // A container without capabilities has no network at all — even loopback
    // connects are refused by the boundary (asserted by the probe), so only
    // NetworkPolicy::Disabled can be honored truthfully.
    if ctx.policy.requested.network != NetworkPolicy::Disabled {
        return Err(SandboxError::Isolation(format!(
            "network policy {:?} cannot be honored inside an AppContainer: the sandbox runs \
             with zero network capabilities, so even loopback connects are denied (use \
             NetworkPolicy::Disabled, or run without network isolation)",
            ctx.policy.requested.network
        )));
    }
    Ok(())
}

/// Create the sandbox's AppContainer profile and grant exactly its scopes.
///
/// Fail-closed: a profile is returned only when every scope the sandbox
/// needs was granted; a partially granted profile is deleted again so no
/// half-confined container identity leaks onto the machine.
#[cfg(windows)]
fn create_appcontainer(
    ctx: &PrepareContext,
) -> Result<appcontainer::AppContainerProfile, SandboxError> {
    let name = appcontainer_profile_name(&ctx.id);
    let profile = appcontainer::AppContainerProfile::create_or_open(&name)?;
    if let Err(e) = grant_container_scopes(ctx, &profile) {
        let _ = profile.delete();
        return Err(e);
    }
    debug!(sandbox = %ctx.id, profile = %name, "AppContainer profile created and scoped");
    Ok(profile)
}

/// Grant the workspace and every policy-declared path to the container SID.
///
/// Scopes (§5.6 `FilesystemPolicy`):
/// * workspace root + `writable_paths` (workspace and policy) →
///   read/write/execute (plus the Low mandatory label writes require),
/// * `readonly_paths` (workspace and policy) → read/execute,
/// * the working directory when it lies outside those scopes (the child
///   must be able to start there),
/// * the executable's directory when it is a user path — the loader also
///   opens sibling DLLs. Windows system trees are skipped: they already
///   grant read/execute to `ALL APPLICATION PACKAGES` and rewriting their
///   DACLs would need ownership the caller does not have.
///
/// `deny_host_paths` is honored by construction: nothing outside these
/// scopes receives an ACE for the container SID, so unlisted host paths are
/// unreachable from the container (the OS system trees stay readable, as
/// under every container design — a Windows process cannot start
/// otherwise).
#[cfg(windows)]
fn grant_container_scopes(
    ctx: &PrepareContext,
    profile: &appcontainer::AppContainerProfile,
) -> Result<(), SandboxError> {
    let mut writable: Vec<std::path::PathBuf> = vec![ctx.workspace.root.clone()];
    writable.extend(ctx.spec.workspace.writable_paths.iter().cloned());
    writable.extend(
        ctx.policy
            .requested
            .filesystem
            .writable_paths
            .iter()
            .cloned(),
    );
    let mut readable: Vec<std::path::PathBuf> = Vec::new();
    readable.extend(ctx.spec.workspace.readonly_paths.iter().cloned());
    readable.extend(
        ctx.policy
            .requested
            .filesystem
            .readonly_paths
            .iter()
            .cloned(),
    );
    writable.sort();
    writable.dedup();
    readable.sort();
    readable.dedup();

    // The child starts in its working directory, so it must be reachable
    // even when the caller picked one outside the write scopes.
    let cwd = ctx
        .spec
        .working_directory(&ctx.workspace.root)
        .to_path_buf();
    if !covered_by(&cwd, &writable) && !covered_by(&cwd, &readable) {
        readable.push(cwd);
    }

    let executable = &ctx.spec.command.executable;
    if let Some(dir) = executable.parent() {
        if executable.is_absolute()
            && executable.is_file()
            && !covered_by(dir, &writable)
            && !covered_by(dir, &readable)
            && !is_system_path(dir)
        {
            readable.push(dir.to_path_buf());
        }
    }

    for path in &writable {
        appcontainer::grant_access(path, profile).map_err(|e| {
            SandboxError::Isolation(format!(
                "cannot grant the sandbox container write access to {}: {e}",
                path.display()
            ))
        })?;
    }
    for path in &readable {
        appcontainer::grant_read_access(path, profile).map_err(|e| {
            SandboxError::Isolation(format!(
                "cannot grant the sandbox container read access to {}: {e}",
                path.display()
            ))
        })?;
    }
    Ok(())
}

/// Is `path` inside any of `dirs`? (Granted DACL ACEs are inheritable, so a
/// grant on a directory covers everything below it.)
#[cfg(windows)]
fn covered_by(path: &std::path::Path, dirs: &[std::path::PathBuf]) -> bool {
    dirs.iter().any(|dir| path.starts_with(dir))
}

/// Is `path` inside a Windows system tree? Those already grant
/// read/execute to `ALL APPLICATION PACKAGES`, so a container needs no
/// grant there.
#[cfg(windows)]
fn is_system_path(path: &std::path::Path) -> bool {
    [
        "SystemRoot",
        "windir",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramData",
    ]
    .iter()
    .filter_map(|key| std::env::var(key).ok())
    .any(|root| !root.is_empty() && path.starts_with(&root))
}

/// Resources owned by a running Windows sandbox.
#[derive(Debug)]
pub struct WindowsResources {
    pub id: nsk_core::id::SandboxId,
    /// Present on Windows hosts: the managed job object.
    #[cfg(windows)]
    pub job: Option<job::JobObject>,
    /// Present when filesystem/network isolation is applied: the sandbox's
    /// AppContainer profile (the container spawn enters it, cleanup deletes
    /// it).
    #[cfg(windows)]
    pub appcontainer: Option<appcontainer::AppContainerProfile>,
    /// Profile deletion is idempotent: the second cleanup must not report a
    /// spurious failure for an already-removed profile.
    #[cfg(windows)]
    profile_deleted: std::sync::atomic::AtomicBool,
    /// Idempotency for the non-Windows path (which never creates resources).
    #[cfg(not(windows))]
    pub _unused: (),
}

impl ProviderResources for WindowsResources {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    fn attach(&self, pid: u32) -> Result<(), SandboxError> {
        #[cfg(windows)]
        {
            if let Some(job) = &self.job {
                // SAFETY: OpenProcess handle is closed on all paths below.
                unsafe {
                    let proc_handle = crate::job::open_process_for_job(pid)?;
                    let result = job.assign(proc_handle);
                    crate::job::close_process_handle(proc_handle);
                    result?;
                }
                // Resume the suspended child now that it is contained.
                let resumed = crate::job::resume_process_threads(pid)?;
                debug!(pid, resumed, "process assigned to job object and resumed");
            }
        }
        let _ = pid;
        Ok(())
    }

    fn kill_all(&self) -> Result<(), SandboxError> {
        #[cfg(windows)]
        {
            if let Some(job) = &self.job {
                // Empty jobs may fail to terminate; treat as success.
                let _ = job.terminate();
            }
        }
        Ok(())
    }

    fn observe_usage(&self) -> Result<ResourceUsage, SandboxError> {
        #[cfg(windows)]
        {
            if let Some(job) = &self.job {
                return job.observe_usage();
            }
        }
        Ok(ResourceUsage::default())
    }

    fn cleanup(&self) -> Result<Vec<Diagnostic>, SandboxError> {
        #[cfg(windows)]
        let diags = {
            let mut diags = Vec::new();
            if let Some(job) = &self.job {
                // Kill first, then close (KILL_ON_JOB_CLOSE is the backstop
                // for crashes; explicit close makes cleanup deterministic).
                let _ = job.terminate();
                job.close();
            }
            // The profile is machine state (not process state): removing it
            // is the only way a sandbox's container identity does not leak.
            if let Some(profile) = &self.appcontainer {
                if !self
                    .profile_deleted
                    .swap(true, std::sync::atomic::Ordering::SeqCst)
                {
                    if let Err(e) = profile.delete() {
                        diags.push(Diagnostic::warning(
                            codes::CLEANUP_INCOMPLETE,
                            format!(
                                "AppContainer profile {} was not removed: {e}",
                                profile.name()
                            ),
                        ));
                    }
                }
            }
            diags
        };
        #[cfg(not(windows))]
        let diags: Vec<Diagnostic> = Vec::new();
        Ok(diags)
    }
}

#[async_trait]
impl SandboxProvider for WindowsProvider {
    fn name(&self) -> &'static str {
        "windows"
    }

    async fn probe(&self) -> Result<PlatformCapabilities, SandboxError> {
        self.capabilities().await
    }

    async fn prepare(&self, ctx: PrepareContext) -> Result<PreparedSandbox, SandboxError> {
        let caps = self.capabilities().await?;
        let mut diagnostics: Vec<Diagnostic> = Vec::new();

        if !caps.resources.job_objects.is_available() {
            // Fail closed: memory/process limits have no other mechanism.
            return Err(SandboxError::CapabilityInsufficient {
                code: codes::RESOURCE_LIMIT_UNAVAILABLE.to_string(),
                message: "Job Objects are not verified functional on this host; refusing to \
                          spawn (memory/process limits would be unenforced)"
                    .into(),
            });
        }
        if caps.resources.job_objects.is_available() && std::env::consts::OS != "windows" {
            // Defensive: provider selected off-host.
            return Err(SandboxError::Provider {
                provider: "windows".into(),
                message: "the Windows provider only runs on Windows hosts".into(),
            });
        }

        // §11.5: the AppContainer boundary is the enforcement path for
        // filesystem/network isolation (the resolver already refused any
        // domain the provider cannot provide).
        let container = wants_appcontainer(&ctx.policy);
        if container {
            check_container_policy(&ctx)?;
        }

        let (plan, job_limits) = self.build_execution_plan(&ctx, container)?;
        debug!(
            sandbox = %ctx.id,
            limits = %job_limits.describe(),
            container,
            "windows sandbox prepared"
        );

        #[cfg(windows)]
        let job = Some(crate::job::JobObject::create(job_limits)?);
        #[cfg(not(windows))]
        let _ = job_limits;

        // Fail closed: a requested isolation domain must be established
        // before anything is spawned, otherwise the child would run
        // unconfined while the applied policy claims isolation.
        #[cfg(windows)]
        let appcontainer = if container {
            Some(create_appcontainer(&ctx)?)
        } else {
            None
        };
        #[cfg(not(windows))]
        let _ = container;

        for d in &caps.diagnostics {
            if d.code == codes::CAPABILITY_UNVERIFIED {
                diagnostics.push(d.clone());
            }
        }
        if diagnostics.is_empty() {
            diagnostics.push(Diagnostic::info(
                codes::CAPABILITY_UNVERIFIED,
                "scope: Job Object limits + whole-tree termination + restricted-token spawn \
                 (§11.4) + AppContainer filesystem/network isolation (§11.5)",
            ));
        }

        Ok(PreparedSandbox {
            id: ctx.id,
            provider_name: self.name(),
            plan,
            resources: Some(Arc::new(WindowsResources {
                id: ctx.id,
                #[cfg(windows)]
                job,
                #[cfg(windows)]
                appcontainer,
                #[cfg(windows)]
                profile_deleted: std::sync::atomic::AtomicBool::new(false),
                #[cfg(not(windows))]
                _unused: (),
            })),
        })
    }

    async fn spawn(
        &self,
        prepared: PreparedSandbox,
        ctx: SpawnContext,
    ) -> Result<RunningSandbox, SandboxError> {
        #[cfg(not(windows))]
        {
            let _ = (prepared, ctx);
            return Err(SandboxError::Provider {
                provider: "windows".into(),
                message: "the Windows provider cannot spawn on non-Windows hosts".into(),
            });
        }

        #[cfg(windows)]
        {
            let mut process_spec = prepared.plan.clone().into_process_spec();
            // Child starts suspended: it is placed under the Job Object
            // (attach) before its first instruction runs.
            process_spec.creation_flags = CREATE_SUSPENDED;

            // The supervisor owns *when* to escalate; on Windows *how* is
            // TerminateJobObject — without this hook the deadline/cancel
            // paths would never stop the tree (§11.3).
            let platform_kill = prepared.resources.as_ref().map(|res| {
                let res = std::sync::Arc::clone(res);
                nsk_supervisor::monitor::PlatformKill(std::sync::Arc::new(move || {
                    let _ = res.kill_all();
                }))
            });
            let config =
                nsk_provider::traits::supervisor_config(&ctx.policy, ctx.events, platform_kill);

            // Three spawn identities, in order of strength:
            //
            // 1. §11.5 — a prepared AppContainer profile: the child is
            //    created *inside* the container, where the profile SID
            //    scopes every access check. The container token is itself a
            //    restricted lowbox token (deny-only admin SID, Low
            //    integrity), so it is not combined with the §11.4
            //    restricted-token path — that path serves unconfined
            //    sandboxes.
            // 2. §11.4 — plain sandbox, privilege dropping applies: the
            //    child is created with a restricted primary token via
            //    CreateProcessAsUserW + self-managed pipes.
            // 3. neither: the std/tokio spawn path.
            //
            // Fail closed: token, container or spawn errors abort the run —
            // never fall back to spawning with the caller's full privileges
            // silently.
            let uses_container = prepared
                .resources
                .as_ref()
                .and_then(|res| res.as_any().downcast_ref::<WindowsResources>())
                .is_some_and(|res| res.appcontainer.is_some());

            let process = if uses_container {
                let resources = prepared.resources.clone();
                let profile = resources
                    .as_ref()
                    .and_then(|res| res.as_any().downcast_ref::<WindowsResources>())
                    .and_then(|res| res.appcontainer.as_ref())
                    .ok_or_else(|| SandboxError::Internal("AppContainer profile missing".into()))?;
                let child = crate::spawn::spawn_in_appcontainer(&process_spec, profile)?;
                nsk_supervisor::monitor::spawn_pre_spawned(child, process_spec, config)
            } else if ctx.policy.applied.security.drop_privileges.is_available() {
                let token = crate::token::RestrictedToken::from_current_process()?;
                let child = crate::spawn::spawn_with_token(&process_spec, &token)?;
                nsk_supervisor::monitor::spawn_pre_spawned(child, process_spec, config)
            } else {
                nsk_supervisor::monitor::spawn(process_spec, config)?
            };

            // Attach to the job object (assign + resume); fail closed on
            // error (kill + cancel first).
            if let Some(res) = &prepared.resources {
                if let Err(e) = res.attach(process.pid()) {
                    let _ = res.kill_all();
                    process.cancel();
                    return Err(e);
                }
            }

            Ok(RunningSandbox {
                id: prepared.id,
                provider_name: prepared.provider_name,
                process: Arc::new(process),
                resources: prepared.resources,
                started_at: std::time::Instant::now(),
            })
        }
    }

    async fn terminate(&self, running: &RunningSandbox) -> Result<(), SandboxError> {
        // Job kill first (whole tree, strongest), supervisor escalation as
        // backup.
        if let Some(res) = &running.resources {
            let _ = res.kill_all();
        }
        running
            .process
            .terminate(nsk_supervisor::terminate::TerminateKind::External);
        Ok(())
    }

    async fn collect_usage(&self, running: &RunningSandbox) -> Result<ResourceUsage, SandboxError> {
        if let Some(res) = &running.resources {
            res.observe_usage()
        } else {
            Ok(ResourceUsage::default())
        }
    }

    async fn cleanup(
        &self,
        resources: Option<Arc<dyn ProviderResources>>,
    ) -> Result<Vec<Diagnostic>, SandboxError> {
        match resources {
            Some(res) => res.cleanup(),
            None => Ok(Vec::new()),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use nsk_core::capability::CapabilityStatus;
    use nsk_core::spec::{CommandSpec, SandboxSpec, WorkspaceSpec};

    fn provider() -> WindowsProvider {
        WindowsProvider::new()
    }

    /// Windows-compatible policy: no fs/network isolation, limits intact.
    fn windows_policy() -> nsk_core::policy::SandboxPolicy {
        let mut p = nsk_core::policy::SandboxPolicy::minimal();
        p.isolation = nsk_core::policy::IsolationPolicy {
            isolate_process: false,
            isolate_filesystem: false,
            isolate_network: false,
            isolate_ipc: false,
            isolate_uts: false,
        };
        p.filesystem.isolate_root = false;
        p.filesystem.deny_host_paths = false;
        p.security.no_new_privileges = false;
        p
    }

    /// Policy the AppContainer can honor: filesystem + network isolation,
    /// no root remap (§11.5), host paths denied by the container ACLs.
    fn container_policy() -> nsk_core::policy::SandboxPolicy {
        let mut p = windows_policy();
        p.isolation.isolate_filesystem = true;
        p.isolation.isolate_network = true;
        p.filesystem.deny_host_paths = true;
        p
    }

    fn spec_with(policy: nsk_core::policy::SandboxPolicy) -> SandboxSpec {
        let mut s = SandboxSpec::new(CommandSpec::new("cmd.exe"));
        s.workspace = WorkspaceSpec::ephemeral();
        s.policy = policy;
        s
    }

    /// Build the prepared-sandbox context for `spec` (probe + resolver +
    /// workspace), mirroring what the runtime hands to `prepare`.
    async fn context(spec: SandboxSpec) -> Result<PrepareContext, nsk_core::error::SandboxError> {
        let caps = provider().probe().await?;
        let policy = nsk_policy::effective::resolve(&spec, &caps)?;
        let ws = nsk_workspace::manager::WorkspaceManager::with_defaults()
            .prepare(&spec.workspace, &spec.id)
            .expect("workspace prepare");
        Ok(PrepareContext {
            id: spec.id,
            spec,
            policy: Arc::new(policy),
            workspace: Arc::new(ws),
        })
    }

    #[tokio::test]
    async fn probe_is_cached() {
        let p = provider();
        let a = p.probe().await.unwrap();
        let b = p.probe().await.unwrap();
        assert_eq!(a, b);
    }

    #[tokio::test]
    async fn probe_is_honest() {
        let caps = provider().probe().await.unwrap();
        assert_eq!(caps.platform, nsk_core::capability::Platform::Windows);
        if cfg!(windows) {
            // On failure, dump the probe diagnostics — they carry the exact
            // Win32 error of whichever functional verification failed.
            assert_eq!(
                caps.resources.job_objects,
                CapabilityStatus::Available,
                "diagnostics: {:#?}",
                caps.diagnostics
            );
            assert_eq!(
                caps.security.privilege_dropping,
                CapabilityStatus::Available,
                "diagnostics: {:#?}",
                caps.diagnostics
            );
            // §11.5: both isolation domains are claimed from the verified
            // boundary — the verification must actually pass on a healthy
            // host, and the claim follows the verification, never precedes
            // it.
            assert_eq!(
                caps.isolation.filesystem_isolation,
                CapabilityStatus::Available,
                "AppContainer filesystem boundary verification did not pass; diagnostics: \
                 {:#?}",
                caps.diagnostics
            );
            assert_eq!(
                caps.isolation.network_isolation,
                CapabilityStatus::Available,
                "AppContainer network boundary verification did not pass; diagnostics: {:#?}",
                caps.diagnostics
            );
            assert!(
                caps.diagnostics.iter().any(|d| {
                    d.code == nsk_core::diagnostic::codes::CAPABILITY_VERIFIED
                        && d.message
                            .contains("AppContainer filesystem boundary verified")
                }),
                "diagnostics: {:#?}",
                caps.diagnostics
            );
        } else {
            assert_eq!(caps.resources.job_objects, CapabilityStatus::Unsupported);
            assert_eq!(
                caps.isolation.filesystem_isolation,
                CapabilityStatus::Unsupported
            );
            assert_eq!(
                caps.isolation.network_isolation,
                CapabilityStatus::Unsupported
            );
        }
    }

    #[tokio::test]
    async fn isolation_requesting_policy_is_refused_by_resolver() {
        let caps = provider().probe().await.unwrap();
        // `minimal()` requests every domain; process/ipc/uts namespaces do
        // not exist on Windows, so the resolver refuses before the provider
        // is reached (fail-closed, §2.4). The filesystem/network domains a
        // verified AppContainer does provide are exercised by
        // `prepare_wires_appcontainer_for_isolation_policy`.
        let err = nsk_policy::effective::resolve(
            &spec_with(nsk_core::policy::SandboxPolicy::minimal()),
            &caps,
        )
        .expect_err("minimal requests process/ipc/uts isolation — must be refused");
        assert!(matches!(err, SandboxError::CapabilityInsufficient { .. }));
    }

    #[tokio::test]
    async fn prepare_builds_plan_and_job_limits() {
        if !cfg!(windows) {
            return;
        }
        let caps = provider().probe().await.unwrap();
        let spec = spec_with(windows_policy());
        let eff = nsk_policy::effective::resolve(&spec, &caps).unwrap();
        let ws = nsk_workspace::manager::WorkspaceManager::with_defaults()
            .prepare(&spec.workspace, &spec.id)
            .unwrap();
        let prepared = provider()
            .prepare(PrepareContext {
                id: spec.id,
                spec,
                policy: Arc::new(eff),
                workspace: Arc::new(ws),
            })
            .await
            .expect("prepare must succeed on Windows");

        let argv0 = prepared.plan.argv[0].to_lowercase();
        assert!(argv0.contains("cmd"));
        assert!(prepared.plan.env.iter().any(|(k, _)| k == "SystemRoot"));
        // Resources carry a live job object.
        let res = prepared.resources.expect("resources");
        assert!(res.as_any().downcast_ref::<WindowsResources>().is_some());
    }

    #[tokio::test]
    async fn prepare_refuses_off_host() {
        if cfg!(windows) {
            return;
        }
        let caps = provider().probe().await.unwrap();
        let spec = spec_with(windows_policy());
        let err = nsk_policy::effective::resolve(&spec, &caps)
            .expect_err("no mechanism at all — resolver must refuse");
        assert!(matches!(err, SandboxError::ResourceLimit(_)));
    }

    /// AppContainer profile names must satisfy the documented Win32 name
    /// rules (≤ 50 chars of `[A-Za-z0-9.-]`) and be sandbox-unique, so
    /// concurrent sandboxes never share or delete each other's profile.
    #[test]
    fn appcontainer_profile_names_are_valid_and_unique() {
        let a = appcontainer_profile_name(&nsk_core::id::SandboxId::new());
        let b = appcontainer_profile_name(&nsk_core::id::SandboxId::new());
        assert_ne!(a, b, "profile names must be sandbox-unique");
        assert!(a.len() <= 50, "name too long for Win32: {a}");
        assert!(a.starts_with("nsk.sb."), "unexpected prefix: {a}");
        assert!(
            a.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-'),
            "name must be letters/digits/'.'/'-' only: {a}"
        );
    }

    /// AppContainer creation expands `LOCALAPPDATA`/`USERPROFILE` from the
    /// child's environment block; without them `CreateProcess` fails with
    /// `ERROR_ENVVAR_NOT_FOUND` (203). The container plan must carry the
    /// full block (the plain path stays minimal, §5.4).
    #[test]
    fn container_env_carries_the_appcontainer_requirements() {
        let env = cmdline::minimal_child_env();
        for key in [
            "SystemRoot",
            "USERPROFILE",
            "LOCALAPPDATA",
            "APPDATA",
            "TEMP",
            "TMP",
            "PATH",
            "COMSPEC",
        ] {
            assert!(
                env.iter().any(|(k, _)| k == key),
                "container env must carry {key}"
            );
        }
    }

    /// The verified boundary is wired into the execution path: a policy that
    /// requests filesystem/network isolation gets a per-sandbox profile, a
    /// container-shaped environment and job limits; cleanup removes the
    /// profile again.
    #[cfg(windows)]
    #[tokio::test]
    async fn prepare_wires_appcontainer_for_isolation_policy() {
        let spec = spec_with(container_policy());
        let id = spec.id;
        let ctx = match context(spec).await {
            Ok(ctx) => ctx,
            Err(e) => {
                eprintln!("skipping: container isolation unavailable on this host: {e}");
                return;
            }
        };
        let prepared = provider()
            .prepare(ctx)
            .await
            .expect("prepare with the verified boundary must succeed");

        // Container environment block (see the 203 note above).
        assert!(
            prepared.plan.env.iter().any(|(k, _)| k == "LOCALAPPDATA"),
            "container child needs LOCALAPPDATA in its block"
        );

        let resources = prepared.resources.clone().expect("resources");
        let name = {
            let res = resources
                .as_any()
                .downcast_ref::<WindowsResources>()
                .expect("Windows resources");
            assert!(res.job.is_some(), "job object must still be created");
            res.appcontainer
                .as_ref()
                .expect("isolation policy must create an AppContainer profile")
                .name()
                .to_string()
        };
        assert_eq!(name, appcontainer_profile_name(&id));

        // Cleanup removes the profile (idempotently) and reports nothing.
        let diags = resources.cleanup().expect("cleanup");
        assert!(diags.is_empty(), "cleanup diagnostics: {diags:?}");
        let diags = resources.cleanup().expect("second cleanup is idempotent");
        assert!(diags.is_empty(), "cleanup diagnostics: {diags:?}");
    }

    /// The plain (non-container) path must not create a profile — the
    /// AppContainer is only entered when isolation was actually applied.
    #[cfg(windows)]
    #[tokio::test]
    async fn prepare_without_isolation_creates_no_profile() {
        let ctx = match context(spec_with(windows_policy())).await {
            Ok(ctx) => ctx,
            Err(e) => {
                eprintln!("skipping: provider unavailable on this host: {e}");
                return;
            }
        };
        let prepared = provider().prepare(ctx).await.expect("prepare");
        let resources = prepared.resources.clone().expect("resources");
        let res = resources
            .as_any()
            .downcast_ref::<WindowsResources>()
            .expect("Windows resources");
        assert!(
            res.appcontainer.is_none(),
            "no isolation requested → no container identity"
        );
        let _ = resources.cleanup();
    }

    /// `filesystem.isolate_root` has no AppContainer mechanism (per-path
    /// gating, no root remap) — refuse instead of claiming it (fail-closed).
    #[tokio::test]
    async fn prepare_refuses_isolate_root_in_container_mode() {
        if !cfg!(windows) {
            return;
        }
        let mut spec = spec_with(container_policy());
        spec.policy.filesystem.isolate_root = true;
        let ctx = match context(spec).await {
            Ok(ctx) => ctx,
            Err(e) => {
                eprintln!("skipping: container isolation unavailable on this host: {e}");
                return;
            }
        };
        let err = provider()
            .prepare(ctx)
            .await
            .expect_err("isolate_root must be refused");
        assert!(
            err.to_string().contains("isolate_root"),
            "unexpected error: {err}"
        );
    }

    /// A container with zero capabilities has no network at all, so any
    /// network policy other than `Disabled` is refused rather than silently
    /// enforced more strictly than requested.
    #[tokio::test]
    async fn prepare_refuses_non_disabled_network_in_container_mode() {
        if !cfg!(windows) {
            return;
        }
        let mut spec = spec_with(container_policy());
        spec.policy.network = NetworkPolicy::LoopbackOnly;
        let ctx = match context(spec).await {
            Ok(ctx) => ctx,
            Err(e) => {
                eprintln!("skipping: container isolation unavailable on this host: {e}");
                return;
            }
        };
        let err = provider()
            .prepare(ctx)
            .await
            .expect_err("loopback-only network must be refused");
        assert!(
            err.to_string().contains("network policy"),
            "unexpected error: {err}"
        );
    }
}
