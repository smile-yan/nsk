//! # nsk-provider-macos
//!
//! macOS provider — **Seatbelt PoC** (design document §12, phase 16).
//!
//! macOS has no namespace machinery and no cgroups. The provider instead
//! uses the mechanisms the OS *does* offer, functionally verified by the
//! capability probe ([`probe`]):
//!
//! * **Sandbox mechanism** — `/usr/bin/sandbox-exec` with generated
//!   deny-by-default SBPL profiles ([`seatbelt`]): workspace-only file
//!   writes, policy-driven network restrictions, and a default-deny posture
//!   that refuses setuid exec (which makes `no_new_privileges` satisfiable).
//!   Apple has deprecated `sandbox-exec`; the boundary is therefore
//!   PoC-grade and reported as such (§12.2: never rely on unverified or
//!   private APIs).
//! * **Mechanism gate + L1 fallback** — the probe records a baseline
//!   (presence, platform signature, OS) and *also* verifies an in-process
//!   path that applies the same profile with `sandbox_init` in the
//!   supervisor's pre-exec hook. That path is used only when the CLI is
//!   unavailable (Apple removed it while the kernel mechanism survived), and
//!   every spawn self-checks itself before `exec` (a writable canary aborts
//!   the child). See `docs/macos-provider.md` and
//!   `docs/macos-sandbox-alternative-evaluation.md` §6.
//! * **Resource control** — reliable rlimits (`NOFILE` / `FSIZE` / `CPU`)
//!   via the supervisor pre-exec hook, plus **reactive watchdogs**
//!   ([`watchdog`]) for memory and process-count limits (macOS has no
//!   preventive per-tree mechanism for those).
//! * **Lifecycle** — supervisor-managed process groups with escalating
//!   tree termination.
//!
//! Fail-closed rules (§2.4):
//! * `sandbox-exec` missing or broken + isolation requested → refused by
//!   the Policy Engine (domain fields report the probe result);
//! * `filesystem.deny_host_paths` → refused by `prepare` (reads cannot be
//!   path-restricted with a maintainable SBPL profile);
//! * `filesystem.isolate_root` → refused by `prepare` (no root remap);
//! * isolation-requesting policies whose domains the platform cannot
//!   provide (process/ipc/uts namespaces) → refused by the Policy Engine.
//!
//! Runtime acceptance (§20-style, macOS scope) lives in
//! `tests/isolation_macos.rs` and runs on every macOS host/CI runner.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod probe;
pub mod read_deny;
pub mod seatbelt;

/// Watchdog machinery (lives in the supervisor — §7.2/§8 — and is shared
/// with the mock provider); re-exported for the macOS public API.
#[cfg(target_os = "macos")]
pub use nsk_supervisor::watchdog;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use tracing::{debug, warn};

use nsk_core::capability::PlatformCapabilities;
use nsk_core::diagnostic::{Diagnostic, codes};
use nsk_core::error::SandboxError;
use nsk_core::result::ResourceUsage;
use nsk_provider::traits::{
    ExecutionPlan, PrepareContext, PreparedSandbox, ProviderResources, RunningSandbox,
    SandboxProvider, SpawnContext,
};
use nsk_resource::limits::RlimitSpec;

use crate::probe::{MacOSProbeReport, SeatbeltPath, find_sandbox_exec, probe};
#[cfg(target_os = "macos")]
use crate::watchdog::{WatchdogConfig, WatchdogEvidence, WatchdogLimits, spawn_watchdog};

/// macOS provider configuration.
#[derive(Debug, Clone)]
pub struct MacOSProviderConfig {
    /// Explicit `sandbox-exec` path (default: PATH + `/usr/bin` lookup).
    pub sandbox_exec: Option<PathBuf>,
    /// Watchdog poll interval / lifetime caps (macOS mechanism).
    #[cfg(target_os = "macos")]
    pub watchdog: WatchdogConfig,
    /// Create `<workspace>/tmp` and point `TMPDIR` at it (keeps temp writes
    /// inside the workspace write-allow-list).
    pub tmpdir_in_workspace: bool,
    /// Force the L1 in-process fallback (`sandbox_init` + inline profile)
    /// even when `sandbox-exec` verifies. Operational escape hatch, and the
    /// only way to exercise the fallback on a host where the CLI still works.
    pub prefer_inline_fallback: bool,
    /// Deny reads of the invoking user's credential stores inside the
    /// sandbox (`~/.ssh`, `~/.aws`, `~/Library/Keychains`, …). On by default:
    /// Seatbelt must allow global reads for dyld/frameworks, so without this
    /// a sandboxed process can read the caller's keys. This is *not*
    /// `filesystem.deny_host_paths` (still refused on macOS) — see
    /// `docs/macos-read-path-evaluation.md`.
    pub deny_host_credentials: bool,
    /// Additional subtrees to deny reading (appended to the built-in list).
    pub extra_read_deny_paths: Vec<PathBuf>,
}

impl Default for MacOSProviderConfig {
    fn default() -> Self {
        Self {
            sandbox_exec: None,
            #[cfg(target_os = "macos")]
            watchdog: WatchdogConfig::default(),
            tmpdir_in_workspace: true,
            prefer_inline_fallback: false,
            deny_host_credentials: true,
            extra_read_deny_paths: Vec::new(),
        }
    }
}

/// Resources owned by a running macOS sandbox.
#[derive(Debug)]
pub struct MacOSResources {
    pub id: nsk_core::id::SandboxId,
    /// Watchdog evidence (confirmed limit kills, peak memory).
    ///
    /// `None` on non-macos builds (watchdogs are a macOS mechanism).
    #[cfg(target_os = "macos")]
    pub evidence: Arc<WatchdogEvidence>,
}

impl ProviderResources for MacOSResources {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    fn observe_usage(&self) -> Result<ResourceUsage, SandboxError> {
        #[cfg(target_os = "macos")]
        let usage = {
            let (oom, pids, peak) = self.evidence.snapshot();
            Ok(ResourceUsage {
                oom_events: oom,
                pids_limit_hits: pids,
                memory_peak_bytes: peak,
                ..Default::default()
            })
        };
        #[cfg(not(target_os = "macos"))]
        let usage = Ok(ResourceUsage::default());
        usage
    }
}

/// What `prepare` derives from the policy before anything is spawned:
/// the execution plan plus what the profile actually restricts.
#[derive(Debug)]
struct PlannedSandbox {
    plan: ExecutionPlan,
    read_deny: read_deny::ReadDeny,
}

/// The phase-16 macOS isolation provider (Seatbelt PoC).
#[derive(Debug, Clone)]
pub struct MacOSProvider {
    config: MacOSProviderConfig,
    probe_cache: Arc<tokio::sync::OnceCell<Arc<MacOSProbeReport>>>,
}

impl MacOSProvider {
    pub fn new() -> Self {
        Self::with_config(MacOSProviderConfig::default())
    }

    pub fn with_config(config: MacOSProviderConfig) -> Self {
        Self {
            config,
            probe_cache: Arc::new(tokio::sync::OnceCell::new()),
        }
    }

    /// Capabilities, probed once per provider instance.
    pub async fn capabilities(&self) -> Result<PlatformCapabilities, SandboxError> {
        Ok(self.probe_report().await?.capabilities.clone())
    }

    /// Full probe report (capability table + mechanism baseline + per-path
    /// verdicts), probed once per provider instance.
    pub async fn probe_report(&self) -> Result<Arc<MacOSProbeReport>, SandboxError> {
        Ok(self
            .probe_cache
            .get_or_init(|| async { Arc::new(probe().await) })
            .await
            .clone())
    }

    /// Which application path to use for this sandbox (§6 L0/L1 of the
    /// mechanism evaluation): the documented CLI when it verifies, the
    /// in-process fallback only when it does not. Never a silent degrade.
    fn seatbelt_path(&self, report: &MacOSProbeReport) -> Result<SeatbeltPath, SandboxError> {
        if self.config.prefer_inline_fallback {
            return if report.inline_available() {
                Ok(SeatbeltPath::Inline)
            } else {
                Err(SandboxError::CapabilityInsufficient {
                    code: codes::ISOLATION_FAILED.to_string(),
                    message: format!(
                        "inline Seatbelt fallback was requested but did not verify on this host: {}",
                        report
                            .inline_detail
                            .as_deref()
                            .unwrap_or("see probe diagnostics")
                    ),
                })
            };
        }
        report
            .path()
            .ok_or_else(|| SandboxError::CapabilityInsufficient {
                code: codes::ISOLATION_FAILED.to_string(),
                message: format!(
                    "no macOS sandbox mechanism verified: sandbox-exec {:?}{}",
                    report.launcher.status,
                    report
                        .inline_detail
                        .as_deref()
                        .map(|d| format!("; in-process fallback: {d}"))
                        .unwrap_or_default()
                ),
            })
    }

    /// Resolve the launcher path (explicit config, PATH, `/usr/bin`).
    fn launcher(&self) -> Result<PathBuf, SandboxError> {
        self.config.sandbox_exec.clone().map(Ok).unwrap_or_else(|| {
            find_sandbox_exec().ok_or_else(|| {
                SandboxError::Isolation("sandbox-exec not found on this host".into())
            })
        })
    }

    /// Build the execution plan (unit-testable core of `prepare`).
    ///
    /// `path` selects *how* the profile reaches the kernel: through the
    /// `sandbox-exec` CLI (L0) or through the supervisor's pre-exec
    /// `sandbox_init` hook (L1). Both carry the same SBPL source, so the
    /// boundary is identical — only the carrier differs.
    fn build_execution_plan(
        &self,
        ctx: &PrepareContext,
        path: SeatbeltPath,
        launcher: Option<&Path>,
    ) -> Result<PlannedSandbox, SandboxError> {
        let spec = &ctx.spec;
        let policy = &ctx.policy;

        // macOS cannot honor these FilesystemPolicy requirements (§12);
        // fail closed with precise diagnostics instead of degrading.
        if policy.requested.filesystem.deny_host_paths {
            return Err(SandboxError::Isolation(
                "filesystem.deny_host_paths cannot be honored on macOS: Seatbelt profiles \
                 cannot hide host paths while allowing dynamic-loader/framework reads \
                 (set it to false; workspace writes are still the only writes allowed)"
                    .into(),
            ));
        }
        if policy.requested.filesystem.isolate_root {
            return Err(SandboxError::Isolation(
                "filesystem.isolate_root cannot be honored on macOS: no root-remap mechanism \
                 (set it to false; the sandbox still runs from the workspace)"
                    .into(),
            ));
        }

        // Canonicalize every write-allowed path: SBPL matches on resolved
        // paths (`/tmp` is a symlink to `/private/tmp` on macOS).
        let workspace_root = canonicalize_or(&ctx.workspace.root, "workspace root")?;
        let mut writable: Vec<PathBuf> = Vec::new();
        for p in &policy.requested.filesystem.writable_paths {
            writable.push(canonicalize_or(p, "filesystem.writable_paths entry")?);
        }
        for p in &spec.workspace.writable_paths {
            writable.push(canonicalize_or(p, "workspace.writable_paths entry")?);
        }

        // Credential read denial: never covers the workspace or a writable
        // path (that would break every run); drops are reported.
        let read_deny = read_deny::resolve(
            self.config.deny_host_credentials,
            read_deny::home_dir().as_deref(),
            &self.config.extra_read_deny_paths,
            &workspace_root,
            &writable,
        );
        let profile = seatbelt::build_profile(
            &workspace_root,
            &writable,
            &read_deny.paths,
            policy.requested.network,
        );
        debug!(
            sandbox = %ctx.id,
            writes = ?profile.write_allowlist,
            reads_denied = ?profile.read_denylist,
            network = ?policy.requested.network,
            "seatbelt profile generated"
        );

        let cwd_host = spec.working_directory(&ctx.workspace.root).to_path_buf();

        // Environment: explicit whitelist (never the host env, §5.4).
        let mut env: Vec<(String, String)> = vec![
            (
                "PATH".into(),
                "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin".into(),
            ),
            ("HOME".into(), workspace_root.display().to_string()),
            ("LANG".into(), "C".into()),
        ];
        if self.config.tmpdir_in_workspace {
            let tmp = workspace_root.join("tmp");
            if let Err(e) = std::fs::create_dir_all(&tmp) {
                debug!(error = %e, "workspace tmpdir creation failed; TMPDIR falls back to the workspace root");
                env.push(("TMPDIR".into(), workspace_root.display().to_string()));
            } else {
                env.push(("TMPDIR".into(), tmp.display().to_string()));
            }
        }
        for var in &spec.environment.variables {
            env.retain(|(k, _)| k != &var.key);
            env.push((var.key.clone(), var.value.clone()));
        }

        let mut command_argv = vec![spec.command.executable.display().to_string()];
        for a in &spec.command.args {
            command_argv.push(a.to_string_lossy().to_string());
        }

        let (argv, inline_sandbox) = match path {
            SeatbeltPath::Cli => {
                let launcher = launcher.ok_or_else(|| {
                    SandboxError::Isolation(
                        "sandbox-exec path missing for the CLI path (probe/launcher mismatch)"
                            .into(),
                    )
                })?;
                let mut argv = vec![
                    launcher.display().to_string(),
                    "-p".into(),
                    profile.source.clone(),
                ];
                argv.extend(command_argv);
                (argv, None)
            }
            SeatbeltPath::Inline => {
                // The self-check needs a path that the profile *must* deny.
                // Without one the spawn still runs the profile, but the
                // per-spawn proof is missing — recorded by `prepare`.
                let canary = self_check_canary(&workspace_root, &writable);
                (
                    command_argv,
                    Some(nsk_supervisor::inline_sandbox::InlineSandbox {
                        profile: profile.source.clone(),
                        self_check_path: canary,
                    }),
                )
            }
        };

        // Reliable rlimits only (NOFILE/FSIZE/CPU); memory/process limits
        // are enforced by the watchdogs (see caps report + resolver).
        let r = &policy.requested.resources;
        let mut rlimits = vec![
            RlimitSpec::OpenFiles(r.max_open_files),
            RlimitSpec::FileSize(r.max_file_size_bytes),
        ];
        if let Some(cpu_time) = r.cpu_time {
            rlimits.push(RlimitSpec::CpuTime(cpu_time.as_secs().max(1)));
        }

        Ok(PlannedSandbox {
            plan: ExecutionPlan {
                argv,
                cwd: Some(cwd_host),
                env,
                stdin: spec.command.stdin.clone(),
                process_group: true,
                rlimits,
                inline_sandbox,
            },
            read_deny,
        })
    }

    /// Arm the watchdogs for a spawned sandbox (macOS mechanism).
    #[cfg(target_os = "macos")]
    fn watchdog_limits(policy: &nsk_policy::EffectivePolicy) -> WatchdogLimits {
        let r = &policy.requested.resources;
        let memory = (policy.applied.resources.iter().any(|l| {
            l.kind == nsk_policy::effective::LimitKind::Memory
                && l.status.is_available()
                && l.mechanism
                    .as_deref()
                    .is_some_and(|m| m.contains("watchdog"))
        }))
        .then_some(r.memory_bytes);
        let processes = (policy.applied.process.enforced_by.contains("watchdog"))
            .then_some(policy.requested.process.max_processes.max(1));
        WatchdogLimits {
            memory_bytes: memory,
            max_processes: processes,
        }
    }
}

/// Pick the negative-control path for the inline self-check.
///
/// Requirement: a directory the caller can otherwise write to (world-writable
/// system temp dirs) that lies **outside** every write-allowed path — inside
/// one, a successful create would prove nothing. `None` means no such place
/// exists (workspace == `/private/var/tmp`), in which case the spawn still
/// applies the profile but loses its per-spawn proof; `prepare` says so.
fn self_check_canary(workspace_root: &Path, writable: &[PathBuf]) -> Option<PathBuf> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);

    let allowed =
        |p: &Path| p.starts_with(workspace_root) || writable.iter().any(|w| p.starts_with(w));
    // Canonical candidates only: SBPL matches resolved paths, and `/tmp` is a
    // symlink to `/private/tmp` on macOS.
    ["/private/var/tmp", "/private/tmp"]
        .iter()
        .map(Path::new)
        .find(|dir| dir.is_dir() && !allowed(dir))
        .map(|dir| {
            dir.join(format!(
                "nsk-inline-selfcheck-{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ))
        })
}

fn canonicalize_or(path: &Path, what: &str) -> Result<PathBuf, SandboxError> {
    match path.canonicalize() {
        Ok(p) => Ok(p),
        Err(e) => Err(SandboxError::Isolation(format!(
            "cannot canonicalize {what} {}: {e}",
            path.display()
        ))),
    }
}

impl Default for MacOSProvider {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl SandboxProvider for MacOSProvider {
    fn name(&self) -> &'static str {
        "macos"
    }

    async fn probe(&self) -> Result<PlatformCapabilities, SandboxError> {
        self.capabilities().await
    }

    async fn prepare(&self, ctx: PrepareContext) -> Result<PreparedSandbox, SandboxError> {
        let report = self.probe_report().await?;
        let caps = &report.capabilities;
        let mut diagnostics: Vec<Diagnostic> = Vec::new();

        // L0 when the CLI verifies, L1 otherwise; both are functionally
        // verified by the probe, so the choice is never a guess.
        let path = self.seatbelt_path(&report)?;
        let launcher = match path {
            SeatbeltPath::Cli => Some(self.launcher()?),
            SeatbeltPath::Inline => None,
        };
        let PlannedSandbox { plan, read_deny } =
            self.build_execution_plan(&ctx, path, launcher.as_deref())?;

        // Record what the applied policy actually relies on (§6.4).
        if !ctx.policy.requested.isolation.isolate_filesystem {
            diagnostics.push(Diagnostic::info(
                codes::ISOLATION_NOT_APPLIED,
                "no filesystem isolation requested; the Seatbelt profile still restricts \
                 writes to the workspace (deny-by-default posture, stricter than requested)",
            ));
        }
        if ctx.policy.applied.security.drop_privileges
            != nsk_core::capability::CapabilityStatus::NotConfigured
        {
            diagnostics.push(Diagnostic::warning(
                codes::ISOLATION_DEGRADED,
                "privilege dropping unavailable on macOS; the process keeps the caller's uid \
                 (isolation is profile-based, not uid-based)",
            ));
        }
        for l in &ctx.policy.applied.resources {
            if l.status.is_available()
                && l.detail.as_deref().is_some_and(|d| d.contains("reactive"))
            {
                diagnostics.push(Diagnostic::warning(
                    codes::RESOURCE_LIMIT_DEGRADED,
                    format!("{}: {}", l.kind, l.detail.as_deref().unwrap_or_default()),
                ));
            }
        }
        // Credential read denial: report what is denied, what was dropped,
        // and whether the mechanism verified on this host (§2.4: a
        // hardening that cannot be honoured is stated, never implied).
        if !read_deny.paths.is_empty() {
            diagnostics.push(Diagnostic::info(
                codes::CAPABILITY_VERIFIED,
                format!(
                    "reads of {} credential store(s) are denied inside the sandbox (global file \
                     reads remain allowed for dyld/frameworks; this is narrower than \
                     filesystem.deny_host_paths)",
                    read_deny.paths.len()
                ),
            ));
        }
        for note in &read_deny.notes {
            diagnostics.push(Diagnostic::warning(codes::ISOLATION_DEGRADED, note.clone()));
        }
        if !read_deny.paths.is_empty() && !report.read_deny.is_available() {
            diagnostics.push(Diagnostic::warning(
                codes::CAPABILITY_DEGRADED,
                "the credential read denial could not be verified on this host; the profile still \
                 requests it, but treat host credential reads as possible"
                    .to_string(),
            ));
        }

        if path == SeatbeltPath::Inline {
            // §6 L1: replacing the carrier must be loud — the isolation is
            // real (same SBPL, same kernel MACF), but it rides an
            // undocumented API, so it is reported like any other degradation.
            warn!(
                sandbox = %ctx.id,
                "isolation via the in-process sandbox_init fallback: sandbox-exec unavailable"
            );
            diagnostics.push(Diagnostic::warning(
                codes::ISOLATION_DEGRADED,
                "filesystem/network isolation applied through the in-process Sandbox fallback \
                 (sandbox_init with an inline profile): sandbox-exec is unavailable on this host. \
                 The boundary is the same deny-by-default SBPL; the API is undocumented, so this \
                 is not an official-support claim"
                    .to_string(),
            ));
            if plan
                .inline_sandbox
                .as_ref()
                .is_some_and(|i| i.self_check_path.is_none())
            {
                diagnostics.push(Diagnostic::warning(
                    codes::ISOLATION_DEGRADED,
                    "inline fallback self-check skipped: no write-denied canary location is \
                     available next to this sandbox (workspace covers the system temp dirs); \
                     the profile is applied, but this spawn carries no post-apply proof"
                        .to_string(),
                ));
            }
        }
        if !caps.isolation.filesystem_isolation.is_available() {
            // Defense in depth: the resolver should already have refused.
            return Err(SandboxError::CapabilityInsufficient {
                code: codes::ISOLATION_FAILED.to_string(),
                message: "no macOS sandbox mechanism verified (sandbox-exec CLI and the \
                          in-process fallback both failed); refusing to spawn (see probe \
                          diagnostics)"
                    .into(),
            });
        }

        debug!(
            sandbox = %ctx.id,
            path = ?path,
            launcher = %launcher.as_ref().map(|l| l.display().to_string()).unwrap_or_else(|| "inline(sandbox_init)".into()),
            "macOS sandbox prepared (Seatbelt profile)"
        );
        Ok(PreparedSandbox {
            id: ctx.id,
            provider_name: self.name(),
            plan,
            resources: Some(Arc::new(MacOSResources {
                id: ctx.id,
                #[cfg(target_os = "macos")]
                evidence: Arc::new(WatchdogEvidence::default()),
            })),
        })
    }

    async fn spawn(
        &self,
        prepared: PreparedSandbox,
        ctx: SpawnContext,
    ) -> Result<RunningSandbox, SandboxError> {
        let process = nsk_supervisor::monitor::spawn(
            prepared.plan.clone().into_process_spec(),
            nsk_provider::traits::supervisor_config(&ctx.policy, ctx.events, None),
        )?;

        // Arm reactive enforcement (watchdogs self-terminate with the
        // process; their evidence flows into collect_usage).
        #[cfg(target_os = "macos")]
        if let Some(res) = &prepared.resources {
            if let Some(macos_res) = res.as_ref().as_any().downcast_ref::<MacOSResources>() {
                let limits = Self::watchdog_limits(&ctx.policy);
                if limits.is_armed() {
                    debug!(sandbox = %prepared.id, ?limits, "arming watchdogs");
                    // The watchdog runs on its own thread and exits with the
                    // process (or after its own kill); nothing to store.
                    let _ = spawn_watchdog(
                        process.pid(),
                        process.clone(),
                        limits,
                        macos_res.evidence.clone(),
                        self.config.watchdog,
                    );
                }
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

    async fn terminate(&self, running: &RunningSandbox) -> Result<(), SandboxError> {
        // Process-group escalation is the strongest macOS mechanism; the
        // watchdogs have already recorded evidence for their own kills.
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
        _resources: Option<Arc<dyn ProviderResources>>,
    ) -> Result<Vec<Diagnostic>, SandboxError> {
        // The workspace (runtime CleanupManager) and process group
        // (supervisor) own every resource; watchdogs exit with the process.
        Ok(Vec::new())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    // Used only by macOS-gated tests below (no dead code on Linux CI).
    #[cfg(target_os = "macos")]
    use crate::probe::probe_capabilities;
    #[cfg(target_os = "macos")]
    use nsk_core::capability::CapabilityStatus;
    #[cfg(target_os = "macos")]
    use nsk_core::policy::IsolationPolicy;
    use nsk_core::spec::{CommandSpec, SandboxSpec, WorkspaceSpec};

    fn provider() -> MacOSProvider {
        MacOSProvider::new()
    }

    fn spec_with(policy: nsk_core::policy::SandboxPolicy) -> SandboxSpec {
        let mut s = SandboxSpec::new(CommandSpec::new("/bin/echo"));
        s.workspace = WorkspaceSpec::ephemeral();
        s.policy = policy;
        s
    }

    /// macOS-compatible minimal policy (domains Seatbelt cannot provide are
    /// off; see resolver tests).
    #[cfg(target_os = "macos")]
    fn macos_policy() -> nsk_core::policy::SandboxPolicy {
        let mut p = nsk_core::policy::SandboxPolicy::minimal();
        p.isolation = IsolationPolicy {
            isolate_process: false,
            isolate_filesystem: true,
            isolate_network: true,
            isolate_ipc: false,
            isolate_uts: false,
        };
        p.filesystem.deny_host_paths = false;
        p.filesystem.isolate_root = false;
        p
    }

    #[tokio::test]
    async fn probe_is_cached() {
        let p = provider();
        let a = p.probe().await.unwrap();
        let b = p.probe().await.unwrap();
        assert_eq!(a, b);
    }

    // Sandbox-exec facts are only meaningful on macOS; on Linux CI this
    // provider is unavailable (probe reports Unsupported).
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn probe_reports_honest_capabilities() {
        let caps = provider().probe().await.unwrap();
        assert_eq!(caps.platform, nsk_core::capability::Platform::MacOS);
        assert_eq!(
            caps.isolation.filesystem_isolation,
            CapabilityStatus::Available
        );
        assert_eq!(caps.isolation.pid_namespace, CapabilityStatus::Unsupported);
        assert_eq!(
            caps.resources.rlimit_address_space,
            CapabilityStatus::Unsupported
        );
        assert_eq!(caps.resources.memory_watchdog, CapabilityStatus::Available);
    }

    #[tokio::test]
    async fn isolation_requesting_policy_is_refused_before_prepare() {
        // A full strict policy must fail closed in the resolver (defense in
        // depth before the provider is even reached).
        let caps = provider().probe().await.unwrap();
        let err = nsk_policy::effective::resolve(
            &spec_with(nsk_core::policy::SandboxPolicy::strict()),
            &caps,
        )
        .expect_err("strict must be refused on macOS");
        assert!(matches!(err, SandboxError::CapabilityInsufficient { .. }));
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn prepare_refuses_deny_host_paths() {
        let caps = provider().probe().await.unwrap();
        let mut spec = spec_with(macos_policy());
        spec.policy.filesystem.deny_host_paths = true;
        let eff = nsk_policy::effective::resolve(&spec, &caps).unwrap();
        let ws = nsk_workspace::manager::WorkspaceManager::with_defaults()
            .prepare(&spec.workspace, &spec.id)
            .unwrap();
        let err = provider()
            .prepare(PrepareContext {
                id: spec.id,
                spec,
                policy: Arc::new(eff),
                workspace: Arc::new(ws),
            })
            .await
            .expect_err("deny_host_paths must be refused");
        assert!(err.to_string().contains("deny_host_paths"));
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn prepare_refuses_isolate_root() {
        let caps = provider().probe().await.unwrap();
        let mut spec = spec_with(macos_policy());
        spec.policy.filesystem.isolate_root = true;
        let eff = nsk_policy::effective::resolve(&spec, &caps).unwrap();
        let ws = nsk_workspace::manager::WorkspaceManager::with_defaults()
            .prepare(&spec.workspace, &spec.id)
            .unwrap();
        let err = provider()
            .prepare(PrepareContext {
                id: spec.id,
                spec,
                policy: Arc::new(eff),
                workspace: Arc::new(ws),
            })
            .await
            .expect_err("isolate_root must be refused");
        assert!(err.to_string().contains("isolate_root"));
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn prepare_builds_seatbelt_plan() {
        let caps = provider().probe().await.unwrap();
        let spec = spec_with(macos_policy());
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
            .expect("prepare must succeed");

        assert_eq!(prepared.provider_name, "macos");
        assert!(prepared.plan.argv[0].ends_with("sandbox-exec"));
        assert_eq!(prepared.plan.argv[1], "-p");
        let profile = &prepared.plan.argv[2];
        assert!(profile.starts_with("(version 1)"));
        assert!(profile.contains("(deny network*)"));
        assert!(prepared.plan.process_group);
        assert!(prepared.plan.rlimits.len() >= 2);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn watchdog_limits_follow_applied_policy() {
        let caps = futures_block_on(probe_capabilities());
        let spec = spec_with(macos_policy());
        let eff = nsk_policy::effective::resolve(&spec, &caps).unwrap();
        let limits = MacOSProvider::watchdog_limits(&eff);
        // Memory: resolver picks the watchdog rung on macOS → armed.
        assert_eq!(limits.memory_bytes, Some(256 * 1024 * 1024));
        // Processes: resolver picks the watchdog rung on macOS → armed.
        assert_eq!(limits.max_processes, Some(16));
    }

    /// Inline path: the plan carries the profile instead of a launcher, and
    /// targets the command directly. Runs only where the fallback verified —
    /// inside a nested sandbox (docs/testing.md) it is legitimately absent.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn prepare_uses_inline_path_when_forced() {
        let p = MacOSProvider::with_config(MacOSProviderConfig {
            prefer_inline_fallback: true,
            ..MacOSProviderConfig::default()
        });
        let report = p.probe_report().await.unwrap();
        if !report.inline_available() {
            eprintln!(
                "skipping: inline fallback not verified here ({:?})",
                report.inline_detail
            );
            return;
        }
        let caps = report.capabilities.clone();
        let spec = spec_with(macos_policy());
        let eff = nsk_policy::effective::resolve(&spec, &caps).unwrap();
        let ws = nsk_workspace::manager::WorkspaceManager::with_defaults()
            .prepare(&spec.workspace, &spec.id)
            .unwrap();
        let prepared = p
            .prepare(PrepareContext {
                id: spec.id,
                spec,
                policy: Arc::new(eff),
                workspace: Arc::new(ws),
            })
            .await
            .expect("inline path must prepare");

        // No launcher in argv: the command runs directly, sandboxed pre-exec.
        assert_eq!(prepared.plan.argv[0], "/bin/echo");
        assert!(
            !prepared
                .plan
                .argv
                .iter()
                .any(|a| a.ends_with("sandbox-exec"))
        );
        let inline = prepared
            .plan
            .inline_sandbox
            .as_ref()
            .expect("inline profile must be carried by the plan");
        assert!(inline.profile.starts_with("(version 1)"));
        assert!(!inline.profile.contains("allow default"));
        // The self-check must point outside every write-allowed path,
        // otherwise a successful create would prove nothing.
        if let Some(canary) = &inline.self_check_path {
            let text = canary.display().to_string();
            assert!(
                text.starts_with("/private/var/tmp") || text.starts_with("/private/tmp"),
                "unexpected canary location: {text}"
            );
        }
    }

    /// Forcing the fallback where it did not verify must fail closed, not
    /// silently fall back to the CLI.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn forced_inline_path_without_verification_is_refused() {
        let p = MacOSProvider::with_config(MacOSProviderConfig {
            prefer_inline_fallback: true,
            ..MacOSProviderConfig::default()
        });
        let report = p.probe_report().await.unwrap();
        if report.inline_available() {
            eprintln!("skipping: this host verifies the inline fallback");
            return;
        }
        let err = p
            .seatbelt_path(&report)
            .expect_err("forced inline path must be refused when unverified");
        assert!(err.to_string().contains("inline Seatbelt fallback"));
    }

    /// The self-check canary must never land inside a write-allowed path.
    #[test]
    fn self_check_canary_avoids_write_allowed_paths() {
        let workspace = PathBuf::from("/private/var/tmp/nsk-ws");
        let writable = vec![PathBuf::from("/private/var/tmp/nsk-ws/extra")];
        if let Some(canary) = self_check_canary(&workspace, &writable) {
            assert!(!canary.starts_with(&workspace), "canary inside workspace");
            assert!(
                !writable.iter().any(|w| canary.starts_with(w)),
                "canary inside a writable path"
            );
            assert!(
                canary
                    .file_name()
                    .is_some_and(|n| n.to_string_lossy().starts_with("nsk-inline-selfcheck-")),
                "unexpected canary name: {}",
                canary.display()
            );
        }
        // A workspace covering the candidate dirs yields no canary: the caller
        // records the missing proof instead of pretending.
        assert!(self_check_canary(Path::new("/"), &[]).is_none());
    }

    /// Minimal synchronous helper for building a capability snapshot in
    /// tests (probe uses tokio internally).
    #[cfg(target_os = "macos")]
    #[allow(dead_code)]
    fn futures_block_on<F: std::future::Future>(fut: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(fut)
    }
}
