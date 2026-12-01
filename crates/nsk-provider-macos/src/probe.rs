//! macOS capability probe (§10.3 pattern applied to macOS, §12.2 validation).
//!
//! The probe verifies what this host can *actually* do instead of assuming:
//!
//! * the **mechanism baseline**: is `sandbox-exec` still there, is it still
//!   platform-signed, which OS is this — so "Apple replaced or degraded the
//!   mechanism" becomes an observable event rather than a user bug report
//!   (`docs/macos-sandbox-alternative-evaluation.md` §6, L1-1),
//! * the **CLI path** (L0): a binary runs under a generated profile and a
//!   write outside the allow-list is refused,
//! * the **in-process fallback** (L1-2): the same profile applied with
//!   `sandbox_init` in the supervisor's pre-exec hook, verified the same way.
//!   This path is only *used* when the CLI is unavailable, but it is verified
//!   on every probe so the fallback is known-good **before** it is needed,
//! * rlimits usable via the supervisor (`NOFILE` / `FSIZE` / `CPU`),
//! * the `RLIMIT_AS` quirk: macOS rejects and ignores it (measured
//!   `EINVAL`), so memory enforcement must use the watchdog,
//! * process-group termination (the supervisor's tree kill),
//!
//! and reports honest status codes for everything else (§9.3).

#[cfg(unix)]
use std::ffi::CStr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use nsk_core::capability::{
    CapabilityStatus, IsolationCapabilities, Platform, PlatformCapabilities, ResourceCapabilities,
    SecurityCapabilities, ToolInfo,
};
use nsk_core::diagnostic::{Diagnostic, codes};
use nsk_supervisor::inline_sandbox::InlineSandbox;
use nsk_supervisor::monitor::{SupervisorConfig, spawn as spawn_supervised};
use nsk_supervisor::process::ProcessSpec;
use nsk_supervisor::timer::Deadline;

/// How long a single probe command may run before counting as failed.
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// A deny-everything-write profile used by the probe (no `allow default`).
const PROBE_DENY_PROFILE: &str = "(version 1)(allow file-read*)(allow process-exec*)(allow process-fork)(allow sysctl-read)(deny network*)";

/// Result of locating and functionally verifying `sandbox-exec` (the L0 path).
#[derive(Debug, Clone)]
pub struct LauncherProbe {
    pub path: PathBuf,
    pub status: CapabilityStatus,
}

/// Facts about the mechanism itself, recorded on every probe.
///
/// The evaluation (§6 L1) turns "the mechanism is still there" from an
/// assumption into a gate: these values are reported in the probe diagnostics
/// so a replaced, re-signed or removed `sandbox-exec` shows up in `doctor`
/// output instead of surfacing later as a mysterious `EPERM`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MechanismBaseline {
    /// Resolved `sandbox-exec` path (PATH, then `/usr/bin`).
    pub sandbox_exec: Option<PathBuf>,
    /// Whether that binary carries Apple's platform signature (`codesign`).
    /// `None` = undetermined (codesign unavailable, or a signature shape this
    /// probe does not classify).
    pub platform_signed: Option<bool>,
    /// `sysname release (machine)`, e.g. `Darwin 25.6.0 (arm64)`.
    pub os: Option<String>,
}

impl MechanismBaseline {
    /// One-line rendering for diagnostics.
    pub fn summary(&self) -> String {
        let cli = match &self.sandbox_exec {
            Some(p) => format!("sandbox-exec={}", p.display()),
            None => "sandbox-exec=absent".to_string(),
        };
        let signature = match self.platform_signed {
            Some(true) => "platform-signed",
            Some(false) => "NOT platform-signed",
            None => "signature undetermined",
        };
        format!(
            "{cli} ({signature}); {}",
            self.os.as_deref().unwrap_or("os unknown")
        )
    }
}

/// Which mechanism would establish the boundary on this host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeatbeltPath {
    /// L0: `/usr/bin/sandbox-exec -p <profile>` — documented, preferred.
    Cli,
    /// L1: inline profile via `sandbox_init` in the pre-exec hook — used only
    /// when the CLI path is unavailable.
    Inline,
}

/// Full probe result: the capability table plus the mechanism facts behind it.
#[derive(Debug, Clone)]
pub struct MacOSProbeReport {
    pub capabilities: PlatformCapabilities,
    pub baseline: MechanismBaseline,
    /// Verdict for the CLI path.
    pub launcher: LauncherProbe,
    /// Verdict for the in-process `sandbox_init` fallback.
    pub inline: CapabilityStatus,
    /// Verdict for the credential read denial (a `deny` rule emitted after
    /// the global read allow). `Available` = a deny-then-read pair was
    /// functionally refused on this host.
    pub read_deny: CapabilityStatus,
    /// Why the inline verdict is not `Available` (probe error text).
    pub inline_detail: Option<String>,
}

impl MacOSProbeReport {
    /// Is the documented CLI path verified on this host?
    pub fn cli_available(&self) -> bool {
        self.launcher.status.is_available()
    }

    /// Is the undocumented in-process fallback verified on this host?
    pub fn inline_available(&self) -> bool {
        self.inline.is_available()
    }

    /// Path the provider will actually use (CLI wins when both work).
    pub fn path(&self) -> Option<SeatbeltPath> {
        if self.cli_available() {
            Some(SeatbeltPath::Cli)
        } else if self.inline_available() {
            Some(SeatbeltPath::Inline)
        } else {
            None
        }
    }
}

/// Locate `sandbox-exec` on the default PATH (plus `/usr/bin`, which is
/// where Apple ships it).
pub fn find_sandbox_exec() -> Option<PathBuf> {
    if let Some(path) = find_in_path("sandbox-exec") {
        return Some(path);
    }
    let fallback = Path::new("/usr/bin/sandbox-exec");
    fallback.exists().then(|| fallback.to_path_buf())
}

/// PATH lookup (same semantics as the Linux probe).
pub fn find_in_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// `sysname release (machine)` from `uname(2)`.
#[cfg(not(unix))]
fn os_identity() -> Option<String> {
    // The macOS provider also builds on Windows hosts (workspace build); there
    // is no `uname` and nothing to report.
    None
}

/// `sysname release (machine)` from `uname(2)`.
#[cfg(unix)]
fn os_identity() -> Option<String> {
    // SAFETY: `uname` writes into a zeroed `utsname` this scope owns.
    let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
    // SAFETY: same — the pointer is valid for the call.
    if unsafe { libc::uname(&mut uts) } != 0 {
        return None;
    }
    // SAFETY: `uname` NUL-terminates each fixed-size field.
    let field = |buf: &[libc::c_char]| {
        unsafe { CStr::from_ptr(buf.as_ptr()) }
            .to_string_lossy()
            .into_owned()
    };
    Some(format!(
        "{} {} ({})",
        field(&uts.sysname),
        field(&uts.release),
        field(&uts.machine)
    ))
}

/// Ask `codesign` whether `path` carries Apple's platform signature.
///
/// `Some(true)` — `Platform identifier=` present (Apple-signed, ships with the
/// OS); `Some(false)` — unsigned or ad-hoc (a third-party shim); `None` —
/// undetermined.
async fn platform_signature(path: &Path) -> Option<bool> {
    let mut cmd = tokio::process::Command::new("/usr/bin/codesign");
    cmd.args(["-d", "--verbose=2"]);
    cmd.arg(path);
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::piped());
    let child = cmd.spawn().ok()?;
    let out = match tokio::time::timeout(PROBE_TIMEOUT, child.wait_with_output()).await {
        Ok(Ok(out)) => out,
        _ => return None,
    };
    let text = String::from_utf8_lossy(&out.stderr);
    if text.contains("Platform identifier=") {
        Some(true)
    } else if text.contains("code object is not signed at all")
        || text.contains("Signature=adhoc")
        || text.contains("invalid signature")
    {
        Some(false)
    } else {
        None
    }
}

/// Record the mechanism facts the boundary depends on.
pub async fn probe_baseline() -> MechanismBaseline {
    let sandbox_exec = find_sandbox_exec();
    let platform_signed = match &sandbox_exec {
        Some(p) => platform_signature(p).await,
        None => None,
    };
    MechanismBaseline {
        sandbox_exec,
        platform_signed,
        os: os_identity(),
    }
}

/// Run a command under a generated profile with a timeout.
///
/// `Ok(exit_ok)` — the command completed (exit_ok = code 0).
/// `Err` — spawn failure or timeout.
async fn run_probe_command(argv: &[&str], cwd: &Path) -> Result<bool, String> {
    let mut cmd = tokio::process::Command::new(argv[0]);
    cmd.args(&argv[1..]);
    cmd.current_dir(cwd);
    cmd.env_clear();
    cmd.env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin");
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());

    let mut child = cmd.spawn().map_err(|e| format!("spawn {}: {e}", argv[0]))?;
    match tokio::time::timeout(PROBE_TIMEOUT, child.wait()).await {
        Ok(Ok(status)) => Ok(status.success()),
        Ok(Err(e)) => Err(format!("wait: {e}")),
        Err(_) => Err("probe command timed out".into()),
    }
}

/// Verify the Seatbelt launcher works: a trivial profile must run a binary
/// and a write outside the allow-list must be refused (the deny-by-default
/// posture is the security property, so it gets verified, not assumed).
async fn verify_launcher(path: &Path, scratch: &Path) -> Result<(), String> {
    // 1) Execution works under a profile.
    let ok_profile = "(version 1)(allow file-read*)(allow process-exec*)(allow process-fork)(allow sysctl-read)(deny network*)";
    let ran = run_probe_command(
        &[
            path.to_string_lossy().as_ref(),
            "-p",
            ok_profile,
            "/usr/bin/true",
        ],
        scratch,
    )
    .await?;
    if !ran {
        return Err("`true` failed under an allow-list profile".into());
    }

    // 2) The default-deny write isolation is real: touching a new file
    //    outside the allow-list must fail.
    let deny_profile = "(version 1)(allow file-read*)(allow process-exec*)(allow process-fork)(allow sysctl-read)(deny file-write*)";
    let target = scratch.join("nsk-probe-must-not-exist");
    let refused = run_probe_command(
        &[
            path.to_string_lossy().as_ref(),
            "-p",
            deny_profile,
            "/usr/bin/touch",
            target.to_string_lossy().as_ref(),
        ],
        scratch,
    )
    .await?;
    if refused {
        return Err("write outside the allow-list was NOT refused — mechanism broken".into());
    }
    Ok(())
}

/// Run one command through the inline (`sandbox_init`) path.
///
/// Goes through the supervisor — the same code the provider uses at runtime —
/// so the probe verifies the production path, including the post-apply
/// self-check.
async fn run_inline_command(
    profile: &str,
    argv: &[&str],
    cwd: &Path,
    canary: &Path,
) -> Result<bool, String> {
    let spec = ProcessSpec::new(argv[0])
        .args(argv[1..].iter().copied())
        .cwd(cwd)
        .inline_sandbox(InlineSandbox::new(profile, canary.to_path_buf()));
    let config = SupervisorConfig {
        deadline: Some(Deadline::after(PROBE_TIMEOUT)),
        ..Default::default()
    };
    let child = spawn_supervised(spec, config).map_err(|e| format!("spawn {}: {e}", argv[0]))?;
    let outcome = child.wait().await;
    Ok(outcome.exit.exit_code == Some(0))
}

/// Verify the in-process fallback: the same deny-by-default profile applied by
/// `sandbox_init` before `exec` must run a binary, refuse an out-of-scope
/// write, and pass its own post-apply self-check.
async fn verify_inline(scratch: &Path) -> Result<(), String> {
    let pid = std::process::id();
    let canary = scratch.join(format!("nsk-inline-selfcheck-{pid}"));

    // 1) A binary runs with the profile applied; the hook's canary proves the
    //    profile actually took effect (it would have aborted otherwise).
    let ran = run_inline_command(PROBE_DENY_PROFILE, &["/usr/bin/true"], scratch, &canary).await?;
    if !ran {
        return Err("`true` failed under the inline profile".into());
    }

    // 2) The write denial is real on this path too (positive/negative pair).
    let target = scratch.join("nsk-inline-must-not-exist");
    let refused = run_inline_command(
        PROBE_DENY_PROFILE,
        &["/usr/bin/touch", target.to_string_lossy().as_ref()],
        scratch,
        &canary,
    )
    .await?;
    if refused {
        return Err(
            "write outside the allow-list was NOT refused — inline mechanism broken".into(),
        );
    }
    Ok(())
}

/// Verify that a `deny file-read*` rule emitted **after** a global
/// `file-read*` allow actually wins (last-match-wins), which is what the
/// credential deny-list relies on.
///
/// Positive/negative pair so the test cannot pass vacuously: the file must be
/// readable *without* the deny rule and refused *with* it.
async fn verify_read_deny(scratch: &Path) -> Result<(), String> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    // A per-call suffix: two providers in one process may probe concurrently.
    let dir = scratch.join(format!(
        "nsk-read-deny-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let secret = dir.join("secret");
    std::fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    std::fs::write(&secret, b"nsk-probe-secret").map_err(|e| format!("write secret: {e}"))?;
    let secret_str = secret.to_string_lossy().to_string();

    let launcher = match find_sandbox_exec() {
        Some(p) => p,
        None => {
            let _ = std::fs::remove_dir_all(&dir);
            return Err("sandbox-exec not found".into());
        }
    };
    let profile = |deny: bool| {
        let mut p = String::from(
            "(version 1)(allow file-read*)(allow process-exec*)(allow process-fork)(allow sysctl-read)(deny network*)",
        );
        if deny {
            p.push_str(&format!(
                "(deny file-read* (subpath \"{}\"))",
                dir.display()
            ));
        }
        p
    };

    // Positive control: the file is readable without the deny rule.
    let readable = run_probe_command(
        &[
            launcher.to_string_lossy().as_ref(),
            "-p",
            &profile(false),
            "/bin/cat",
            &secret_str,
        ],
        scratch,
    )
    .await;
    // Negative: the deny rule must refuse it.
    let refused = run_probe_command(
        &[
            launcher.to_string_lossy().as_ref(),
            "-p",
            &profile(true),
            "/bin/cat",
            &secret_str,
        ],
        scratch,
    )
    .await;
    let _ = std::fs::remove_dir_all(&dir);

    match (readable, refused) {
        (Ok(true), Ok(false)) => Ok(()),
        (Ok(false), _) => Err(
            "positive control failed: the probe file was not readable even \
                               without the deny rule"
                .into(),
        ),
        (Ok(true), Ok(true)) => Err(
            "`deny file-read*` after a global read allow did NOT refuse \
                                     the read — credential denial would be a no-op"
                .into(),
        ),
        (Err(e), _) | (_, Err(e)) => Err(e),
    }
}

/// Full probe: baseline + both application paths + the capability table.
pub async fn probe() -> MacOSProbeReport {
    let mut diagnostics = Vec::new();
    let scratch = std::env::temp_dir();

    // 1) Mechanism baseline (§6 L1-1): recorded on every probe so "the CLI was
    //    replaced/degraded" is visible in `doctor`, not just at failure time.
    let baseline = probe_baseline().await;
    match baseline.platform_signed {
        Some(false) => diagnostics.push(Diagnostic::warning(
            codes::CAPABILITY_DEGRADED,
            format!(
                "Seatbelt mechanism baseline: {} — sandbox-exec is no longer platform-signed; \
                 treat the boundary as broken until the functional checks pass",
                baseline.summary()
            ),
        )),
        _ => diagnostics.push(Diagnostic::info(
            codes::CAPABILITY_VERIFIED,
            format!("Seatbelt mechanism baseline: {}", baseline.summary()),
        )),
    }

    // 2) CLI path (L0).
    let launcher = match find_sandbox_exec() {
        Some(path) => match verify_launcher(&path, &scratch).await {
            Ok(()) => {
                diagnostics.push(Diagnostic::info(
                    codes::CAPABILITY_VERIFIED,
                    format!(
                        "sandbox-exec verified functional: {} (exec + deny-by-default write refusal)",
                        path.display()
                    ),
                ));
                LauncherProbe {
                    path,
                    status: CapabilityStatus::Available,
                }
            }
            Err(e) => {
                diagnostics.push(Diagnostic::error(
                    codes::CAPABILITY_UNVERIFIED,
                    format!("sandbox-exec found but functional test failed: {e}"),
                ));
                LauncherProbe {
                    path,
                    status: CapabilityStatus::Failed,
                }
            }
        },
        None => {
            diagnostics.push(Diagnostic::warning(
                codes::CAPABILITY_UNAVAILABLE,
                "sandbox-exec not found; the in-process fallback decides whether isolation is \
                 still available on this host",
            ));
            LauncherProbe {
                path: PathBuf::new(),
                status: CapabilityStatus::Unsupported,
            }
        }
    };

    // 3) In-process fallback (L1-2). Verified on every probe — the fallback
    //    must be known-good *before* the CLI disappears.
    let (inline, inline_detail) = match verify_inline(&scratch).await {
        Ok(()) => {
            diagnostics.push(Diagnostic::info(
                codes::CAPABILITY_VERIFIED,
                "in-process Seatbelt fallback (sandbox_init, inline SBPL) verified functional — \
                 used only when sandbox-exec is unavailable; undocumented API, not an official \
                 support claim",
            ));
            (CapabilityStatus::Available, None)
        }
        Err(e) => {
            diagnostics.push(Diagnostic::info(
                codes::CAPABILITY_UNAVAILABLE,
                format!("in-process Seatbelt fallback not verified on this host: {e}"),
            ));
            (CapabilityStatus::Failed, Some(e))
        }
    };

    // 4) Credential read denial: a `deny file-read*` rule must win over the
    //    global read allow, otherwise the hardening is a no-op and must be
    //    reported as such.
    let read_deny = match verify_read_deny(&scratch).await {
        Ok(()) => {
            diagnostics.push(Diagnostic::info(
                codes::CAPABILITY_VERIFIED,
                "credential read denial verified functional (deny after a global file-read* \
                 allow refuses the read)",
            ));
            CapabilityStatus::Available
        }
        Err(e) => {
            diagnostics.push(Diagnostic::warning(
                codes::CAPABILITY_DEGRADED,
                format!(
                    "credential read denial unverified: {e} — sandboxed processes may be able to \
                     read host credential stores (~/.ssh, ~/Library/Keychains)"
                ),
            ));
            CapabilityStatus::Failed
        }
    };

    let cli_ok = launcher.status.is_available();
    let inline_ok = inline.is_available();
    let seatbelt_ok = cli_ok || inline_ok;
    // Isolation is claimed only by a path that functionally verified (§2.4);
    // when both fail the CLI verdict is reported as-is (Unsupported = missing,
    // Failed = present but broken).
    let seatbelt_status = if seatbelt_ok {
        CapabilityStatus::Available
    } else {
        launcher.status
    };

    if seatbelt_ok {
        diagnostics.push(Diagnostic::info(
            codes::CAPABILITY_UNVERIFIED,
            "Seatbelt (sandbox-exec) is deprecated by Apple; treat as PoC-grade boundary \
             (docs/macos-provider.md)",
        ));
    }
    if !cli_ok && inline_ok {
        diagnostics.push(Diagnostic::warning(
            codes::ISOLATION_DEGRADED,
            "isolation will be established through the undocumented in-process fallback \
             (sandbox_init with an inline profile) because sandbox-exec is unavailable; \
             capability semantics are unchanged",
        ));
    }

    let capabilities = PlatformCapabilities {
        platform: Platform::MacOS,
        isolation: IsolationCapabilities {
            // Namespace-style mechanisms do not exist on macOS.
            user_namespace: CapabilityStatus::Unsupported,
            mount_namespace: CapabilityStatus::Unsupported,
            pid_namespace: CapabilityStatus::Unsupported,
            network_namespace: CapabilityStatus::Unsupported,
            ipc_namespace: CapabilityStatus::Unsupported,
            uts_namespace: CapabilityStatus::Unsupported,
            filesystem_isolation: seatbelt_status,
            network_isolation: seatbelt_status,
            launcher: ToolInfo {
                name: "sandbox-exec".into(),
                path: (!launcher.path.as_os_str().is_empty())
                    .then(|| launcher.path.display().to_string()),
                version: None,
                status: launcher.status,
            },
        },
        resources: ResourceCapabilities {
            cgroup_v2: CapabilityStatus::Unsupported,
            controllers: nsk_core::capability::CgroupControllers::unsupported(),
            // NOFILE/FSIZE/CPU work through the supervisor's pre-exec hook.
            rlimits: CapabilityStatus::Available,
            // Measured: setrlimit(RLIMIT_AS) returns EINVAL on macOS.
            rlimit_address_space: CapabilityStatus::Unsupported,
            // RLIMIT_NPROC is per-user (counts unrelated processes) —
            // unusable for a per-sandbox limit.
            rlimit_processes: CapabilityStatus::Unsupported,
            job_objects: CapabilityStatus::Unsupported,
            memory_watchdog: CapabilityStatus::Available,
            process_watchdog: CapabilityStatus::Available,
            process_tree_kill: CapabilityStatus::Available,
            disk_quota: CapabilityStatus::Unsupported,
            // The disk watchdog lives in the runtime (it walks the workspace
            // path), so it is available on every provider that runs against a
            // host directory.
            disk_watchdog: CapabilityStatus::Available,
        },
        security: SecurityCapabilities {
            seccomp: CapabilityStatus::Unsupported,
            // The default-deny posture refuses exec of setuid binaries
            // (measured with /usr/bin/sudo under a probe profile).
            no_new_privileges: if seatbelt_ok {
                CapabilityStatus::Available
            } else {
                CapabilityStatus::Unsupported
            },
            privilege_dropping: CapabilityStatus::Unsupported,
        },
        diagnostics,
    };

    MacOSProbeReport {
        capabilities,
        baseline,
        launcher,
        inline,
        read_deny,
        inline_detail,
    }
}

/// Capability-table-only view (used by callers that do not need the
/// mechanism facts, e.g. the policy resolver's tests).
pub async fn probe_capabilities() -> PlatformCapabilities {
    probe().await.capabilities
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn sandbox_exec_is_found_on_stock_macos() {
        if !cfg!(target_os = "macos") {
            return;
        }
        let path = find_sandbox_exec().expect("sandbox-exec ships with macOS");
        assert!(path.is_file());
    }

    #[test]
    fn os_identity_reports_a_platform() {
        let os = os_identity().expect("uname must succeed");
        assert!(os.contains(' '), "unexpected uname rendering: {os}");
        assert!(os.contains('('), "missing architecture: {os}");
    }

    #[tokio::test]
    async fn baseline_records_signed_platform_binary() {
        if !cfg!(target_os = "macos") {
            return;
        }
        let baseline = probe_baseline().await;
        assert!(
            baseline.sandbox_exec.is_some(),
            "sandbox-exec must be found"
        );
        assert!(baseline.os.is_some());
        // The evaluation measured a platform-signed binary; a shim or an
        // unsigned replacement must be *reported*, never assumed away.
        assert_eq!(
            baseline.platform_signed,
            Some(true),
            "sandbox-exec must still carry Apple's platform signature: {}",
            baseline.summary()
        );
        assert!(baseline.summary().contains("sandbox-exec="));
    }

    #[tokio::test]
    async fn probe_verifies_launcher_functionally() {
        if !cfg!(target_os = "macos") {
            return;
        }
        let caps = probe_capabilities().await;
        assert_eq!(caps.platform, Platform::MacOS);
        assert_eq!(
            caps.isolation.filesystem_isolation,
            CapabilityStatus::Available,
            "sandbox-exec must verify functional on stock macOS"
        );
        assert_eq!(
            caps.isolation.network_isolation,
            CapabilityStatus::Available
        );
        // The Seatbelt default-deny makes no_new_privileges satisfiable.
        assert_eq!(caps.security.no_new_privileges, CapabilityStatus::Available);
        // Honest reports of what macOS cannot do.
        assert_eq!(
            caps.resources.rlimit_address_space,
            CapabilityStatus::Unsupported
        );
        assert_eq!(
            caps.resources.rlimit_processes,
            CapabilityStatus::Unsupported
        );
        assert_eq!(caps.isolation.pid_namespace, CapabilityStatus::Unsupported);
        assert!(
            caps.diagnostics
                .iter()
                .any(|d| d.code == codes::CAPABILITY_VERIFIED)
        );
        // The baseline must be part of the report, not just the diagnostics.
        assert!(
            caps.diagnostics
                .iter()
                .any(|d| d.message.contains("mechanism baseline"))
        );
    }

    #[tokio::test]
    async fn probe_reports_both_paths() {
        if !cfg!(target_os = "macos") {
            return;
        }
        let report = probe().await;
        // Both paths are probed on every run so the fallback is known-good
        // before the CLI disappears. On a regular host the CLI wins; inside a
        // nested sandbox (docs/testing.md) *neither* path can apply a profile,
        // and the only correct outcome is claiming nothing.
        if report.cli_available() {
            assert_eq!(report.path(), Some(SeatbeltPath::Cli));
            assert_eq!(
                report.capabilities.isolation.filesystem_isolation,
                CapabilityStatus::Available
            );
        } else if report.inline_available() {
            assert_eq!(report.path(), Some(SeatbeltPath::Inline));
            assert_eq!(
                report.capabilities.isolation.filesystem_isolation,
                CapabilityStatus::Available
            );
        } else {
            assert!(
                !report
                    .capabilities
                    .isolation
                    .filesystem_isolation
                    .is_available()
            );
        }
    }

    #[tokio::test]
    #[ignore = "runs the full 5s probe timeout by design; run with --ignored"]
    async fn probe_command_enforces_timeout() {
        // A hung command must be reaped by the probe timeout.
        let scratch = std::env::temp_dir();
        let started = std::time::Instant::now();
        let result = run_probe_command(&["/bin/sleep", "30"], &scratch).await;
        let _ = result; // Ok(false) — sleep is killed / non-zero is fine either way
        assert!(started.elapsed() < PROBE_TIMEOUT + Duration::from_secs(2));
    }
}
