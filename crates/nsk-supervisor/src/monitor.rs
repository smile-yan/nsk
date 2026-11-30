//! The supervisor monitor loop (§8.2 Process Monitor / Termination
//! Controller / Exit Collector) and spawn entry point.
//!
//! One monitor task owns the `tokio::process::Child` for the whole lifetime
//! of the sandbox process. It races:
//!
//! * `child.wait()` (normal exit),
//! * the wall-time deadline,
//! * cancellation / termination requests,
//! * output-limit crossings (when `terminate_on_limit`),
//!
//! and performs SIGTERM → SIGKILL group escalation when a termination
//! condition fires. Exit collection maps wait statuses to [`ExitInfo`].

use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, watch};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use nsk_core::error::SandboxError;
use nsk_core::result::ExitInfo;
use nsk_resource::usage::LimitCrossing;

use crate::output::{OutputShared, OutputStream, collect_stream};
use crate::process::{ProcessSpec, SupervisedProcess};
use crate::stdin::spawn_stdin_writer;
use crate::terminate::{TerminateKind, escalate_group_termination};
use crate::timer::Deadline;

/// Why the monitor concluded (§8.3 termination conditions).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutcomeReason {
    /// Normal exit.
    Exit,
    /// Wall-time deadline reached.
    WallTimeExceeded,
    /// Cancel requested by the caller.
    CancelRequested,
    /// Output limit crossed and enforcement was enabled.
    OutputLimitExceeded(LimitCrossing),
    /// External / provider-initiated termination.
    Terminated(TerminateKind),
    /// Supervisor-internal problem (kernel bug).
    Internal(String),
}

/// The collected result of a supervised run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecOutcome {
    pub pid: u32,
    pub exit: ExitInfo,
    /// Wall time from spawn to exit collection.
    pub wall_time: Duration,
    pub reason: OutcomeReason,
    pub output: crate::output::OutputSnapshot,
}

/// Exit result of a supervised child, however it was spawned.
#[derive(Debug)]
pub enum ChildExit {
    /// The child exited; carries the mapped exit info.
    Exited(ExitInfo),
    /// The wait itself failed (supervisor-internal problem).
    WaitFailed(String),
}

/// Boxed exit future handed to the monitor loop.
pub type ChildExitFuture = std::pin::Pin<Box<dyn std::future::Future<Output = ChildExit> + Send>>;

/// A child process created by the caller (provider) instead of [`spawn`]'s
/// `build_command` path — required when the OS spawn call is not expressible
/// through std/tokio, e.g. Windows `CreateProcessAsUserW` with a restricted
/// token and self-managed pipes (§11.4).
///
/// The supervisor takes over monitoring exactly as for its own spawns:
/// deadline, cancel and output-limit escalation, output collectors and the
/// stdin writer. Dropping the exit future without awaiting it must not leak
/// the child — implementations provide their own kill-on-drop (the Windows
/// token spawn terminates the process in `Drop`; the job-object
/// `KILL_ON_JOB_CLOSE` backstop covers runtime shutdown).
pub struct PreSpawnedChild {
    pub pid: u32,
    /// Resolves when the child exits (or the wait fails).
    pub exit: ChildExitFuture,
    /// Parent end of the child's stdin pipe (written by the stdin writer).
    pub stdin: Option<std::fs::File>,
    /// Parent end of the child's stdout pipe.
    pub stdout: std::fs::File,
    /// Parent end of the child's stderr pipe.
    pub stderr: std::fs::File,
}

impl std::fmt::Debug for PreSpawnedChild {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreSpawnedChild")
            .field("pid", &self.pid)
            .field("exit", &"<exit future>")
            .field("stdin", &self.stdin.is_some())
            .finish()
    }
}

/// Platform-specific instant tree-kill (e.g. `TerminateJobObject`).
///
/// The supervisor owns *when* to escalate; the platform mechanism owns
/// *how*. Every termination path invokes it alongside the Unix group
/// escalation, which is a no-op on non-Unix platforms — without this hook,
/// Windows sandboxes are never killed on deadline/cancel (§8.4).
pub struct PlatformKill(pub std::sync::Arc<dyn Fn() + Send + Sync>);

impl std::fmt::Debug for PlatformKill {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PlatformKill(<hook>)")
    }
}

impl Clone for PlatformKill {
    fn clone(&self) -> Self {
        Self(std::sync::Arc::clone(&self.0))
    }
}

/// Supervisor configuration (limits and timing).
#[derive(Debug, Clone)]
pub struct SupervisorConfig {
    /// Absolute wall deadline; `None` = unlimited (not recommended).
    pub deadline: Option<Deadline>,
    /// SIGTERM → SIGKILL grace for group escalation.
    pub terminate_grace: Duration,
    /// Output limits (bytes; `u64::MAX` = unlimited).
    pub max_stdout: u64,
    pub max_stderr: u64,
    pub max_combined: u64,
    /// Retained bytes per stream in memory (bounded buffer, §8.5).
    pub retain_per_stream: usize,
    /// Terminate when an output limit is crossed.
    pub terminate_on_limit: bool,
    /// How long to wait for output collectors to drain after exit.
    pub collector_drain_grace: Duration,
    /// Event tap for streaming output chunks and termination notices.
    pub tap: Option<broadcast::Sender<SupervisorEvent>>,
    /// Platform kill mechanism (Job Objects on Windows, §11.3).
    pub platform_kill: Option<PlatformKill>,
}

impl Default for SupervisorConfig {
    fn default() -> Self {
        Self {
            deadline: None,
            terminate_grace: Duration::from_millis(500),
            max_stdout: u64::MAX,
            max_stderr: u64::MAX,
            max_combined: u64::MAX,
            retain_per_stream: 1024 * 1024,
            terminate_on_limit: true,
            collector_drain_grace: Duration::from_millis(300),
            tap: None,
            platform_kill: None,
        }
    }
}

/// Invoke the platform kill hook, if any (instant, best-effort).
fn platform_kill(config: &SupervisorConfig) {
    if let Some(kill) = &config.platform_kill {
        (kill.0)();
    }
}

pub use crate::output::SupervisorEvent;

/// Spawn and supervise a process (§8.2 Process Manager + Monitor).
///
/// # Errors
/// [`SandboxError::Spawn`] when the OS refuses to spawn (ENOENT, EAGAIN, …).
pub fn spawn(
    spec: ProcessSpec,
    config: SupervisorConfig,
) -> Result<SupervisedProcess, SandboxError> {
    let (mut cmd, inline_reason) = crate::process::build_command_diag(&spec)?;
    let spawned = cmd.spawn();
    // Drain the pre-exec diagnostic channel (macOS inline Seatbelt): the child
    // has exec'd (immediate EOF) or died (reason + EOF), so this cannot block.
    let reason = inline_reason.and_then(crate::inline_sandbox::InlineReason::after_spawn);
    let mut child = spawned.map_err(|e| {
        let detail = match reason {
            Some(text) => format!(": {text}"),
            None => String::new(),
        };
        SandboxError::Spawn(format!("{}: {e}{detail}", spec.display_command()))
    })?;
    let pid = child.id().unwrap_or(0);

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| SandboxError::Internal("stdout pipe missing".into()))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| SandboxError::Internal("stderr pipe missing".into()))?;
    let stdin_handle = child.stdin.take();

    // The monitor owns the child through the exit future; dropping the
    // future drops the tokio child (`kill_on_drop` is set by build_command).
    let exit: ChildExitFuture = Box::pin(async move {
        match child.wait().await {
            Ok(status) => ChildExit::Exited(exit_info_from(&status)),
            Err(e) => ChildExit::WaitFailed(e.to_string()),
        }
    });

    Ok(start_supervision(
        pid,
        exit,
        stdin_handle,
        stdout,
        stderr,
        spec,
        config,
    ))
}

/// Supervise a child the caller already created (see [`PreSpawnedChild`]).
///
/// Infallible: the pipes and the exit future are handed over ready-made, so
/// there is no OS call left to fail. The provider remains responsible for
/// containment setup that must precede the child's first instruction (e.g.
/// job-object assignment for a `CREATE_SUSPENDED` child).
pub fn spawn_pre_spawned(
    child: PreSpawnedChild,
    spec: ProcessSpec,
    config: SupervisorConfig,
) -> SupervisedProcess {
    let PreSpawnedChild {
        pid,
        exit,
        stdin,
        stdout,
        stderr,
    } = child;
    start_supervision(
        pid,
        exit,
        stdin.map(tokio::fs::File::from_std),
        tokio::fs::File::from_std(stdout),
        tokio::fs::File::from_std(stderr),
        spec,
        config,
    )
}

/// Shared supervision core: output collectors, stdin writer, monitor task.
fn start_supervision<S, O, E>(
    pid: u32,
    exit: ChildExitFuture,
    stdin_pipe: Option<S>,
    stdout_pipe: O,
    stderr_pipe: E,
    spec: ProcessSpec,
    config: SupervisorConfig,
) -> SupervisedProcess
where
    S: tokio::io::AsyncWrite + Unpin + Send + 'static,
    O: tokio::io::AsyncRead + Unpin + Send + 'static,
    E: tokio::io::AsyncRead + Unpin + Send + 'static,
{
    let started_at = Instant::now();
    debug!(pid, command = %spec.display_command(), "process spawned");

    let output = OutputShared::new(
        config.max_stdout,
        config.max_stderr,
        config.max_combined,
        config.retain_per_stream,
    );
    let (done_tx, done_rx) = watch::channel(None);
    let (terminate_tx, terminate_rx) = watch::channel(None::<TerminateKind>);
    let cancel = CancellationToken::new();

    // Stdin writer.
    let stdin_stop = cancel.child_token();
    if let Some(pipe) = stdin_pipe {
        spawn_stdin_writer(pipe, &spec.stdin, stdin_stop);
    } else if matches!(spec.stdin, nsk_core::spec::StdinSpec::Bytes(_)) {
        warn!(pid, "stdin bytes requested but pipe unavailable");
    }

    // Output collectors.
    let stop = cancel.child_token();
    let tap = config.tap.clone();
    tokio::spawn(collect_stream(
        stdout_pipe,
        OutputStream::Stdout,
        output.clone(),
        tap.clone(),
        stop.clone(),
    ));
    let tap2 = config.tap.clone();
    tokio::spawn(collect_stream(
        stderr_pipe,
        OutputStream::Stderr,
        output.clone(),
        tap2,
        stop,
    ));

    // Monitor task owns the exit future.
    tokio::spawn(monitor_loop(
        exit,
        pid,
        started_at,
        spec,
        config,
        output.clone(),
        done_tx,
        terminate_rx,
        cancel.clone(),
    ));

    SupervisedProcess::new(pid, started_at, done_rx, output, cancel, terminate_tx)
}

/// The monitor select loop.
#[allow(clippy::too_many_arguments)]
async fn monitor_loop(
    mut exit_fut: ChildExitFuture,
    pid: u32,
    started_at: Instant,
    spec: ProcessSpec,
    config: SupervisorConfig,
    output: Arc<OutputShared>,
    done_tx: watch::Sender<Option<Arc<ExecOutcome>>>,
    mut terminate_rx: watch::Receiver<Option<TerminateKind>>,
    cancel: CancellationToken,
) {
    let mut limits_rx = crate::output::limits_watcher(&output);
    let mut escalation_done = false;
    let mut reason: OutcomeReason = OutcomeReason::Exit;
    let mut exit: Option<ExitInfo> = None;

    loop {
        tokio::select! {
            res = &mut exit_fut => {
                match res {
                    ChildExit::Exited(info) => {
                        exit = Some(info);
                    }
                    ChildExit::WaitFailed(msg) => {
                        warn!(pid, error = %msg, "child wait failed");
                        reason = OutcomeReason::Internal(format!("wait failed: {msg}"));
                    }
                }
                break;
            }

            _ = async {
                match config.deadline {
                    Some(d) => tokio::time::sleep_until(tokio::time::Instant::from_std(d.instant())).await,
                    None => std::future::pending::<()>().await,
                }
            }, if !escalation_done => {
                reason = OutcomeReason::WallTimeExceeded;
                emit(&config.tap, SupervisorEvent::Terminating(TerminateKind::Timeout));
                platform_kill(&config);
                escalate_group_termination(pid, config.terminate_grace).await;
                escalation_done = true;
                cancel.cancel(); // stop stdin writer & collectors
            }

            _ = cancel.cancelled(), if !escalation_done => {
                reason = OutcomeReason::CancelRequested;
                emit(&config.tap, SupervisorEvent::Terminating(TerminateKind::Cancel));
                platform_kill(&config);
                escalate_group_termination(pid, config.terminate_grace).await;
                escalation_done = true;
                cancel.cancel(); // stop stdin writer & collectors
            }

            res = terminate_rx.changed(), if !escalation_done => {
                if res.is_ok() {
                    // Copy out of the borrow before awaiting (Ref is !Send).
                    let requested = *terminate_rx.borrow_and_update();
                    if let Some(kind) = requested {
                        reason = match kind {
                            TerminateKind::Cancel => OutcomeReason::CancelRequested,
                            other => OutcomeReason::Terminated(other),
                        };
                        emit(&config.tap, SupervisorEvent::Terminating(kind));
                        platform_kill(&config);
                        escalate_group_termination(pid, config.terminate_grace).await;
                        escalation_done = true;
                        cancel.cancel(); // stop stdin writer & collectors
                    }
                } else {
                    // Sender dropped: treat as external termination request.
                    reason = OutcomeReason::Terminated(TerminateKind::External);
                    platform_kill(&config);
                    escalate_group_termination(pid, config.terminate_grace).await;
                    escalation_done = true;
                }
            }

            res = limits_rx.changed(), if !escalation_done => {
                if res.is_ok() {
                    let crossed = *limits_rx.borrow_and_update();
                    emit(&config.tap, SupervisorEvent::LimitCrossed(crossed));
                    if config.terminate_on_limit {
                        reason = OutcomeReason::OutputLimitExceeded(crossed);
                        emit(&config.tap, SupervisorEvent::Terminating(TerminateKind::Limit));
                        platform_kill(&config);
                        escalate_group_termination(pid, config.terminate_grace).await;
                        escalation_done = true;
                        cancel.cancel(); // stop stdin writer & collectors
                    }
                }
            }
        }
    }

    // Process-leftover sweep (§8.4): after the leader exits, kill any
    // remaining group members (daemonized children, grandchildren). A dead
    // group makes this a no-op; the escalation paths already ran it.
    if spec.process_group {
        crate::terminate::kill_group_now(pid);
    }

    // Drain collectors briefly so buffered data reflects pipe contents.
    tokio::time::timeout(config.collector_drain_grace, async {
        // After the group sweep the pipes hit EOF quickly; this wait covers
        // the common case (§8.5 output totals are tracked incrementally).
        tokio::time::sleep(Duration::from_millis(20)).await;
    })
    .await
    .ok();

    let wall_time = started_at.elapsed();
    let outcome = ExecOutcome {
        pid,
        exit: exit.unwrap_or(ExitInfo::from_exit_code(-1)),
        wall_time,
        reason,
        output: output.snapshot(),
    };
    info!(
        pid,
        exit_code = ?outcome.exit.exit_code,
        signal = ?outcome.exit.signal,
        reason = ?outcome.reason,
        wall_ms = wall_time.as_millis(),
        stdout_bytes = outcome.output.stdout.total_bytes,
        stderr_bytes = outcome.output.stderr.total_bytes,
        "process finished"
    );
    let _ = spec; // kept for logging symmetry / future use
    done_tx.send_replace(Some(Arc::new(outcome)));
}

fn emit(tap: &Option<broadcast::Sender<SupervisorEvent>>, event: SupervisorEvent) {
    if let Some(tx) = tap {
        let _ = tx.send(event);
    }
}

/// Map a wait status to `ExitInfo` (Unix signal semantics).
pub fn exit_info_from(status: &std::process::ExitStatus) -> ExitInfo {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            ExitInfo::from_signal(sig, status.core_dumped())
        } else {
            ExitInfo::from_exit_code(status.code().unwrap_or(-1))
        }
    }
    #[cfg(not(unix))]
    {
        ExitInfo::from_exit_code(status.code().unwrap_or(-1))
    }
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use super::*;
    #[cfg(unix)]
    use crate::process::ProcessSpec;

    #[cfg(unix)]
    #[tokio::test]
    async fn echo_exit_zero() {
        let spec = ProcessSpec::new("/bin/echo").arg("hello");
        let proc_ = spawn(spec, SupervisorConfig::default()).expect("spawn");
        let outcome = proc_.wait().await;
        assert_eq!(outcome.exit.exit_code, Some(0));
        assert_eq!(outcome.reason, OutcomeReason::Exit);
        assert_eq!(outcome.output.stdout.retained, b"hello\n");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn exit_code_collected() {
        let spec = ProcessSpec::new("/bin/sh").arg("-c").arg("exit 3");
        let proc_ = spawn(spec, SupervisorConfig::default()).expect("spawn");
        let outcome = proc_.wait().await;
        assert_eq!(outcome.exit.exit_code, Some(3));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn wall_time_kill() {
        let spec = ProcessSpec::new("/bin/sh")
            .arg("-c")
            .arg("while true; do sleep 1; done");
        let config = SupervisorConfig {
            deadline: Some(Deadline::after(Duration::from_millis(300))),
            ..Default::default()
        };
        let proc_ = spawn(spec, config).expect("spawn");
        let outcome = proc_.wait().await;
        assert_eq!(outcome.reason, OutcomeReason::WallTimeExceeded);
        assert!(outcome.wall_time >= Duration::from_millis(250));
        assert!(outcome.wall_time < Duration::from_secs(5));
        // The group usually dies from SIGTERM (15); SIGKILL (9) is the
        // escalation fallback.
        assert!(
            matches!(outcome.exit.signal, Some(15) | Some(9)),
            "expected group termination signal, got {:?}",
            outcome.exit.signal
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cancel_race() {
        let spec = ProcessSpec::new("/bin/sleep").arg("30");
        let proc_ = spawn(spec, SupervisorConfig::default()).expect("spawn");
        tokio::time::sleep(Duration::from_millis(100)).await;
        proc_.cancel();
        let outcome = proc_.wait().await;
        assert_eq!(outcome.reason, OutcomeReason::CancelRequested);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn output_limit_terminates_yes() {
        let spec = ProcessSpec::new("/usr/bin/yes");
        let config = SupervisorConfig {
            max_stdout: 1024 * 1024,
            max_stderr: 1024 * 1024,
            max_combined: 1024 * 1024,
            terminate_on_limit: true,
            ..Default::default()
        };
        let proc_ = spawn(spec, config).expect("spawn");
        let outcome = proc_.wait().await;
        assert!(matches!(
            outcome.reason,
            OutcomeReason::OutputLimitExceeded(_)
        ));
        assert!(outcome.output.stdout.total_bytes > 1024 * 1024);
        // Retained buffer is bounded.
        assert!(outcome.output.stdout.retained.len() <= 1024 * 1024);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stdin_bytes_reach_cat() {
        let spec =
            ProcessSpec::new("/bin/cat").stdin(nsk_core::spec::StdinSpec::Bytes(b"abc".to_vec()));
        let proc_ = spawn(spec, SupervisorConfig::default()).expect("spawn");
        let outcome = proc_.wait().await;
        assert_eq!(outcome.exit.exit_code, Some(0));
        assert_eq!(outcome.output.stdout.retained, b"abc");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn env_is_explicit() {
        let spec = ProcessSpec::new("/usr/bin/env").env("NSK_TEST", "42");
        let proc_ = spawn(spec, SupervisorConfig::default()).expect("spawn");
        let outcome = proc_.wait().await;
        let text = outcome.output.stdout.text();
        assert!(text.contains("NSK_TEST=42"));
        assert!(!text.contains("PATH="), "host env must not leak");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rlimit_open_files_applied() {
        let spec = ProcessSpec::new("/bin/sh")
            .arg("-c")
            .arg("ulimit -n")
            .rlimits(vec![nsk_resource::limits::RlimitSpec::OpenFiles(64)]);
        let proc_ = spawn(spec, SupervisorConfig::default()).expect("spawn");
        let outcome = proc_.wait().await;
        assert_eq!(outcome.exit.exit_code, Some(0));
        assert_eq!(outcome.output.stdout.text().trim(), "64");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn spawn_missing_binary_fails() {
        let spec = ProcessSpec::new("/no/such/binary/anywhere");
        let err = spawn(spec, SupervisorConfig::default()).expect_err("must fail");
        assert!(matches!(err, SandboxError::Spawn(_)));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn group_termination_kills_children() {
        // A shell that spawns a long-lived child; group kill must clean both.
        let spec = ProcessSpec::new("/bin/sh")
            .arg("-c")
            .arg("/bin/sleep 30 & wait $!");
        let proc_ = spawn(spec, SupervisorConfig::default()).expect("spawn");
        tokio::time::sleep(Duration::from_millis(150)).await;
        proc_.terminate(TerminateKind::External);
        let outcome = proc_.wait().await;
        assert!(matches!(outcome.reason, OutcomeReason::Terminated(_)));
        // On Unix the shell dies from SIGTERM (143) or SIGKILL (137).
        assert!(outcome.exit.exit_code.is_none() || outcome.exit.exit_code != Some(0));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn tap_receives_output_chunks() {
        let (tap_tx, mut tap_rx) = tokio::sync::broadcast::channel(64);
        let spec = ProcessSpec::new("/bin/echo").arg("chunked");
        let config = SupervisorConfig {
            tap: Some(tap_tx),
            ..Default::default()
        };
        let proc_ = spawn(spec, config).expect("spawn");
        let _ = proc_.wait().await;
        let mut got_stdout = false;
        while let Ok(ev) = tap_rx.try_recv() {
            if let SupervisorEvent::OutputChunk(OutputStream::Stdout, data) = ev {
                assert_eq!(data, b"chunked\n");
                got_stdout = true;
            }
        }
        assert!(got_stdout, "tap must receive stdout chunk");
    }
}
