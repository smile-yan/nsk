//! Windows Job Object integration tests (§16.3/§16.4 applied to Windows).
//!
//! These run **only on Windows** (the windows CI job) and verify the real
//! mechanism stack: suspended spawn + job assignment, resource limits,
//! whole-tree termination, accounting and cleanup.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::Duration;

use nsk_core::policy::{IsolationPolicy, SandboxPolicy};
use nsk_core::result::SandboxStatus;
use nsk_core::spec::{CommandSpec, SandboxSpec, WorkspaceSpec};
use nsk_provider_windows::WindowsProvider;
use nsk_runtime::{SandboxRuntime, SandboxRuntimeBuilder};

async fn build_runtime() -> Option<Arc<dyn SandboxRuntime>> {
    if !cfg!(windows) {
        eprintln!("skipping: not a Windows host");
        return None;
    }
    let provider: Arc<dyn nsk_provider::traits::SandboxProvider> = Arc::new(WindowsProvider::new());
    let caps = provider.probe().await.unwrap();
    if !caps.resources.job_objects.is_available() {
        eprintln!("skipping: Job Objects not verified functional on this host");
        return None;
    }
    Some(Arc::new(
        SandboxRuntimeBuilder::new()
            .with_provider(provider)
            .build()
            .await
            .unwrap(),
    ))
}

/// Policy compatible with what the Windows provider can actually provide:
/// Job Object limits; no fs/network isolation.
fn windows_policy() -> SandboxPolicy {
    let mut p = SandboxPolicy::minimal();
    p.isolation = IsolationPolicy {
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

fn spec(cmd: CommandSpec) -> SandboxSpec {
    let mut spec = SandboxSpec::new(cmd);
    spec.workspace = WorkspaceSpec::ephemeral();
    spec.policy = windows_policy();
    spec
}

#[tokio::test]
async fn job_limited_echo_runs() {
    let Some(rt) = build_runtime().await else {
        return;
    };
    let result = rt
        .execute(spec(
            CommandSpec::new("cmd.exe").args(["/C", "echo", "jobbed"]),
        ))
        .await
        .unwrap();
    assert_eq!(result.status, SandboxStatus::Success);
    assert!(result.output.stdout.text().contains("jobbed"));
}

#[tokio::test]
async fn whole_tree_termination_on_wall_time() {
    let Some(rt) = build_runtime().await else {
        return;
    };
    let mut s = spec(CommandSpec::new("cmd.exe").args(["/C", "ping", "-n", "30", "127.0.0.1"]));
    s.policy.resources.wall_time = Duration::from_millis(700);
    let started = std::time::Instant::now();
    let result = rt.execute(s).await.unwrap();
    assert_eq!(result.status, SandboxStatus::TimeLimitExceeded);
    // The supervisor + job must have stopped the tree promptly.
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "termination took too long: {:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn memory_limit_stops_hungry_child() {
    let Some(rt) = build_runtime().await else {
        return;
    };
    // Allocate in 8 MB steps until the commit limit refuses a block: the
    // job's commit charge really walks up to the limit, which is what the
    // kernel reports. (A single 600 MB request is refused wholesale and may
    // never charge the job at all; and the limit must leave room for
    // powershell itself to boot, otherwise nothing ever reports.)
    let mut s = spec(CommandSpec::new("powershell.exe").args([
        "-NoProfile",
        "-Command",
        "$blocks = New-Object System.Collections.ArrayList; \
         for ($i = 0; $i -lt 128; $i++) { try { [void]$blocks.Add((New-Object byte[] (8MB))) } catch { break } }; \
         Start-Sleep -Seconds 3",
    ]));
    s.policy.resources.wall_time = Duration::from_secs(60);
    s.policy.resources.memory_bytes = 512 * 1024 * 1024;
    let result = rt.execute(s).await.unwrap();

    let peak = result.resource_usage.memory_peak_bytes.unwrap_or(0);
    assert!(
        peak <= 1024 * 1024 * 1024,
        "job peak memory must stay bounded near the limit (observed {peak})"
    );

    // §7.4: the crossing is kernel-reported, so the verdict is
    // deterministic — never inferred from the exit code. Delivery of the
    // legacy memory messages is best-effort per MSDN; the guaranteed paths
    // are the JobObjectNotificationLimitInformation message and the sticky
    // JobObjectLimitViolationInformation state, both of which this provider
    // consumes.
    let events = result
        .resource_usage
        .oom_events
        .expect("memory crossings must be observable through the completion port");
    assert!(
        events >= 1,
        "the job memory crossing must be reported by the kernel (notification limit + \
         violation state): usage={:?}, exit={:?}, stderr={}",
        result.resource_usage,
        result.exit_info,
        result.output.stderr.text()
    );
    assert_eq!(
        result.status,
        SandboxStatus::MemoryLimitExceeded,
        "a confirmed memory crossing must classify deterministically: exit={:?}",
        result.exit_info
    );
}

#[tokio::test]
async fn active_process_limit_blocks_children() {
    let Some(rt) = build_runtime().await else {
        return;
    };
    // start /WAIT propagates the child's result; under ActiveProcessLimit
    // = 1 the child cannot join the job, `start` fails, and cmd reports a
    // non-zero exit. (A trailing `& exit 0` would mask the failure.)
    let mut s = spec(CommandSpec::new("cmd.exe").args(["/C", "start /WAIT /B cmd /C exit 0"]));
    s.policy.resources.wall_time = Duration::from_secs(20);
    s.policy.resources.max_processes = 1;
    s.policy.process.max_processes = 1;
    let result = rt.execute(s).await.unwrap();

    // §7.4: a refused process creation is a kernel-reported event
    // (JOB_OBJECT_MSG_ACTIVE_PROCESS_LIMIT), not an exit-code guess.
    let hits = result
        .resource_usage
        .pids_limit_hits
        .expect("process-limit crossings must be observable through the completion port");
    assert!(
        hits >= 1,
        "the refused creation must be reported by the kernel: usage={:?}, exit={:?}, \
         stderr={}",
        result.resource_usage,
        result.exit_info,
        result.output.stderr.text()
    );
    assert_eq!(
        result.status,
        SandboxStatus::ProcessLimitExceeded,
        "a confirmed process-limit refusal must classify deterministically: exit={:?}",
        result.exit_info
    );
}

#[tokio::test]
async fn usage_accounting_is_collected() {
    let Some(rt) = build_runtime().await else {
        return;
    };
    let result = rt
        .execute(spec(CommandSpec::new("cmd.exe").args(["/C", "echo", "hi"])))
        .await
        .unwrap();
    assert_eq!(result.status, SandboxStatus::Success);
    // CPU time and IO accounting come from the Job Object.
    assert!(
        result.resource_usage.cpu_time.is_some(),
        "job accounting must provide cpu_time"
    );
    assert!(
        result.resource_usage.disk_usage_bytes.is_some(),
        "job accounting must provide io counters"
    );
    // Limit crossings are observable on every sandbox: a watched zero, not
    // an absent mechanism (§7.4).
    assert_eq!(result.resource_usage.oom_events, Some(0));
    assert_eq!(result.resource_usage.pids_limit_hits, Some(0));
}

#[tokio::test]
async fn strict_profile_is_refused_on_windows() {
    let Some(rt) = build_runtime().await else {
        return;
    };
    let mut s = spec(CommandSpec::new("cmd.exe").args(["/C", "echo", "hi"]));
    s.policy = SandboxPolicy::strict();
    let err = rt.execute(s).await.expect_err("strict must be refused");
    assert!(matches!(
        err,
        nsk_core::error::SandboxError::CapabilityInsufficient { .. }
    ));
}

/// Count privilege lines in `whoami /priv` output (privilege names start
/// with "Se"; header lines do not).
fn privilege_count(whoami_output: &str) -> usize {
    whoami_output
        .lines()
        .filter(|l| l.trim_start().starts_with("Se"))
        .count()
}

#[tokio::test]
async fn restricted_token_strips_privileges() {
    let Some(rt) = build_runtime().await else {
        return;
    };
    // The default policy requests drop_privileges; with the §11.4 wiring the
    // child runs under a DISABLE_MAX_PRIVILEGE token where Win32 keeps only
    // SeChangeNotifyPrivilege.
    let result = rt
        .execute(spec(CommandSpec::new("whoami.exe").args(["/priv"])))
        .await
        .unwrap();
    assert_eq!(result.status, SandboxStatus::Success);
    let out = result.output.stdout.text();
    assert!(
        out.contains("SeChangeNotifyPrivilege"),
        "restricted token must keep SeChangeNotifyPrivilege: {out}"
    );
    assert!(
        !out.contains("SeIncreaseQuotaPrivilege"),
        "DISABLE_MAX_PRIVILEGE must strip default user privileges: {out}"
    );
    assert_eq!(
        privilege_count(&out),
        1,
        "exactly one privilege may remain in the restricted token: {out}"
    );
}

#[tokio::test]
async fn full_token_when_drop_privileges_disabled() {
    let Some(rt) = build_runtime().await else {
        return;
    };
    // With drop_privileges off the provider uses the plain spawn path and
    // the child keeps the caller's (full) token.
    let mut s = spec(CommandSpec::new("whoami.exe").args(["/priv"]));
    s.policy.security.drop_privileges = false;
    let result = rt.execute(s).await.unwrap();
    assert_eq!(result.status, SandboxStatus::Success);
    let out = result.output.stdout.text();
    assert!(
        privilege_count(&out) > 1,
        "an unrestricted account token holds several privileges: {out}"
    );
}

#[tokio::test]
async fn restricted_spawn_passes_args_and_stdin() {
    let Some(rt) = build_runtime().await else {
        return;
    };
    // The stdin pipe crosses the CreateProcessAsUserW path: sort.exe reads
    // stdin to EOF and echoes it (also exercises bare-name PATH resolution
    // for the executable).
    let mut s = spec(CommandSpec::new("sort.exe"));
    s.command.stdin = nsk_core::spec::StdinSpec::Bytes(b"stdin over token pipes\n".to_vec());
    let result = rt.execute(s).await.unwrap();
    assert_eq!(result.status, SandboxStatus::Success);
    assert!(
        result
            .output
            .stdout
            .text()
            .contains("stdin over token pipes"),
        "stdin bytes must reach the restricted child: {:?}",
        result.output.stdout.text()
    );
}
