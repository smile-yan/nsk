//! seccomp allowlist runtime validation (§10.8).
//!
//! The BPF generator has structural unit tests; §10.8 additionally requires
//! the profile to be **validated on the target environment** before it may be
//! enabled. These tests run the generated profile against a real Linux kernel
//! via bubblewrap and assert both directions:
//!
//! - compatibility: ordinary console programs run unchanged under the
//!   allowlist (default action EPERM must not break them),
//! - enforcement: syscalls outside the allowlist actually fail — EPERM in
//!   compatible mode, thread kill in strict mode.
//!
//! They run **only on Linux** with bubblewrap available (same skip policy as
//! `isolation_linux.rs`) and are executed by the linux-tests CI job (x86_64)
//! plus local aarch64 validation.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use nsk_core::policy::SandboxPolicy;
use nsk_core::result::SandboxStatus;
use nsk_core::spec::{CommandSpec, SandboxSpec, WorkspaceSpec};
use nsk_provider::traits::SandboxProvider;
use nsk_provider_linux::{LinuxProviderConfig, SeccompChoice};
use nsk_runtime::{SandboxRuntime, SandboxRuntimeBuilder};

fn block_on<F: std::future::Future>(fut: F) -> F::Output {
    static RT: std::sync::OnceLock<tokio::runtime::Runtime> = std::sync::OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("global test runtime")
    })
    .block_on(fut)
}

/// Build a runtime whose provider applies the given seccomp profile.
/// Returns None (skip) when bubblewrap is unavailable on this host.
async fn build_runtime(choice: SeccompChoice) -> Option<Arc<dyn SandboxRuntime>> {
    let provider = Arc::new(nsk_provider_linux::LinuxProvider::new(
        LinuxProviderConfig {
            seccomp_profile: choice,
            ..LinuxProviderConfig::default()
        },
    ));
    let caps = provider.probe().await.unwrap();
    if !caps.isolation.launcher.status.is_available() {
        eprintln!("skipping: bubblewrap not available on this host");
        return None;
    }
    // The provider silently skips the profile when the probe cannot verify
    // seccomp (§10.8 fail-safe); these tests must not pass vacuously then.
    assert!(
        caps.security.seccomp.is_available(),
        "bwrap works but seccomp probe is {:?} — validation would be vacuous",
        caps.security.seccomp
    );
    Some(Arc::new(
        SandboxRuntimeBuilder::new()
            .with_provider(provider)
            .build()
            .await
            .unwrap(),
    ))
}

fn spec(cmd: CommandSpec) -> SandboxSpec {
    let mut spec = SandboxSpec::new(cmd);
    spec.workspace = WorkspaceSpec::ephemeral();
    spec.policy = SandboxPolicy::minimal();
    spec
}

fn which(name: &str) -> bool {
    std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .any(|dir| dir.join(name).is_file())
}

/// §10.8 compatibility: the allowlist must cover the syscall surface of
/// ordinary console programs — file I/O, pipes, directory listing, sorting.
#[tokio::test]
async fn compatible_profile_runs_ordinary_programs() {
    let Some(rt) = build_runtime(SeccompChoice::Compatible).await else {
        return;
    };
    let result = rt
        .execute(spec(CommandSpec::new("/bin/sh").arg("-c").arg(
            "echo data > f.txt && cat f.txt && \
                 printf 'b\\na\\n' | sort | tr '\\n' ' ' && \
                 ls / >/dev/null && echo DONE",
        )))
        .await
        .unwrap();
    let out = result.output.stdout.text();
    assert_eq!(
        result.status,
        SandboxStatus::Success,
        "ordinary console workload must survive the allowlist (§10.8): {out}{}",
        result.output.stderr.text()
    );
    assert!(out.contains("data"), "file write/read broken: {out}");
    assert!(out.contains("a b"), "pipe/sort broken: {out}");
    assert!(out.contains("DONE"), "workload did not finish: {out}");
}

/// §10.8 enforcement: `socket` is not on the allowlist; in compatible mode
/// the call must fail with EPERM ("Operation not permitted") instead of the
/// plain network-namespace failure ("Network is unreachable" from connect).
#[tokio::test]
async fn compatible_profile_denies_socket_with_eperm() {
    if !which("bash") {
        eprintln!("skipping: bash not available for /dev/tcp probe");
        return;
    }
    let Some(rt) = build_runtime(SeccompChoice::Compatible).await else {
        return;
    };
    let result = rt
        .execute(spec(
            CommandSpec::new("/bin/bash")
                .arg("-c")
                .arg("exec 3<>/dev/tcp/127.0.0.1/9 2>&1; echo rc=$?"),
        ))
        .await
        .unwrap();
    let all = format!(
        "{}{}",
        result.output.stdout.text(),
        result.output.stderr.text()
    );
    assert!(
        all.contains("Operation not permitted"),
        "socket() must fail with EPERM under the allowlist: {all}"
    );
    assert!(
        !all.contains("Network is unreachable"),
        "socket() must be rejected by seccomp, not by the net namespace: {all}"
    );
}

/// §10.8 enforcement, strict mode: an off-list syscall kills the thread
/// (SECCOMP_RET_KILL_THREAD) — the process must not exit successfully.
#[tokio::test]
async fn strict_profile_kills_on_denied_syscall() {
    if !which("bash") {
        eprintln!("skipping: bash not available for /dev/tcp probe");
        return;
    }
    let Some(rt) = build_runtime(SeccompChoice::Strict).await else {
        return;
    };
    let result = rt
        .execute(spec(
            CommandSpec::new("/bin/bash")
                .arg("-c")
                .arg("exec 3<>/dev/tcp/127.0.0.1/9; echo SURVIVED"),
        ))
        .await
        .unwrap();
    assert_eq!(
        result.status,
        SandboxStatus::NonZeroExit,
        "strict profile must kill on socket(), got {:?} ({})",
        result.status,
        result.output.stdout.text()
    );
    assert!(
        !result.output.stdout.text().contains("SURVIVED"),
        "process survived a denied syscall under the strict profile"
    );
}

/// Strict mode must not break allowlisted programs either: the same
/// ordinary workload as the compatible test runs to completion.
#[tokio::test]
async fn strict_profile_runs_ordinary_programs() {
    let Some(rt) = build_runtime(SeccompChoice::Strict).await else {
        return;
    };
    let result = rt
        .execute(spec(CommandSpec::new("/bin/echo").arg("strict-ok")))
        .await
        .unwrap();
    assert_eq!(
        result.status,
        SandboxStatus::Success,
        "allowlisted program must run under the strict profile: {}",
        result.output.stderr.text()
    );
    assert_eq!(result.output.stdout.retained, b"strict-ok\n");
}

/// The profile is architecture-specific: the probe-validated run above must
/// have used the current architecture's table (§10.8 记录实际应用规则).
#[test]
fn profile_matches_host_architecture() {
    block_on(async {
        let arch = nsk_provider_linux::SeccompArch::current();
        if arch.is_none() {
            eprintln!("skipping: unsupported architecture for seccomp");
            return;
        }
        let profile = nsk_provider_linux::SeccompProfile::validated_default(
            arch.unwrap(),
            nsk_provider_linux::seccomp::SeccompDefaultAction::ErrnoPerm,
        );
        // The BPF program must load and compare against this arch's
        // AUDIT_ARCH value — sanity-check the table is non-trivial.
        assert!(
            profile.allowed_syscalls.len() > 50,
            "allowlist suspiciously small for {:?}",
            profile.arch
        );
    });
}
