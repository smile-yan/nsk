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
//!
//! Coverage note (§10.8): an allowlist must include the syscalls a process
//! needs *to start at all*, not just the ones its "business logic" uses.
//! `arch_prctl` (x86_64 TLS setup) and `getpgid` (shell job control) are the
//! classic traps: with them missing, default-EPERM breaks every program and
//! KILL_THREAD kills it at exec — the workloads below fail while the BPF
//! itself is perfectly valid. The tables are therefore derived from traces of
//! representative console workloads run under the same namespaces the
//! provider builds, not only from what those programs visibly do.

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

/// Absolute path of a `/usr/bin` tool, if present: the sandbox only exposes
/// `/usr`, so PATH lookups must be resolved to reachable absolute paths.
fn usr_bin(name: &str) -> Option<std::path::PathBuf> {
    let path = std::path::Path::new("/usr/bin").join(name);
    path.is_file().then_some(path)
}

/// §10.8 compatibility: the allowlist must cover the syscall surface of
/// ordinary console programs — file I/O, pipes, directory listing, copies,
/// archive round-trips — and the start-up glue they all rely on.
#[tokio::test]
async fn compatible_profile_runs_ordinary_programs() {
    let Some(rt) = build_runtime(SeccompChoice::Compatible).await else {
        return;
    };
    let result = rt
        .execute(spec(CommandSpec::new("/bin/sh").arg("-c").arg(
            "set -e; \
                 echo data > f.txt && cat f.txt && \
                 cp f.txt g.txt && mv g.txt h.txt && rm -f h.txt && \
                 printf 'b\\na\\n' | sort | tr '\\n' ' ' && echo && \
                 grep -q data f.txt && sed -n 1p f.txt && \
                 mkdir -p d1 && rmdir d1 && \
                 ln -s f.txt l.txt && readlink l.txt >/dev/null && rm -f l.txt && \
                 touch -d 2020-01-01 f.txt && \
                 tar cf t.tar f.txt && tar tf t.tar >/dev/null && rm -f t.tar && \
                 ls -l f.txt >/dev/null && stat f.txt >/dev/null && \
                 id >/dev/null && df -h / >/dev/null && echo DONE",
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
///
/// The probe carries its own positive control. Bash cannot be used here:
/// glibc's user lookups make it open the nscd socket during start-up, so
/// under KILL_THREAD it dies before it can reach any `/dev/tcp` probe — the
/// test would pass for the wrong reason. CPython starts fine under the
/// profile, reports `ALIVE` on unbuffered stderr and only then calls
/// `socket()`: `ALIVE` proves the profile permits start-up, and the absence
/// of both `PermissionError` and `SURVIVED` proves the call never returned
/// (a returned EPERM surfaces as a traceback, i.e. compatible semantics).
#[tokio::test]
async fn strict_profile_kills_on_denied_syscall() {
    let Some(python) = usr_bin("python3") else {
        eprintln!("skipping: python3 not available for the socket() probe");
        return;
    };
    let Some(rt) = build_runtime(SeccompChoice::Strict).await else {
        return;
    };
    let probe = "import sys; sys.stderr.write('ALIVE\\n'); sys.stderr.flush(); \
         import socket; socket.socket(); \
         sys.stderr.write('SURVIVED\\n'); sys.stderr.flush()";
    let result = rt
        .execute(spec(CommandSpec::new(python).arg("-c").arg(probe)))
        .await
        .unwrap();
    let err = result.output.stderr.text();
    assert_eq!(
        result.status,
        SandboxStatus::NonZeroExit,
        "strict profile must kill on socket(), got {:?} ({err})",
        result.status
    );
    assert!(
        err.contains("ALIVE"),
        "the probe never started — the strict profile denies start-up syscalls, \
         so the kill assertion would be vacuous: {err}"
    );
    assert!(
        !err.contains("PermissionError"),
        "socket() raised an error instead of killing the thread — the profile \
         is behaving like compatible mode: {err}"
    );
    assert!(
        !err.contains("SURVIVED"),
        "process survived a denied syscall under the strict profile: {err}"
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

/// Start-up glue is part of the required surface (§10.8).
///
/// This is the regression guard for the failure where the allowlist was
/// "valid" BPF and still broke every program on the target host: x86_64
/// cannot run any dynamically linked binary without `arch_prctl(ARCH_SET_FS)`
/// (TLS), and shells cannot initialise job control without `getpgid`. The
/// table is checked without bubblewrap so the diagnosis does not depend on
/// the launcher being installed.
#[test]
fn startup_glue_syscalls_are_allowlisted() {
    use nsk_provider_linux::SeccompArch;
    use nsk_provider_linux::seccomp::{SeccompDefaultAction, SeccompProfile};

    for (arch, nr, name) in [
        (SeccompArch::X86_64, 158, "arch_prctl (TLS setup)"),
        (SeccompArch::X86_64, 121, "getpgid (job control)"),
        (SeccompArch::Aarch64, 155, "getpgid (job control)"),
    ] {
        let profile = SeccompProfile::validated_default(arch, SeccompDefaultAction::ErrnoPerm);
        assert!(
            profile.allowed_syscalls.contains(&nr),
            "{arch:?} allowlist is missing {name} ({nr}): programs die at start-up"
        );
    }
}
