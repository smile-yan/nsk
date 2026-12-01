//! Disk-limit enforcement integration tests (mock provider, Unix hosts).
//!
//! The workspace watchdog replaces a hard directory quota that no in-scope
//! platform offers unprivileged (see `docs/disk-quota-evaluation.md`). These
//! tests prove the two things a watchdog owes the caller: the tree is killed
//! when the workspace grows past the limit, and the status is derived from
//! evidence (`disk_limit_hits`) rather than from the kill itself.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::Duration;

use nsk_core::policy::IsolationPolicy;
use nsk_core::result::SandboxStatus;
use nsk_core::spec::{CommandSpec, SandboxSpec, WorkspaceSpec};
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

fn relaxed_policy(disk_bytes: u64) -> nsk_core::policy::SandboxPolicy {
    let mut p = nsk_core::policy::SandboxPolicy::minimal();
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
    p.security.drop_privileges = false;
    p.resources.max_processes = 1024;
    p.process.max_processes = 1024;
    p.resources.max_disk_bytes = disk_bytes;
    p
}

async fn runtime() -> Arc<dyn SandboxRuntime> {
    Arc::new(
        SandboxRuntimeBuilder::new()
            .with_provider(nsk_provider::create_mock_provider())
            .build()
            .await
            .expect("runtime"),
    )
}

/// Writes `mb_per_file` MiB files until the shell dies, then lingers so a
/// slow sample cannot miss the overflow.
fn writer_spec(files: usize, mb_per_file: usize, disk_bytes: u64) -> SandboxSpec {
    let script = format!(
        "i=0; while [ $i -lt {files} ]; do dd if=/dev/zero of=f$i.bin bs=1048576 count={mb_per_file} 2>/dev/null; i=$((i+1)); done; sleep 20"
    );
    let mut spec = SandboxSpec::new(CommandSpec::new("/bin/sh").arg("-c").arg(script));
    spec.workspace = WorkspaceSpec::ephemeral();
    let mut policy = relaxed_policy(disk_bytes);
    policy.resources.wall_time = Duration::from_secs(30);
    spec.policy = policy;
    spec
}

#[cfg(unix)]
#[test]
fn workspace_overflow_is_killed_and_attributed() {
    block_on(async {
        let rt = runtime().await;
        let limit = 8 * 1024 * 1024;
        // 24 MiB of payload against an 8 MiB limit.
        let result = rt
            .execute(writer_spec(12, 2, limit))
            .await
            .expect("execute");

        assert_eq!(result.status, SandboxStatus::DiskLimitExceeded);
        let hits = result
            .resource_usage
            .disk_limit_hits
            .expect("disk_limit_hits evidence");
        assert!(hits >= 1, "hits: {hits}");
        let peak = result
            .resource_usage
            .disk_usage_bytes
            .expect("workspace peak");
        assert!(peak > limit, "peak {peak} must exceed the limit {limit}");
        assert!(
            result.diagnostics.iter().any(|d| d.code == "NSK4300"),
            "the kill must be attributed to the watchdog: {:?}",
            result.diagnostics
        );
        // Reactive enforcement: the tree is gone, and the run did not wait
        // for the wall-clock limit.
        assert!(result.resource_usage.wall_time < Duration::from_secs(20));
    });
}

#[cfg(unix)]
#[test]
fn workspace_within_the_limit_is_not_killed() {
    block_on(async {
        let rt = runtime().await;
        let limit = 8 * 1024 * 1024;
        // 4 MiB of payload, comfortably inside the limit.
        let mut spec = SandboxSpec::new(CommandSpec::new("/bin/sh").arg("-c").arg(
            // Linger past one sampling interval so the watchdog actually
            // observes the (legal) workspace size.
            "dd if=/dev/zero of=small.bin bs=1048576 count=4 2>/dev/null; sleep 1; echo done",
        ));
        spec.workspace = WorkspaceSpec::ephemeral();
        spec.policy = relaxed_policy(limit);
        let result = rt.execute(spec).await.expect("execute");

        assert_eq!(result.status, SandboxStatus::Success);
        assert_eq!(result.resource_usage.disk_limit_hits, None);
        let peak = result
            .resource_usage
            .disk_usage_bytes
            .expect("workspace peak");
        assert!(
            peak >= 4 * 1024 * 1024 && peak <= limit,
            "peak {peak} should reflect the written payload"
        );
    });
}
